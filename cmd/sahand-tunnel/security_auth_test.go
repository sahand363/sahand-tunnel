package main

import (
	"bufio"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

// startSharedTunnelListener runs handleIncomingTunnelConn (the generic tunnel
// listener of methods 04, 06 and 08) on a plain TCP socket. The text-request
// tests use the method 04 config; 06/08 use the binary framing
// (tunnel_binframe_test.go).
func startSharedTunnelListener(t *testing.T, peerID string, tc TunnelConfig) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handleIncomingTunnelConn(c, peerID, tc)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func setupSharedListenerTest(t *testing.T, forwardPort string) (ServerPeer, TunnelConfig) {
	t.Helper()
	peer, _ := setupWSSTestEnv(t)
	var tc TunnelConfig
	for _, x := range peer.Tunnels {
		if x.ID == 4 {
			tc = x
		}
	}
	if tc.ID != 4 {
		t.Fatalf("method 04 not found in default tunnels")
	}
	tc.Enabled = true
	tc.ForwardPorts = forwardPort
	return peer, tc
}

func buildSyncB64(t *testing.T, peerID, certPin string) string {
	t.Helper()
	pkt := SyncPacket{
		Type:     "parity_sync",
		SenderID: "agent-node-x",
		PeerID:   peerID,
		MethodID: 4,
		CertPin:  certPin,
	}
	raw, err := json.Marshal(pkt)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func sendRaw(t *testing.T, addr, req string) string {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte(req)); err != nil {
		t.Fatalf("write: %v", err)
	}
	b, _ := io.ReadAll(c)
	return string(b)
}

func currentRemotePin(peerID string) string {
	stateMu.RLock()
	defer stateMu.RUnlock()
	for _, s := range appCfg.Servers {
		if s.ID == peerID {
			return s.RemoteCertPin
		}
	}
	return ""
}

func TestSharedListenerUnauthenticatedSyncRejected(t *testing.T) {
	peer, tc := setupSharedListenerTest(t, "1")
	addr, stop := startSharedTunnelListener(t, peer.ID, tc)
	defer stop()

	before := currentRemotePin(peer.ID)
	b64 := buildSyncB64(t, peer.ID, "attacker-pin")

	// No credential at all, but the legacy X-Sahand-Peer header claims the peer.
	req := fmt.Sprintf("GET / HTTP/1.1\r\nHost: x\r\nX-Sahand-Peer: %s\r\nX-Sahand-Sync: %s\r\n\r\n", peer.ID, b64)
	resp := sendRaw(t, addr, req)
	if !strings.HasPrefix(resp, "HTTP/1.1 403") {
		t.Fatalf("expected 403 for unauthenticated sync, got %q", resp)
	}
	if got := currentRemotePin(peer.ID); got != before {
		t.Fatalf("unauthenticated sync changed RemoteCertPin: %q -> %q", before, got)
	}
}

func TestSharedListenerWrongKeySyncRejected(t *testing.T) {
	peer, tc := setupSharedListenerTest(t, "1")
	addr, stop := startSharedTunnelListener(t, peer.ID, tc)
	defer stop()

	before := currentRemotePin(peer.ID)
	b64 := buildSyncB64(t, peer.ID, "attacker-pin")

	wrongKey := make([]byte, 32)
	_, _ = rand.Read(wrongKey)
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	nonce, _ := randomHex(12)
	sig := computeTunnelAuthMAC(wrongKey, peer.ID, tunnelSyncPurpose(b64), ts, nonce)
	cred := base64.StdEncoding.EncodeToString([]byte(peer.ID + ":" + ts + "." + nonce + "." + sig))

	req := fmt.Sprintf("GET / HTTP/1.1\r\nHost: x\r\nProxy-Authorization: Basic %s\r\nX-Sahand-Sync: %s\r\n\r\n", cred, b64)
	resp := sendRaw(t, addr, req)
	if !strings.HasPrefix(resp, "HTTP/1.1 403") {
		t.Fatalf("expected 403 for wrong-key sync, got %q", resp)
	}
	if got := currentRemotePin(peer.ID); got != before {
		t.Fatalf("wrong-key sync changed RemoteCertPin: %q -> %q", before, got)
	}

	// A valid credential for a *different* payload must not authorise this one.
	authLine, err := tunnelAuthHeaderLine(peer, tunnelSyncPurpose(buildSyncB64(t, peer.ID, "other")))
	if err != nil {
		t.Fatal(err)
	}
	req = fmt.Sprintf("GET / HTTP/1.1\r\nHost: x\r\n%sX-Sahand-Sync: %s\r\n\r\n", authLine, b64)
	resp = sendRaw(t, addr, req)
	if !strings.HasPrefix(resp, "HTTP/1.1 403") {
		t.Fatalf("expected 403 for credential bound to another payload, got %q", resp)
	}
}

func TestSharedListenerValidSyncAcceptedAndReplayRejected(t *testing.T) {
	peer, tc := setupSharedListenerTest(t, "1")
	addr, stop := startSharedTunnelListener(t, peer.ID, tc)
	defer stop()

	b64 := buildSyncB64(t, peer.ID, "legit-new-pin")
	authLine, err := tunnelAuthHeaderLine(peer, tunnelSyncPurpose(b64))
	if err != nil {
		t.Fatalf("build credential: %v", err)
	}
	req := fmt.Sprintf("GET / HTTP/1.1\r\nHost: x\r\n%sX-Sahand-Sync: %s\r\n\r\n", authLine, b64)
	resp := sendRaw(t, addr, req)
	if !strings.HasPrefix(resp, "HTTP/1.1 200") {
		t.Fatalf("expected 200 for authenticated sync, got %q", resp)
	}
	body := resp[strings.Index(resp, "\r\n\r\n")+4:]
	var sr SyncResponse
	if err := json.Unmarshal([]byte(body), &sr); err != nil || !sr.OK {
		t.Fatalf("expected OK sync response, got %q (%v)", body, err)
	}
	if got := currentRemotePin(peer.ID); got != "legit-new-pin" {
		t.Fatalf("authenticated sync did not apply, RemoteCertPin=%q", got)
	}

	// Exact replay of the same request is refused by the nonce cache.
	resp = sendRaw(t, addr, req)
	if !strings.HasPrefix(resp, "HTTP/1.1 403") {
		t.Fatalf("expected 403 for replayed sync, got %q", resp)
	}
}

func TestProcessIncomingSyncNoWildcardMatch(t *testing.T) {
	peer, _ := setupSharedListenerTest(t, "1")
	before := currentRemotePin(peer.ID)
	// Single configured server + matching IP used to be enough to match.
	resp := processIncomingSync("unknown-peer", peer.IP, SyncPacket{PeerID: "unknown-peer", CertPin: "evil"})
	if resp.OK {
		t.Fatalf("expected OK=false for unknown peer")
	}
	if got := currentRemotePin(peer.ID); got != before {
		t.Fatalf("wildcard match still applied sync: %q -> %q", before, got)
	}
}

func TestSharedListenerTargetPortAuthorization(t *testing.T) {
	echoPort, stopEcho := startLocalTCPEchoTarget(t)
	defer stopEcho()
	allowed := strconv.Itoa(echoPort)
	peer, tc := setupSharedListenerTest(t, allowed)
	addr, stop := startSharedTunnelListener(t, peer.ID, tc)
	defer stop()

	// Authenticated, but port not in ForwardPorts.
	disallowed := "22"
	if allowed == disallowed {
		disallowed = "23"
	}
	authLine, err := tunnelAuthHeaderLine(peer, tunnelForwardPurpose(disallowed))
	if err != nil {
		t.Fatal(err)
	}
	req := fmt.Sprintf("CONNECT 127.0.0.1:%s HTTP/1.1\r\nHost: x\r\n%s\r\n", disallowed, authLine)
	if resp := sendRaw(t, addr, req); !strings.HasPrefix(resp, "HTTP/1.1 403") {
		t.Fatalf("expected 403 for disallowed port, got %q", resp)
	}

	// Allowed port without credential.
	req = fmt.Sprintf("CONNECT 127.0.0.1:%s HTTP/1.1\r\nHost: x\r\n\r\n", allowed)
	if resp := sendRaw(t, addr, req); !strings.HasPrefix(resp, "HTTP/1.1 403") {
		t.Fatalf("expected 403 for unauthenticated relay, got %q", resp)
	}

	// Allowed port with valid credential relays end to end.
	authLine, err = tunnelAuthHeaderLine(peer, tunnelForwardPurpose(allowed))
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	req = fmt.Sprintf("CONNECT 127.0.0.1:%s HTTP/1.1\r\nHost: x\r\n%s\r\n", allowed, authLine)
	if _, err := c.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	status, err := br.ReadString('\n')
	if err != nil || !strings.Contains(status, "200") {
		t.Fatalf("expected relay established, got %q (%v)", status, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\r\n" {
			break
		}
	}
	if _, err := c.Write([]byte("ping-123")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 8)
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "ping-123" {
		t.Fatalf("echo through authorised relay failed: %q %v", buf, err)
	}
}

func TestSharedListenerProbeRequiresAuth(t *testing.T) {
	peer, tc := setupSharedListenerTest(t, "1")
	addr, stop := startSharedTunnelListener(t, peer.ID, tc)
	defer stop()

	req := "CONNECT probe:1 HTTP/1.1\r\nHost: x\r\n\r\n"
	if resp := sendRaw(t, addr, req); !strings.HasPrefix(resp, "HTTP/1.1 403") {
		t.Fatalf("expected 403 for unauthenticated probe, got %q", resp)
	}
	authLine, err := tunnelAuthHeaderLine(peer, tunnelProbePurpose("1"))
	if err != nil {
		t.Fatal(err)
	}
	req = "CONNECT probe:1 HTTP/1.1\r\nHost: x\r\n" + authLine + "\r\n"
	if resp := sendRaw(t, addr, req); !strings.Contains(resp, "200") {
		t.Fatalf("expected authenticated probe to succeed, got %q", resp)
	}
}

// Loopback probes for the methods whose handshake was changed for
// fingerprinting (HTTP Upgrade key/accept, SSH algorithm order, mTLS ALPN,
// WS multiplex without custom subprotocol).
func TestFingerprintChangedMethodsLoopbackProbe(t *testing.T) {
	peer, _ := setupWSSTestEnv(t)
	cases := []struct {
		id    int
		start func(ServerPeer, TunnelConfig) (net.Listener, error)
		probe func(ServerPeer, TunnelConfig, string) MethodResult
	}{
		{23, startHTTPUpgradeServerListener, probeHTTPUpgrade},
		{13, startSSHTunnelServerListener, probeSSHTunnel},
		{20, startMTLSStreamServerListener, probeMTLSStream},
		{22, startWSMultiplexServerListener, probeWSMultiplex},
	}
	for _, c := range cases {
		var tc TunnelConfig
		for _, x := range peer.Tunnels {
			if x.ID == c.id {
				tc = x
			}
		}
		tc.ListenPort = allocateFreeTCPPort(t)
		ln, err := c.start(peer, tc)
		if err != nil {
			t.Fatalf("method %d: start listener: %v", c.id, err)
		}
		res := c.probe(peer, tc, "master-node-01")
		_ = ln.Close()
		if !res.Success {
			t.Fatalf("method %d: loopback probe failed: %s", c.id, res.ErrorReason)
		}
	}
}

// The real clients of methods 04, 06 and 08 (TCP fallback) must authenticate
// against the shared tunnel listener (probe + parity sync): 04 with the HTTP
// CONNECT text request, 06/08 with the binary framing. 05 (ShadowTLS v3) and
// 07 (Trojan) have their own listeners, see shadowtls_test.go / trojan_test.go.
func TestSharedListenerRealClientsAuthenticate(t *testing.T) {
	peer, _ := setupWSSTestEnv(t)
	type probeFn func(ServerPeer, TunnelConfig, string) MethodResult
	cases := []struct {
		id    int
		probe probeFn
	}{
		{4, probeHTTPConnect},
		{6, probeTCPRelay},
		{8, probeQUICTCPFallback},
	}
	for _, c := range cases {
		var tc TunnelConfig
		for _, x := range peer.Tunnels {
			if x.ID == c.id {
				tc = x
			}
		}
		raw, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ln := raw
		if c.id != 6 {
			protos := []string{"http/1.1"}
			if c.id == 8 {
				protos = quicTCPFallbackALPN
			}
			ln = tls.NewListener(raw, &tls.Config{Certificates: []tls.Certificate{localCert}, MinVersion: tls.VersionTLS12, NextProtos: protos})
		}
		tc.ListenPort = ln.Addr().(*net.TCPAddr).Port
		go acceptTunnelServerLoop(ln, peer.ID, tc)

		res := c.probe(peer, tc, "master-node-01")
		if !res.Success {
			_ = ln.Close()
			t.Fatalf("method %d: authenticated probe failed: %s", c.id, res.ErrorReason)
		}
		syncOK := false
		if c.id == 8 { // QUIC is not listening here: exercise the TCP fallback sync directly
			syncOK = pushQUICTCPFallbackParitySync(peer, tc, 5)
		} else {
			syncOK = pushParitySyncOverMethod(peer, tc, 5)
		}
		if !syncOK {
			_ = ln.Close()
			t.Fatalf("method %d: authenticated parity sync failed", c.id)
		}
		_ = ln.Close()
	}
}
