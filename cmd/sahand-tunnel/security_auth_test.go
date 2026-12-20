package main

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"testing"
	"time"
)

// startSharedTunnelListener runs handleIncomingTunnelConn (the generic tunnel
// listener, now only used by the TCP fallback of 08 with binary framing, see
// tunnel_binframe_test.go) on a plain TCP socket. The HTTP CONNECT text path
// of method 04 was removed on 2026-12-17 together with its tests.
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
		if x.ID == 8 {
			tc = x
		}
	}
	if tc.ID != 8 {
		t.Fatalf("method 08 not found in default tunnels")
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
		MethodID: 8,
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

// Loopback probes for the methods whose handshake was changed for
// fingerprinting (mTLS ALPN, WS multiplex without custom subprotocol; the
// HTTP Upgrade and SSH cases went with methods 23 and 13).
func TestFingerprintChangedMethodsLoopbackProbe(t *testing.T) {
	peer, _ := setupWSSTestEnv(t)
	// Pins fail closed now: the dialer must know the listener's pin (on
	// loopback the listener uses this node's own certificate).
	stateMu.RLock()
	peer.RemoteCertPin = appCfg.CertPin
	stateMu.RUnlock()
	cases := []struct {
		id    int
		start func(ServerPeer, TunnelConfig) (net.Listener, error)
		probe func(ServerPeer, TunnelConfig, string) MethodResult
	}{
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

// The real client of the 08 TCP fallback must authenticate against the
// shared tunnel listener (probe + parity sync) with the binary framing. 05 (ShadowTLS v3) and
// 07 (Trojan) have their own listeners, see shadowtls_test.go / trojan_test.go.
func TestSharedListenerRealClientsAuthenticate(t *testing.T) {
	peer, _ := setupWSSTestEnv(t)
	type probeFn func(ServerPeer, TunnelConfig, string) MethodResult
	cases := []struct {
		id    int
		probe probeFn
	}{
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
		ln = tls.NewListener(raw, &tls.Config{Certificates: []tls.Certificate{localCert}, MinVersion: tls.VersionTLS12, NextProtos: quicTCPFallbackALPN})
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
