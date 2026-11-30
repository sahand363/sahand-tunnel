package main

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Binary request framing of method 06 / 08-fallback (tunnel_binframe.go).

func setupBinTunnelTest(t *testing.T, methodID int, forwardPort string) (ServerPeer, TunnelConfig) {
	t.Helper()
	peer, _ := setupWSSTestEnv(t)
	var tc TunnelConfig
	for _, x := range peer.Tunnels {
		if x.ID == methodID {
			tc = x
		}
	}
	if tc.ID != methodID {
		t.Fatalf("method %d not found", methodID)
	}
	tc.Enabled = true
	tc.ForwardPorts = forwardPort
	return peer, tc
}

// binExchange sends raw request bytes and returns everything the server wrote
// before closing.
func binExchange(t *testing.T, addr string, msg []byte) []byte {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	b, _ := io.ReadAll(c)
	return b
}

func TestBinTunnelNoTextMarkers(t *testing.T) {
	peer, _ := setupBinTunnelTest(t, 6, "1")
	msg, err := encodeBinTunnelRequest(peer, binTunnelKindForward, "8080", buildMasterTimeHeader(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{"SAHAND", "sahand", "RELAY", "QUIC", "X-Tunnel", "X-Target", "Proxy-Authorization", "Basic "} {
		if bytes.Contains(msg, []byte(marker)) {
			t.Fatalf("request contains text marker %q", marker)
		}
	}
	req, err := readBinTunnelRequest(bytes.NewReader(msg))
	if err != nil || req.Kind != binTunnelKindForward || req.Port != "8080" || !strings.HasPrefix(req.Credential, peer.ID+":") {
		t.Fatalf("round trip decode failed: %+v %v", req, err)
	}
}

func TestBinTunnelProbeAuthAndReplay(t *testing.T) {
	peer, tc := setupBinTunnelTest(t, 6, "1")
	addr, stop := startSharedTunnelListener(t, peer.ID, tc)
	defer stop()

	// Garbage / text request: silently closed.
	if resp := binExchange(t, addr, []byte("GET / HTTP/1.1\r\nX-Target-Port: probe:1\r\n\r\n")); len(resp) != 0 {
		t.Fatalf("expected silent close for text request, got %q", resp)
	}

	// Credential for another purpose (forward instead of probe): closed.
	wrong, err := encodeBinTunnelRequest(peer, binTunnelKindForward, "1", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	wrong[2] = binTunnelKindProbe // same credential, different kind -> different purpose
	if resp := binExchange(t, addr, wrong); len(resp) != 0 {
		t.Fatalf("expected silent close for purpose mismatch, got %x", resp)
	}

	msg, err := encodeBinTunnelRequest(peer, binTunnelKindProbe, "1", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp := binExchange(t, addr, msg); !bytes.Equal(resp, []byte{binTunnelStatusOK}) {
		t.Fatalf("expected OK for authenticated probe, got %x", resp)
	}
	if resp := binExchange(t, addr, msg); len(resp) != 0 {
		t.Fatalf("expected silent close for replayed probe, got %x", resp)
	}
}

func TestBinTunnelForwardPortsAndHalfClose(t *testing.T) {
	tln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tln.Close()
	go func() {
		for {
			c, err := tln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				b, _ := io.ReadAll(c)
				_, _ = c.Write(append([]byte("echo:"), b...))
			}(c)
		}
	}()
	allowed := strconv.Itoa(tln.Addr().(*net.TCPAddr).Port)
	peer, tc := setupBinTunnelTest(t, 6, allowed)
	addr, stop := startSharedTunnelListener(t, peer.ID, tc)
	defer stop()

	disallowed := "22"
	if allowed == disallowed {
		disallowed = "23"
	}
	msg, _ := encodeBinTunnelRequest(peer, binTunnelKindForward, disallowed, "", nil)
	if resp := binExchange(t, addr, msg); !bytes.Equal(resp, []byte{binTunnelStatusForbidden}) {
		t.Fatalf("expected forbidden for port outside ForwardPorts, got %x", resp)
	}

	// Allowed port: data goes through and the client's FIN reaches the target.
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	msg, _ = encodeBinTunnelRequest(peer, binTunnelKindForward, allowed, "", nil)
	if _, err := c.Write(append(msg, []byte("ping-123")...)); err != nil { // payload right behind the header
		t.Fatal(err)
	}
	_ = c.(*net.TCPConn).CloseWrite()
	resp, err := io.ReadAll(c)
	if err != nil || string(resp) != "\x00echo:ping-123" {
		t.Fatalf("forward/half-close: %q %v", resp, err)
	}

	// Traffic toggle off.
	tc.Enabled = false
	addr2, stop2 := startSharedTunnelListener(t, peer.ID, tc)
	defer stop2()
	msg, _ = encodeBinTunnelRequest(peer, binTunnelKindForward, allowed, "", nil)
	if resp := binExchange(t, addr2, msg); !bytes.Equal(resp, []byte{binTunnelStatusForbidden}) {
		t.Fatalf("expected forbidden with traffic off, got %x", resp)
	}
}

func TestBinTunnelSync(t *testing.T) {
	peer, tc := setupBinTunnelTest(t, 6, "1")
	addr, stop := startSharedTunnelListener(t, peer.ID, tc)
	defer stop()

	b64 := buildSyncB64(t, peer.ID, "bin-new-pin")
	raw, _ := base64.StdEncoding.DecodeString(b64)
	msg, err := encodeBinTunnelRequest(peer, binTunnelKindSync, "", "", raw)
	if err != nil {
		t.Fatal(err)
	}
	// Tampered payload with the original credential: closed, nothing applied.
	tampered := append([]byte(nil), msg...)
	tampered[len(tampered)-2] ^= 0x01
	before := currentRemotePin(peer.ID)
	if resp := binExchange(t, addr, tampered); len(resp) != 0 {
		t.Fatalf("expected silent close for tampered sync, got %x", resp)
	}
	if got := currentRemotePin(peer.ID); got != before {
		t.Fatalf("tampered sync applied: %q", got)
	}

	resp := binExchange(t, addr, msg)
	if len(resp) < 5 || resp[0] != binTunnelStatusOK || int(binary.BigEndian.Uint32(resp[1:5])) != len(resp)-5 {
		t.Fatalf("bad sync answer %x", resp)
	}
	var sr SyncResponse
	if err := json.Unmarshal(resp[5:], &sr); err != nil || !sr.OK {
		t.Fatalf("sync response: %s %v", resp[5:], err)
	}
	if got := currentRemotePin(peer.ID); got != "bin-new-pin" {
		t.Fatalf("authenticated sync not applied: %q", got)
	}
	if resp := binExchange(t, addr, msg); len(resp) != 0 {
		t.Fatalf("expected silent close for replayed sync, got %x", resp)
	}
}

// Method 08's TLS-over-TCP fallback: probe, sync and forward with the real
// client functions.
func TestQUICTCPFallbackBinaryFraming(t *testing.T) {
	echoPort, stopEcho := startLocalTCPEchoTarget(t)
	defer stopEcho()
	peer, tc := setupBinTunnelTest(t, 8, strconv.Itoa(echoPort))

	stateMu.RLock()
	certPEM, keyPEM, pin := appCfg.TLSCertPEM, appCfg.TLSKeyPEM, appCfg.CertPin
	stateMu.RUnlock()
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := tls.NewListener(raw, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, NextProtos: quicTCPFallbackALPN})
	defer ln.Close()
	tc.ListenPort = ln.Addr().(*net.TCPAddr).Port
	tc.CertPin = pin
	go acceptTunnelServerLoop(ln, peer.ID, tc)

	if res := probeQUICTCPFallback(peer, tc, "master-node-01"); !res.Success {
		t.Fatalf("fallback probe: %s", res.ErrorReason)
	}
	if !pushQUICTCPFallbackParitySync(peer, tc, 3) {
		t.Fatalf("fallback sync failed")
	}
	addr := startCarrierEntry(t, forwardQUICStreamTCPFallback, peer, tc, strconv.Itoa(echoPort))
	carrierEchoRoundTrip(t, addr, 200*1024)
}

func TestTCPRelayEndToEnd(t *testing.T) {
	echoPort, stopEcho := startLocalTCPEchoTarget(t)
	defer stopEcho()
	peer, tc := setupBinTunnelTest(t, 6, strconv.Itoa(echoPort))
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	tc.ListenPort = raw.Addr().(*net.TCPAddr).Port
	go acceptTunnelServerLoop(raw, peer.ID, tc)

	addr := startCarrierEntry(t, forwardTCPRelayTraffic, peer, tc, strconv.Itoa(echoPort))
	carrierEchoRoundTrip(t, addr, 200*1024)
	if !pushParitySyncOverMethod(peer, tc, 4) {
		t.Fatalf("method 06 parity sync failed")
	}
}
