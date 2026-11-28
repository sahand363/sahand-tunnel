package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/webtransport-go"
)

// ---------------------------------------------------------------------------
// Method 19 — WebTransport over HTTP/3
// ---------------------------------------------------------------------------

// wtFreePort returns a loopback port number free on both UDP and TCP.
func wtFreePort(t *testing.T) int {
	t.Helper()
	for i := 0; i < 50; i++ {
		u, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero})
		if err != nil {
			t.Fatal(err)
		}
		port := u.LocalAddr().(*net.UDPAddr).Port
		l, err := net.Listen("tcp", net.JoinHostPort("0.0.0.0", strconv.Itoa(port)))
		_ = u.Close()
		if err == nil {
			_ = l.Close()
			return port
		}
	}
	t.Fatal("no port free on both UDP and TCP")
	return 0
}

func setupWTTestEnv(t *testing.T) (ServerPeer, TunnelConfig, int) {
	t.Helper()
	peer, tc, echoPort := setupCarrierTestEnv(t, 19)
	tc.ListenPort = wtFreePort(t)
	t.Cleanup(func() {
		stopWebTransportPeerResources(peer.ID)
		clearWTUDPBlocked(wtEndpoint(peer, tc))
	})
	return peer, tc, echoPort
}

func startWTTestServer(t *testing.T, peer ServerPeer, tc TunnelConfig) (net.PacketConn, net.Listener) {
	t.Helper()
	pc, ln := startWebTransportServer(peer, tc)
	if pc == nil || ln == nil {
		t.Fatalf("startWebTransportServer: udp=%v tcp=%v", pc != nil, ln != nil)
	}
	t.Cleanup(func() {
		_ = pc.Close()
		_ = ln.Close()
	})
	return pc, ln
}

func wtTestDial(t *testing.T, peer ServerPeer, tc TunnelConfig, route, token string) (*webtransport.Session, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return wtDialSessionWithToken(ctx, peer, tc, route, token)
}

func wtExpectStatus(t *testing.T, err error, want int, what string) {
	t.Helper()
	var rej *wtRejectedError
	if !errors.As(err, &rej) || rej.Status != want {
		t.Fatalf("%s: want HTTP %d, got %v", what, want, err)
	}
}

func TestWebTransportTrafficRoundTrip(t *testing.T) {
	peer, tc, echoPort := setupWTTestEnv(t)
	startWTTestServer(t, peer, tc)
	addr := startCarrierEntry(t, forwardWebTransportTraffic, peer, tc, strconv.Itoa(echoPort))

	carrierEchoRoundTrip(t, addr, 256*1024)

	// Parallel TCP connections = parallel bidi streams on one cached session.
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			carrierEchoRoundTrip(t, addr, 300*1024)
		}()
	}
	wg.Wait()

	if isWTUDPBlocked(wtEndpoint(peer, tc)) {
		t.Fatalf("traffic fell back to TCP; expected HTTP/3 WebTransport")
	}
	pc := wtGetPeerClient(peer, tc)
	pc.mu.Lock()
	nSess := len(pc.sessions)
	alpn := ""
	if pc.qconn != nil {
		alpn = pc.qconn.ConnectionState().TLS.NegotiatedProtocol
	}
	pc.mu.Unlock()
	if nSess != 1 || alpn != http3.NextProtoH3 {
		t.Fatalf("want 1 cached forward session over h3, got %d sessions, alpn %q", nSess, alpn)
	}
}

func TestWebTransportProbe(t *testing.T) {
	peer, tc, _ := setupWTTestEnv(t)
	startWTTestServer(t, peer, tc)
	res := probeWebTransport(peer, tc, "")
	if !res.Success {
		t.Fatalf("probe failed: %+v", res)
	}
	if isWTUDPBlocked(wtEndpoint(peer, tc)) {
		t.Fatalf("probe used the TCP fallback; expected HTTP/3")
	}
}

func TestWebTransportRejectsBadTokenAndReplay(t *testing.T) {
	peer, tc, _ := setupWTTestEnv(t)
	startWTTestServer(t, peer, tc)

	bad, _ := carrierSignToken(carrierRandomKey(t), wtAuthLabel, wtRouteProbe)
	_, err := wtTestDial(t, peer, tc, wtRouteProbe, bad)
	wtExpectStatus(t, err, http.StatusUnauthorized, "wrong key")

	_, err = wtTestDial(t, peer, tc, wtRouteProbe, "garbage")
	wtExpectStatus(t, err, http.StatusUnauthorized, "garbage token")

	key, err := carrierPeerAuthKey(peer)
	if err != nil {
		t.Fatal(err)
	}
	// A token for another purpose must not open a probe session.
	other, _ := carrierSignToken(key, wtAuthLabel, wtRouteSync)
	_, err = wtTestDial(t, peer, tc, wtRouteProbe, other)
	wtExpectStatus(t, err, http.StatusUnauthorized, "token bound to another purpose")

	good, _ := carrierSignToken(key, wtAuthLabel, wtRouteProbe)
	sess, err := wtTestDial(t, peer, tc, wtRouteProbe, good)
	if err != nil {
		t.Fatalf("valid token: %v", err)
	}
	_ = sess.CloseWithError(0, "")

	_, err = wtTestDial(t, peer, tc, wtRouteProbe, good)
	wtExpectStatus(t, err, http.StatusUnauthorized, "replayed token")
}

func TestWebTransportRefusesPortNotInForwardPorts(t *testing.T) {
	peer, tc, _ := setupWTTestEnv(t)
	startWTTestServer(t, peer, tc)
	other, stop := startLocalTCPEchoTarget(t)
	defer stop()
	addr := startCarrierEntry(t, forwardWebTransportTraffic, peer, tc, strconv.Itoa(other))
	carrierExpectRefused(t, addr)

	// Direct: an authenticated session for a non-allowed port gets 403
	// before any upgrade.
	key, _ := carrierPeerAuthKey(peer)
	route := wtRouteForward + strconv.Itoa(other)
	tok, _ := carrierSignToken(key, wtAuthLabel, route)
	_, err := wtTestDial(t, peer, tc, route, tok)
	wtExpectStatus(t, err, http.StatusForbidden, "non-allowed port")

	if isWTUDPBlocked(wtEndpoint(peer, tc)) {
		t.Fatalf("an HTTP-level refusal must not mark the endpoint UDP-blocked")
	}
}

func TestWebTransportParitySync(t *testing.T) {
	peer, tc, _ := setupWTTestEnv(t)
	startWTTestServer(t, peer, tc)
	if !pushWebTransportParitySync(peer, tc, 7) {
		t.Fatalf("parity sync with the right key was not accepted")
	}
	if isWTUDPBlocked(wtEndpoint(peer, tc)) {
		t.Fatalf("sync used the TCP fallback; expected HTTP/3")
	}

	key, _ := carrierPeerAuthKey(peer)
	tok, _ := carrierSignToken(key, wtAuthLabel, wtRouteSync)
	_, err := wtSyncH3(peer, tc, tok, carrierForgedSyncJSON(t, peer, tc))
	var serr *webtransport.SessionError
	if !errors.As(err, &serr) || serr.ErrorCode != wtSessionErrForbd {
		t.Fatalf("forged sync: want session closed with 0x403, got %v", err)
	}

	bad, _ := carrierSignToken(carrierRandomKey(t), wtAuthLabel, wtRouteSync)
	_, err = wtSyncH3(peer, tc, bad, carrierForgedSyncJSON(t, peer, tc))
	wtExpectStatus(t, err, http.StatusUnauthorized, "sync with wrong key")
}

// A plain HTTP/3 request (no Extended CONNECT) gets an ordinary 404 page:
// the listener is a real HTTP/3 server, not a raw QUIC protocol.
func TestWebTransportPlainHTTP3Returns404(t *testing.T) {
	peer, tc, _ := setupWTTestEnv(t)
	startWTTestServer(t, peer, tc)

	tr := &http3.Transport{
		TLSClientConfig: carrierClientTLSConfig(peer, tc, []string{http3.NextProtoH3}),
		Dial: func(ctx context.Context, _ string, tlsCfg *tls.Config, qcfg *quic.Config) (*quic.Conn, error) {
			return quic.DialAddrEarly(ctx, wtEndpoint(peer, tc), tlsCfg, qcfg)
		},
	}
	defer tr.Close()
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	for _, p := range []string{"/", wtPath(tc), "/index.html"} {
		resp, err := client.Get("https://" + net.JoinHostPort(carrierSNI(tc), strconv.Itoa(tc.ListenPort)) + p)
		if err != nil {
			t.Fatalf("GET %s: %v", p, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.ProtoMajor != 3 || resp.StatusCode != http.StatusNotFound || !bytes.Contains(body, []byte("404 Not Found")) {
			t.Fatalf("GET %s: want HTTP/3 404 page, got %s %d %q", p, resp.Proto, resp.StatusCode, body)
		}
	}
}

// With UDP unusable the client falls back to HTTP/2 over TLS on the same port.
func TestWebTransportTCPFallback(t *testing.T) {
	peer, tc, echoPort := setupWTTestEnv(t)
	udp, _ := startWTTestServer(t, peer, tc)
	_ = udp.Close() // QUIC side gone, TCP side stays

	res := probeWebTransport(peer, tc, "")
	if !res.Success {
		t.Fatalf("probe via TCP fallback failed: %+v", res)
	}
	if !isWTUDPBlocked(wtEndpoint(peer, tc)) {
		t.Fatalf("endpoint was not marked UDP-blocked")
	}
	addr := startCarrierEntry(t, forwardWebTransportTraffic, peer, tc, strconv.Itoa(echoPort))
	carrierEchoRoundTrip(t, addr, 256*1024)
	if !pushWebTransportParitySync(peer, tc, 3) {
		t.Fatalf("parity sync via TCP fallback failed")
	}
}

// UDP forwarding over WebTransport datagrams.
func TestWebTransportUDPDatagrams(t *testing.T) {
	peer, tc, echoPort := setupWTTestEnv(t)

	target, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, a, err := target.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = target.WriteToUDP(buf[:n], a)
		}
	}()
	udpPort := target.LocalAddr().(*net.UDPAddr).Port
	tc.ForwardPorts = strconv.Itoa(echoPort) + "," + strconv.Itoa(udpPort)
	startWTTestServer(t, peer, tc)

	// Entry side (the engine binds the entry on the target port number, which
	// collides with the target on loopback, so drive the manager directly).
	entry, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer entry.Close()
	mgr := newWTUDPEntryManager(peer, tc, strconv.Itoa(udpPort), entry)
	defer mgr.closeAll()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, a, err := entry.ReadFromUDP(buf)
			if err != nil {
				return
			}
			pkt := append([]byte(nil), buf[:n]...)
			mgr.handleClientPacket(a, pkt)
		}
	}()

	client, err := net.DialUDP("udp", nil, entry.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	buf := make([]byte, 2048)
	for i := 0; i < 5; i++ {
		msg := []byte("datagram-" + strconv.Itoa(i))
		ok := false
		for try := 0; try < 10 && !ok; try++ { // datagrams are unreliable: retry
			_, _ = client.Write(msg)
			_ = client.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
			n, err := client.Read(buf)
			ok = err == nil && bytes.Equal(buf[:n], msg)
		}
		if !ok {
			t.Fatalf("datagram %d was not echoed", i)
		}
	}

	// udp:<port> outside ForwardPorts is refused before upgrade.
	key, _ := carrierPeerAuthKey(peer)
	route := wtRouteUDP + "1"
	tok, _ := carrierSignToken(key, wtAuthLabel, route)
	_, err = wtTestDial(t, peer, tc, route, tok)
	wtExpectStatus(t, err, http.StatusForbidden, "udp port not allowed")
}
