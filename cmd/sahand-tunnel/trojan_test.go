package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
)

func setupTrojanTest(t *testing.T, mutate func(*TunnelConfig)) (ServerPeer, TunnelConfig, int) {
	t.Helper()
	peer, tc, echoPort := setupCarrierTestEnv(t, trojanMethodID)
	if mutate != nil {
		mutate(&tc)
	}
	ln, err := startTrojanServerListener(peer, tc)
	if err != nil {
		t.Fatalf("startTrojanServerListener: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return peer, tc, echoPort
}

// trojanRawConn opens a pinned uTLS connection and writes raw bytes.
func trojanRawConn(t *testing.T, peer ServerPeer, tc TunnelConfig, payload []byte) *utls.UConn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	u, err := trojanDialTLS(ctx, peer, tc)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	_ = u.NetConn().SetDeadline(time.Now().Add(15 * time.Second))
	if len(payload) > 0 {
		if _, err := u.Write(payload); err != nil {
			t.Fatalf("write: %v", err)
		}
	}
	return u
}

// trojanExchange sends a full header (+body), half-closes and returns the reply
// (nil when the server refused the connection).
func trojanExchange(t *testing.T, peer ServerPeer, tc TunnelConfig, port uint16, purpose, token string, body []byte) []byte {
	t.Helper()
	hash, err := trojanPasswordHashHex(peer)
	if err != nil {
		t.Fatal(err)
	}
	u := trojanRawConn(t, peer, tc, nil)
	defer u.Close()
	// A rejected request is closed by the server as soon as the header is
	// read, so a large body may hit a reset: that is a refusal, not an error.
	if _, err := u.Write(append(trojanBuildHeader(hash, port, purpose, token), body...)); err != nil {
		return nil
	}
	_ = u.CloseWrite()
	out, _ := io.ReadAll(u)
	return out
}

func TestTrojanCatalogueRow(t *testing.T) {
	var row MethodCatalogueItem
	for _, it := range methodCatalogue {
		if it.ID == 7 {
			row = it
		}
	}
	if row.Name != "Trojan (TLS + fallback)" || row.DefaultPort != 28007 || !row.Implemented {
		t.Fatalf("catalogue row 07 wrong: %+v", row)
	}
	if !slices.Contains(row.Fields, "trojan_fallback") || !slices.Contains(row.Fields, "cert_pin") {
		t.Fatalf("catalogue row 07 fields: %v", row.Fields)
	}
	if !isExperimentalMethod(7) {
		t.Fatal("method 07 must be experimental")
	}
	// Old configs keep their port/forward ports and get the new name;
	// trojan_fallback is trimmed for 07 and dropped elsewhere.
	old := defaultTunnelsForServer()
	for i := range old {
		old[i].TrojanFallback = " 127.0.0.1:8080 "
		if old[i].ID == 7 {
			old[i].Name = "TLS Stream (legacy, use TLS over TCP)"
			old[i].ListenPort = 29007
		}
	}
	for _, tc := range normalizeTunnels(old) {
		switch {
		case tc.ID == 7 && (tc.Name != row.Name || tc.ListenPort != 29007 || tc.TrojanFallback != "127.0.0.1:8080" || !tc.Experimental):
			t.Fatalf("normalized 07 wrong: %+v", tc)
		case tc.ID != 7 && tc.TrojanFallback != "":
			t.Fatalf("method %d kept trojan_fallback", tc.ID)
		}
	}
}

func TestTrojanHeaderParse(t *testing.T) {
	hash := []byte(strings.Repeat("a", trojanHashLen))
	hdr := trojanBuildHeader(hash, 4500, "forward:4500", "tok")
	full := append(append([]byte{}, hdr...), []byte("payload")...)
	req, st := trojanParse(full, hash)
	if st != trojanOK || req.port != 4500 || req.host != "127.0.0.1" || req.purpose != "forward:4500" ||
		req.token != "tok" || string(full[req.hdrLen:]) != "payload" {
		t.Fatalf("parse: state=%d req=%+v", st, req)
	}
	// Every strict prefix is "need more" — never a verdict on a partial hash.
	for i := 0; i < len(hdr); i++ {
		if _, st := trojanParse(hdr[:i], hash); st != trojanNeedMore {
			t.Fatalf("prefix %d: state %d, want need-more", i, st)
		}
	}
	wrong := append([]byte(strings.Repeat("b", trojanHashLen)), hdr[trojanHashLen:]...)
	for i := 0; i < trojanHashLen+2; i++ {
		if _, st := trojanParse(wrong[:i], hash); st != trojanNeedMore {
			t.Fatalf("wrong-hash prefix %d decided early: %d", i, st)
		}
	}
	if _, st := trojanParse(wrong, hash); st != trojanNotTrojan {
		t.Fatalf("wrong hash: state %d", st)
	}
	if _, st := trojanParse([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"), hash); st != trojanNotTrojan {
		t.Fatalf("short complete HTTP head should be a fallback: %d", st)
	}
	bad := append([]byte{}, hdr...)
	bad[trojanHashLen+3] = 0x09 // unknown ATYP
	if _, st := trojanParse(bad, hash); st != trojanNotTrojan {
		t.Fatalf("bad atyp: %d", st)
	}
	udp := append([]byte{}, hdr...)
	udp[trojanHashLen+2] = 0x03 // UDP ASSOCIATE
	if _, st := trojanParse(udp, hash); st != trojanBadAuth {
		t.Fatalf("udp associate: %d", st)
	}
	// Domain and IPv6 address types parse.
	dom := append(append([]byte{}, hash...), '\r', '\n', 1, trojanATYPDomain, 9)
	dom = append(dom, "localhost"...)
	dom = append(dom, 0x01, 0xbb, '\r', '\n', 0, 5)
	dom = append(dom, "p tok"...)
	if req, st := trojanParse(dom, hash); st != trojanOK || req.host != "localhost" || req.port != 443 {
		t.Fatalf("domain: %d %+v", st, req)
	}
	v6 := append(append([]byte{}, hash...), '\r', '\n', 1, trojanATYPIPv6)
	v6 = append(v6, net.IPv6loopback...)
	v6 = append(v6, 0, 80, '\r', '\n', 0, 5)
	v6 = append(v6, "p tok"...)
	if req, st := trojanParse(v6, hash); st != trojanOK || req.host != "::1" || req.port != 80 {
		t.Fatalf("ipv6: %d %+v", st, req)
	}
}

func TestTrojanTrafficRoundTrip(t *testing.T) {
	peer, tc, echoPort := setupTrojanTest(t, nil)
	addr := startCarrierEntry(t, forwardTrojanTraffic, peer, tc, strconv.Itoa(echoPort))

	carrierEchoRoundTrip(t, addr, 256*1024)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			carrierEchoRoundTrip(t, addr, 256*1024)
		}()
	}
	wg.Wait()
}

// A server-first exchange (no client bytes within the coalesce window) works.
func TestTrojanForwardServerFirst(t *testing.T) {
	peer, tc, _ := setupTrojanTest(t, nil)
	greet, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer greet.Close()
	go func() {
		for {
			c, err := greet.Accept()
			if err != nil {
				return
			}
			_, _ = io.WriteString(c, "220 hello\r\n")
			_ = c.Close()
		}
	}()
	gport := strconv.Itoa(greet.Addr().(*net.TCPAddr).Port)
	tc.ForwardPorts = gport
	// restart the server with the new ForwardPorts
	ln, err := startTrojanServerListener(peer, TunnelConfig{ID: tc.ID, Enabled: true, ListenPort: allocateFreeTCPPort(t), ForwardPorts: gport, CertPin: tc.CertPin, SNI: tc.SNI})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	tc.ListenPort = ln.Addr().(*net.TCPAddr).Port
	addr := startCarrierEntry(t, forwardTrojanTraffic, peer, tc, gport)
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	got, _ := io.ReadAll(c)
	if string(got) != "220 hello\r\n" {
		t.Fatalf("server-first greeting: %q", got)
	}
}

func TestTrojanProbe(t *testing.T) {
	peer, tc, _ := setupTrojanTest(t, nil)
	if res := probeTrojan(peer, tc, ""); !res.Success {
		t.Fatalf("probe failed: %+v", res)
	}
	// Engine dispatch goes to the Trojan driver.
	if res := probeSingleMethod(peer, tc); !res.Success {
		t.Fatalf("engine probe failed: %+v", res)
	}
	// Wrong pin → TLS failure.
	bad := tc
	bad.CertPin = strings.Repeat("0", 64)
	if res := probeTrojan(peer, bad, ""); res.Success || res.ErrorReason != "TLS failure" {
		t.Fatalf("wrong pin: %+v", res)
	}
}

func TestTrojanWrongPasswordGetsFallbackPage(t *testing.T) {
	peer, tc, echoPort := setupTrojanTest(t, nil)
	wrongSum := sha256.Sum224([]byte("wrong-password"))
	wrong := []byte(hex.EncodeToString(wrongSum[:]))
	key, _ := carrierPeerAuthKey(peer)
	purpose := "forward:" + strconv.Itoa(echoPort)
	tok, _ := carrierSignToken(key, trojanAuthLabel, purpose)
	u := trojanRawConn(t, peer, tc, append(trojanBuildHeader(wrong, uint16(echoPort), purpose, tok), "hello"...))
	defer u.Close()
	resp, _ := io.ReadAll(u)
	s := string(resp)
	if !strings.HasPrefix(s, "HTTP/1.1 400 Bad Request\r\n") || !strings.Contains(s, "Server: nginx\r\n") || !strings.Contains(s, "<center>nginx</center>") {
		t.Fatalf("wrong password: want nginx 400 page, got %q", s)
	}
}

func TestTrojanBrowserGetsWebPage(t *testing.T) {
	_, tc, _ := setupTrojanTest(t, nil)
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp",
		net.JoinHostPort("127.0.0.1", strconv.Itoa(tc.ListenPort)),
		&tls.Config{InsecureSkipVerify: true, ServerName: carrierSNI(tc), NextProtos: []string{"h2", "http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	cs := c.ConnectionState()
	if cs.Version != tls.VersionTLS13 {
		t.Fatalf("want TLS 1.3, got %x", cs.Version)
	}
	if cs.NegotiatedProtocol != "http/1.1" {
		t.Fatalf("want ALPN http/1.1, got %q", cs.NegotiatedProtocol)
	}
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(c)
	get := func(path string) (*http.Response, string) {
		t.Helper()
		_, _ = io.WriteString(c, "GET "+path+" HTTP/1.1\r\nHost: "+carrierSNI(tc)+"\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0\r\nAccept: text/html\r\n\r\n")
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, string(body)
	}
	resp, body := get("/")
	if resp.StatusCode != 200 || resp.Header.Get("Server") != "nginx" || !strings.Contains(body, "Welcome to nginx!") {
		t.Fatalf("GET /: %d %v %q", resp.StatusCode, resp.Header, body)
	}
	// keep-alive: a second request on the same connection
	resp, body = get("/admin")
	if resp.StatusCode != 404 || !strings.Contains(body, "404 Not Found") {
		t.Fatalf("GET /admin: %d %q", resp.StatusCode, body)
	}
}

// Fewer than 58 bytes of the correct hash must not trigger any decision.
func TestTrojanNoDecisionOnPartialHash(t *testing.T) {
	peer, tc, _ := setupTrojanTest(t, nil)
	hash, _ := trojanPasswordHashHex(peer)
	key, _ := carrierPeerAuthKey(peer)
	tok, _ := carrierSignToken(key, trojanAuthLabel, "probe")
	hdr := trojanBuildHeader(hash, uint16(tc.ListenPort), "probe", tok)

	for _, split := range []int{20, trojanHashLen + 1} {
		u := trojanRawConn(t, peer, tc, hdr[:split])
		_ = u.NetConn().SetReadDeadline(time.Now().Add(400 * time.Millisecond))
		var one [1]byte
		n, err := u.Read(one[:])
		if n != 0 {
			t.Fatalf("split %d: server answered a partial header", split)
		}
		if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
			t.Fatalf("split %d: want the server to keep waiting, got %v", split, err)
		}
		_ = u.NetConn().SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := u.Write(append(append([]byte{}, hdr[split:]...), "ping"...)); err != nil {
			t.Fatal(err)
		}
		_ = u.CloseWrite()
		out, _ := io.ReadAll(u)
		_ = u.Close()
		if string(out) != "ping" {
			t.Fatalf("split %d: completed header should echo, got %q", split, out)
		}
		tok, _ = carrierSignToken(key, trojanAuthLabel, "probe")
		hdr = trojanBuildHeader(hash, uint16(tc.ListenPort), "probe", tok)
	}
}

func TestTrojanFallbackProxy(t *testing.T) {
	up, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	go func() {
		for {
			c, err := up.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = http.ReadRequest(bufio.NewReader(c))
				_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nupstream")
			}(c)
		}
	}()
	_, tc, _ := setupTrojanTest(t, func(tc *TunnelConfig) { tc.TrojanFallback = up.Addr().String() })
	c, err := tls.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(tc.ListenPort)),
		&tls.Config{InsecureSkipVerify: true, ServerName: carrierSNI(tc)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: curl/8.0 with a longer header line\r\n\r\n")
	resp, _ := io.ReadAll(c)
	if !strings.HasSuffix(string(resp), "\r\n\r\nupstream") {
		t.Fatalf("fallback proxy: got %q", resp)
	}
}

func TestTrojanRefusesPortNotInForwardPorts(t *testing.T) {
	peer, tc, echoPort := setupTrojanTest(t, nil)
	other, stop := startLocalTCPEchoTarget(t)
	defer stop()
	addr := startCarrierEntry(t, forwardTrojanTraffic, peer, tc, strconv.Itoa(other))
	carrierExpectRefused(t, addr)

	key, _ := carrierPeerAuthKey(peer)
	// Valid token for an allowed port, but the Trojan request names another port.
	purpose := "forward:" + strconv.Itoa(echoPort)
	tok, _ := carrierSignToken(key, trojanAuthLabel, purpose)
	if out := trojanExchange(t, peer, tc, uint16(other), purpose, tok, []byte("x")); len(out) != 0 {
		t.Fatalf("request port != authorised port relayed: %q", out)
	}
	// Tunnel disabled: nothing is relayed.
	off := tc
	off.Enabled = false
	off.ListenPort = allocateFreeTCPPort(t)
	offLn, err := startTrojanServerListener(peer, off)
	if err != nil {
		t.Fatal(err)
	}
	defer offLn.Close()
	tok, _ = carrierSignToken(key, trojanAuthLabel, purpose)
	if out := trojanExchange(t, peer, off, uint16(echoPort), purpose, tok, []byte("x")); len(out) != 0 {
		t.Fatalf("disabled tunnel relayed: %q", out)
	}
	// Sanity: the same request with matching port is relayed.
	tok, _ = carrierSignToken(key, trojanAuthLabel, purpose)
	if out := trojanExchange(t, peer, tc, uint16(echoPort), purpose, tok, []byte("x")); string(out) != "x" {
		t.Fatalf("allowed port: got %q", out)
	}
}

func TestTrojanTokenReplayAndPurpose(t *testing.T) {
	peer, tc, echoPort := setupTrojanTest(t, nil)
	key, _ := carrierPeerAuthKey(peer)
	port := uint16(tc.ListenPort)

	good, _ := carrierSignToken(key, trojanAuthLabel, "probe")
	if out := trojanExchange(t, peer, tc, port, "probe", good, []byte("ping")); string(out) != "ping" {
		t.Fatalf("valid token: got %q", out)
	}
	if out := trojanExchange(t, peer, tc, port, "probe", good, []byte("ping")); len(out) != 0 {
		t.Fatalf("replayed token accepted: %q", out)
	}
	// Token bound to another purpose.
	fwd := "forward:" + strconv.Itoa(echoPort)
	probeTok, _ := carrierSignToken(key, trojanAuthLabel, "probe")
	if out := trojanExchange(t, peer, tc, uint16(echoPort), fwd, probeTok, []byte("x")); len(out) != 0 {
		t.Fatalf("wrong-purpose token accepted: %q", out)
	}
	// Token from another carrier label.
	anyTok, _ := carrierSignToken(key, anytlsAuthLabel, "probe")
	if out := trojanExchange(t, peer, tc, port, "probe", anyTok, []byte("ping")); len(out) != 0 {
		t.Fatalf("other-label token accepted: %q", out)
	}
	// Wrong key.
	badTok, _ := carrierSignToken(carrierRandomKey(t), trojanAuthLabel, "probe")
	if out := trojanExchange(t, peer, tc, port, "probe", badTok, []byte("ping")); len(out) != 0 {
		t.Fatalf("wrong-key token accepted: %q", out)
	}
	// Garbage credential.
	if out := trojanExchange(t, peer, tc, port, "probe", "1.2.3", []byte("ping")); len(out) != 0 {
		t.Fatalf("garbage token accepted: %q", out)
	}
}

func TestTrojanParitySync(t *testing.T) {
	peer, tc, _ := setupTrojanTest(t, nil)
	if !pushTrojanParitySync(peer, tc, 7) {
		t.Fatal("parity sync with the right key was not accepted")
	}
	if !pushParitySyncOverMethod(peer, tc, 7) {
		t.Fatal("engine parity sync dispatch failed")
	}
	key, _ := carrierPeerAuthKey(peer)
	tok, _ := carrierSignToken(key, trojanAuthLabel, "sync")
	if out := trojanExchange(t, peer, tc, uint16(tc.ListenPort), "sync", tok, carrierForgedSyncJSON(t, peer, tc)); len(out) != 0 {
		var sr SyncResponse
		_ = json.Unmarshal(out, &sr)
		t.Fatalf("forged sync got a response (ok=%v): %q", sr.OK, out)
	}
	badTok, _ := carrierSignToken(carrierRandomKey(t), trojanAuthLabel, "sync")
	raw, _ := json.Marshal(carrierBuildSyncPacket(peer, tc, 1))
	if out := trojanExchange(t, peer, tc, uint16(tc.ListenPort), "sync", badTok, raw); len(out) != 0 {
		t.Fatalf("sync with wrong key got a response: %q", out)
	}
	if out := trojanExchange(t, peer, tc, uint16(tc.ListenPort), "sync", tok, raw); !bytes.Equal(out, nil) {
		t.Fatalf("replayed sync token got a response: %q", out)
	}
}
