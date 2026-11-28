package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
)

// ---------------------------------------------------------------------------
// Padding scheme
// ---------------------------------------------------------------------------

type anytlsRecConn struct {
	net.Conn
	mu     sync.Mutex
	writes [][]byte
}

func (c *anytlsRecConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.writes = append(c.writes, append([]byte{}, p...))
	c.mu.Unlock()
	return len(p), nil
}
func (c *anytlsRecConn) Close() error { return nil }

func (c *anytlsRecConn) sizes() []int {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]int, len(c.writes))
	for i, w := range c.writes {
		out[i] = len(w)
	}
	return out
}

func TestAnyTLSPaddingSchemeParse(t *testing.T) {
	ps, err := parseAnyTLSPaddingScheme(anytlsDefaultPaddingScheme)
	if err != nil {
		t.Fatal(err)
	}
	if ps.stop != 8 || len(ps.rules) != 8 {
		t.Fatalf("default scheme parsed wrong: stop=%d rules=%d", ps.stop, len(ps.rules))
	}
	for i := 0; i < 200; i++ {
		s1 := ps.recordSizes(1)
		if len(s1) != 1 || s1[0] < 100 || s1[0] > 400 {
			t.Fatalf("rule 1 out of range: %v", s1)
		}
		s2 := ps.recordSizes(2)
		if len(s2) != 9 || s2[0] < 400 || s2[0] > 500 || s2[1] != anytlsPaddingCheck {
			t.Fatalf("rule 2 wrong: %v", s2)
		}
	}
	semi, err := parseAnyTLSPaddingScheme(strings.ReplaceAll(anytlsDefaultPaddingScheme, "\n", ";"))
	if err != nil || semi.md5Hex() != ps.md5Hex() {
		t.Fatalf("';' separated scheme should be equivalent: %v", err)
	}
	for _, bad := range []string{"", "0=1-2", "stop=x", "stop=2\n0=5-1", "stop=2\n0=a-b", "stop=2\nfoo"} {
		if _, err := parseAnyTLSPaddingScheme(bad); err == nil {
			t.Fatalf("scheme %q should be rejected", bad)
		}
	}
	if anytlsSchemeFor(TunnelConfig{AnyTLSPadding: "garbage"}) != anytlsDefaultScheme {
		t.Fatalf("invalid scheme must fall back to the default")
	}
}

// The first `stop` writes of a session are split/padded to the scheme sizes.
func TestAnyTLSPaddingWriteSizes(t *testing.T) {
	ps, err := parseAnyTLSPaddingScheme("stop=5\n0=30-30\n1=100-100\n2=200-200,c,300-300\n3=50-50\n4=9-9,40-40")
	if err != nil {
		t.Fatal(err)
	}
	// write #0: the auth packet = 32-byte hash + uint16 + padding0.
	auth := anytlsBuildAuthPacket(make([]byte, sha256.Size), ps)
	if len(auth) != anytlsAuthLen+30 || binary.BigEndian.Uint16(auth[32:34]) != 30 {
		t.Fatalf("auth packet size %d", len(auth))
	}

	rc := &anytlsRecConn{}
	s := newAnyTLSSession(rc, nil, true, ps)
	frame := func(n int) []byte { return anytlsFrame(anytlsCmdPSH, 1, make([]byte, n)) }

	mustWrite := func(b []byte) {
		t.Helper()
		if n, err := s.writeConn(b); err != nil || n != len(b) {
			t.Fatalf("writeConn: n=%d err=%v", n, err)
		}
	}
	mustWrite(frame(10))   // #1: 17 bytes padded to 100
	mustWrite(frame(1000)) // #2: 1007 → 200 | c (more data) | 300 | rest 507
	mustWrite(frame(10))   // #3: 17 → 50
	mustWrite(frame(100))  // #4: 107 → 9 | 40 | rest 58
	mustWrite(frame(10))   // #5: past stop → 17, unpadded
	mustWrite(frame(5000)) // #6: unpadded

	want := []int{100, 200, 300, 507, 50, 9, 40, 58, 17, 5007}
	got := rc.sizes()
	if len(got) != len(want) {
		t.Fatalf("write sizes: got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("write sizes: got %v want %v", got, want)
		}
	}

	// "c" stops padding once the payload is exhausted.
	rc2 := &anytlsRecConn{}
	s2 := newAnyTLSSession(rc2, nil, true, ps)
	_, _ = s2.writeConn(frame(10)) // #1 → 100
	_, _ = s2.writeConn(frame(50)) // #2: 57 → 200, then c with nothing left → stop
	if got := rc2.sizes(); len(got) != 2 || got[0] != 100 || got[1] != 200 {
		t.Fatalf("check-mark handling: got %v", got)
	}

	// The padded byte stream must still parse back into exactly the frames
	// that were written (waste frames are discarded by the reader).
	var stream bytes.Buffer
	for _, w := range rc.writes {
		stream.Write(w)
	}
	pr, pw := net.Pipe()
	defer pr.Close()
	recv := newAnyTLSSession(pr, &stream, false, nil)
	st := recv.newStream(1)
	recv.streams[1] = st
	go func() { recv.recvLoop(); _ = pw.Close() }()
	total := 0
	buf := make([]byte, 64*1024)
	deadline := time.Now().Add(5 * time.Second)
	for total < 10+1000+10+100+10+5000 && time.Now().Before(deadline) {
		n, err := st.Read(buf)
		total += n
		if err != nil {
			break
		}
	}
	if total != 6130 {
		t.Fatalf("reader recovered %d payload bytes, want 6130", total)
	}
}

// ---------------------------------------------------------------------------
// End-to-end
// ---------------------------------------------------------------------------

func startAnyTLSTestServer(t *testing.T, peer ServerPeer, tc TunnelConfig) {
	t.Helper()
	ln, err := startAnyTLSServerListener(peer, tc)
	if err != nil {
		t.Fatalf("startAnyTLSServerListener: %v", err)
	}
	t.Cleanup(func() {
		_ = ln.Close()
		stopAnyTLSPeerResources(peer.ID)
	})
}

func setupAnyTLSTest(t *testing.T) (ServerPeer, TunnelConfig, int) {
	t.Helper()
	peer, tc, echoPort := setupCarrierTestEnv(t, anytlsMethodID)
	if tc.AnyTLSPadding != anytlsDefaultPaddingScheme || !tc.Implemented || !tc.Experimental {
		t.Fatalf("method 30 defaults wrong: %+v", tc)
	}
	startAnyTLSTestServer(t, peer, tc)
	return peer, tc, echoPort
}

func TestAnyTLSTrafficRoundTrip(t *testing.T) {
	peer, tc, echoPort := setupAnyTLSTest(t)
	addr := startCarrierEntry(t, forwardAnyTLSTraffic, peer, tc, strconv.Itoa(echoPort))

	carrierEchoRoundTrip(t, addr, 256*1024)

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			carrierEchoRoundTrip(t, addr, 128*1024)
		}()
	}
	wg.Wait()
}

func TestAnyTLSParallelStreamsOneSession(t *testing.T) {
	peer, tc, echoPort := setupAnyTLSTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sess, err := anytlsDialSession(ctx, peer, tc, anytlsSchemeFor(tc))
	if err != nil {
		t.Fatalf("dial session: %v", err)
	}
	defer sess.Close()
	go sess.recvLoop()

	const streams = 8
	const size = 256 * 1024
	var wg sync.WaitGroup
	errs := make(chan error, streams)
	for i := 0; i < streams; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			req, err := anytlsStreamRequest(peer, "forward:"+strconv.Itoa(echoPort))
			if err != nil {
				errs <- err
				return
			}
			st, err := sess.openStream(req, 10*time.Second)
			if err != nil {
				errs <- err
				return
			}
			defer st.Close()
			payload := bytes.Repeat([]byte{byte(i + 1)}, size)
			go func() {
				_, _ = st.Write(payload)
				_ = st.CloseWrite()
			}()
			got, err := io.ReadAll(st)
			if err != nil {
				errs <- err
				return
			}
			if !bytes.Equal(got, payload) {
				errs <- io.ErrUnexpectedEOF
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("parallel stream: %v", err)
	}
	if sess.isClosed() {
		t.Fatalf("session should stay open after its streams closed")
	}
}

func TestAnyTLSSessionReuse(t *testing.T) {
	peer, tc, echoPort := setupAnyTLSTest(t)
	addr := startCarrierEntry(t, forwardAnyTLSTraffic, peer, tc, strconv.Itoa(echoPort))
	carrierEchoRoundTrip(t, addr, 1024)

	pool := anytlsGetPool(peer, tc)
	waitIdle := func() *anytlsSession {
		t.Helper()
		for i := 0; i < 200; i++ {
			pool.mu.Lock()
			if len(pool.idle) == 1 {
				s := pool.idle[0]
				pool.mu.Unlock()
				return s
			}
			pool.mu.Unlock()
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("session was not returned to the idle pool")
		return nil
	}
	first := waitIdle()
	carrierEchoRoundTrip(t, addr, 1024)
	if second := waitIdle(); second != first {
		t.Fatalf("second stream did not reuse the idle session")
	}

	// idle sessions are reaped after the idle timeout
	pool.reap(time.Now().Add(2 * anytlsIdleTimeout))
	pool.mu.Lock()
	n := len(pool.idle)
	pool.mu.Unlock()
	if n != 0 || !first.isClosed() {
		t.Fatalf("idle session not reaped")
	}
}

func TestAnyTLSProbe(t *testing.T) {
	peer, tc, _ := setupAnyTLSTest(t)
	res := probeAnyTLS(peer, tc, "")
	if !res.Success {
		t.Fatalf("probe failed: %+v", res)
	}
}

func anytlsRawTLS(t *testing.T, tc TunnelConfig) *utls.UConn {
	t.Helper()
	raw, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(tc.ListenPort)), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	u := utls.UClient(raw, &utls.Config{ServerName: carrierSNI(tc), InsecureSkipVerify: true}, utls.HelloChrome_Auto)
	if err := u.Handshake(); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	if v := u.ConnectionState().Version; v != utls.VersionTLS13 {
		t.Fatalf("want TLS 1.3, got %x", v)
	}
	if p := u.ConnectionState().NegotiatedProtocol; p != "http/1.1" {
		t.Fatalf("want ALPN http/1.1, got %q", p)
	}
	return u
}

func TestAnyTLSWrongPasswordGets404(t *testing.T) {
	peer, tc, _ := setupAnyTLSTest(t)
	_ = peer

	// An AnyTLS client with the wrong password.
	u := anytlsRawTLS(t, tc)
	defer u.Close()
	wrong := sha256.Sum256([]byte("wrong-password"))
	if _, err := u.Write(anytlsBuildAuthPacket(wrong[:], anytlsSchemeFor(tc))); err != nil {
		t.Fatal(err)
	}
	resp, _ := io.ReadAll(u)
	if !strings.HasPrefix(string(resp), "HTTP/1.1 404 Not Found\r\n") || !strings.Contains(string(resp), "nginx") {
		t.Fatalf("wrong password: want an HTTP 404 page, got %q", resp)
	}

	// A plain HTTPS client (browser/scanner) sees an ordinary 404 site.
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp",
		net.JoinHostPort("127.0.0.1", strconv.Itoa(tc.ListenPort)),
		&tls.Config{InsecureSkipVerify: true, ServerName: carrierSNI(tc), NextProtos: []string{"h2", "http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	resp, _ = io.ReadAll(c)
	if !strings.HasPrefix(string(resp), "HTTP/1.1 404 Not Found\r\n") {
		t.Fatalf("plain GET: want 404, got %q", resp)
	}
}

func TestAnyTLSRefusesPortNotInForwardPorts(t *testing.T) {
	peer, tc, _ := setupAnyTLSTest(t)
	other, stop := startLocalTCPEchoTarget(t)
	defer stop()
	addr := startCarrierEntry(t, forwardAnyTLSTraffic, peer, tc, strconv.Itoa(other))
	carrierExpectRefused(t, addr)

	// Direct: an authenticated stream for a non-allowed port is rejected.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sess, err := anytlsDialSession(ctx, peer, tc, anytlsSchemeFor(tc))
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	go sess.recvLoop()
	req, _ := anytlsStreamRequest(peer, "forward:"+strconv.Itoa(other))
	if _, err := sess.openStream(req, 5*time.Second); err == nil || !strings.Contains(err.Error(), "forbidden") {
		t.Fatalf("non-allowed port: want forbidden, got %v", err)
	}
	// Bad token / replayed token on an authenticated session are refused.
	key := carrierRandomKey(t)
	tok, _ := carrierSignToken(key, anytlsAuthLabel, "probe")
	if _, err := sess.openStream([]byte("probe "+tok), 5*time.Second); err == nil || !strings.Contains(err.Error(), "unauthorized") {
		t.Fatalf("bad token: want unauthorized, got %v", err)
	}
	good, _ := anytlsStreamRequest(peer, "probe")
	st, err := sess.openStream(good, 5*time.Second)
	if err != nil {
		t.Fatalf("valid token: %v", err)
	}
	st.Close()
	if _, err := sess.openStream(good, 5*time.Second); err == nil || !strings.Contains(err.Error(), "unauthorized") {
		t.Fatalf("replayed token: want unauthorized, got %v", err)
	}
}

func TestAnyTLSParitySync(t *testing.T) {
	peer, tc, _ := setupAnyTLSTest(t)
	if !pushAnyTLSParitySync(peer, tc, 7) {
		t.Fatalf("parity sync with the right key was not accepted")
	}

	// Forged peer identity inside an authenticated stream: no response.
	out, err := anytlsOneShot(peer, tc, "sync", carrierForgedSyncJSON(t, peer, tc), anytlsMaxSyncBody, 6*time.Second)
	if err == nil && len(out) > 0 {
		var sr SyncResponse
		_ = json.Unmarshal(out, &sr)
		t.Fatalf("forged sync got a response (ok=%v): %q", sr.OK, out)
	}

	// Sync stream token signed with a wrong key on an authenticated session.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sess, err := anytlsDialSession(ctx, peer, tc, anytlsSchemeFor(tc))
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	go sess.recvLoop()
	badTok, _ := carrierSignToken(carrierRandomKey(t), anytlsAuthLabel, "sync")
	if _, err := sess.openStream([]byte("sync "+badTok), 5*time.Second); err == nil || !strings.Contains(err.Error(), "unauthorized") {
		t.Fatalf("sync with wrong key: want unauthorized, got %v", err)
	}
}
