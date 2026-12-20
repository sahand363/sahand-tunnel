package main

// Tests for the BackPack-style experimental methods 31 (UDP + KCP + FEC),
// 32 (Chameleon) and 33 (TCP + PCK), all on loopback.

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	mrand "math/rand/v2"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
)

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

// startSourceTarget serves `size` random bytes to every client and reports the
// SHA-256 of what it sent on the returned channel.
func startSourceTarget(t *testing.T, size int) (int, <-chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	sums := make(chan string, 16)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				h := sha256.New()
				buf := make([]byte, 256*1024)
				left := size
				for left > 0 {
					n := len(buf)
					if n > left {
						n = left
					}
					_, _ = rand.Read(buf[:n])
					h.Write(buf[:n])
					if _, err := c.Write(buf[:n]); err != nil {
						sums <- "write-error"
						return
					}
					left -= n
				}
				sums <- hex.EncodeToString(h.Sum(nil))
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, sums
}

// downloadAndCheck reads everything from addr and compares its SHA-256 with
// what the source target sent.
func downloadAndCheck(t *testing.T, addr string, size int, sums <-chan string, timeout time.Duration) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial entry: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	h := sha256.New()
	n, err := io.Copy(h, conn)
	if err != nil {
		t.Fatalf("download: %v after %d bytes", err, n)
	}
	if int(n) != size {
		t.Fatalf("download: got %d bytes, want %d", n, size)
	}
	got := hex.EncodeToString(h.Sum(nil))
	select {
	case want := <-sums:
		if got != want {
			t.Fatalf("SHA-256 mismatch: got %s want %s", got, want)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("source did not report its hash")
	}
}

func bpSetup(t *testing.T, id int, forwardPort int) (ServerPeer, TunnelConfig) {
	t.Helper()
	peer, tc, _ := setupCarrierTestEnv(t, id)
	if !tc.Experimental || tc.Verified || !isManualOnlyMethod(id) {
		t.Fatalf("method %d must be experimental, unverified and manual-only: %+v", id, tc)
	}
	tc.ForwardPorts = strconv.Itoa(forwardPort)
	return peer, tc
}

func bpFreeUDPPort(t *testing.T) int {
	t.Helper()
	for i := 0; i < 20; i++ {
		p := allocateFreeTCPPort(t)
		uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: p})
		if err == nil {
			_ = uc.Close()
			return p
		}
	}
	t.Fatal("no free UDP port")
	return 0
}

const bigTransfer = 50 * 1024 * 1024

// ---------------------------------------------------------------------------
// Catalogue / selection
// ---------------------------------------------------------------------------

func TestBPCatalogueAndAutoSelect(t *testing.T) {
	byID := map[int]TunnelConfig{}
	for _, tc := range defaultTunnelsForServer() {
		byID[tc.ID] = tc
	}
	for _, id := range []int{31, 32, 33} {
		tc, ok := byID[id]
		if !ok || !tc.Implemented || !tc.Experimental || tc.Verified || tc.Enabled || tc.ListenPort != 28000+id {
			t.Fatalf("method %d defaults wrong: %+v", id, tc)
		}
	}
	if byID[31].KCPFEC != "10:3" || byID[33].KCPFEC != "10:3" || byID[33].PCKFlags != "PA" || byID[32].ChameleonCovers != chameleonDefaultCovers {
		t.Fatalf("new field defaults wrong")
	}
	// Enabled manual-only methods are never auto-selection candidates.
	ts := defaultTunnelsForServer()
	for i := range ts {
		ts[i].Enabled = ts[i].ID == 1 || ts[i].ID >= 31
	}
	order := sortedTunnelIndices(ts)
	if len(order) != 1 || ts[order[0]].ID != 1 {
		t.Fatalf("auto-select candidates: %v", order)
	}
	srv := &ServerPeer{Tunnels: ts}
	if inboundMaySetActive(srv, "agent", 31) || !inboundMaySetActive(srv, "agent", 1) {
		t.Fatal("manual-only method must not become active from an inbound connection")
	}
	// Invalid values are repaired by normalizeTunnels.
	bad := []TunnelConfig{{ID: 31, ListenPort: 28031, KCPFEC: "0:9"}, {ID: 32, ListenPort: 28032, ChameleonCovers: "tls"}, {ID: 33, ListenPort: 28033, PCKFlags: "P"}}
	for _, tc := range normalizeTunnels(bad) {
		switch tc.ID {
		case 31:
			if tc.KCPFEC != "10:3" {
				t.Fatalf("kcp_fec not repaired: %q", tc.KCPFEC)
			}
		case 32:
			if tc.ChameleonCovers != chameleonDefaultCovers {
				t.Fatalf("chameleon_covers not repaired: %q", tc.ChameleonCovers)
			}
		case 33:
			if tc.PCKFlags != "PA" {
				t.Fatalf("pck_flags not repaired: %q", tc.PCKFlags)
			}
		}
	}
}

func TestParseKCPFECAndPCKFlags(t *testing.T) {
	if d, p, err := parseKCPFEC("8:8"); err != nil || d != 8 || p != 8 {
		t.Fatal("8:8")
	}
	if d, p, err := parseKCPFEC(""); err != nil || d != 10 || p != 3 {
		t.Fatal("default")
	}
	for _, bad := range []string{"10", "10:0", "0:1", "a:b", "100:1"} {
		if _, _, err := parseKCPFEC(bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	f, err := parsePCKFlags("PA,A,PA,PAU")
	if err != nil || len(f) != 4 || f[1] != tcpFlagACK || f[3] != tcpFlagPSH|tcpFlagACK|tcpFlagURG {
		t.Fatalf("flags: %v %v", f, err)
	}
	for _, bad := range []string{"P", "PX", "S"} {
		if _, err := parsePCKFlags(bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
}

// ---------------------------------------------------------------------------
// Method 31: UDP + KCP + FEC
// ---------------------------------------------------------------------------

func startKCPFECTest(t *testing.T, forwardPort int) (ServerPeer, TunnelConfig) {
	t.Helper()
	peer, tc := bpSetup(t, kcpfecMethodID, forwardPort)
	tc.ListenPort = bpFreeUDPPort(t)
	ln, err := startKCPFECServerListener(peer, tc)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(func() {
		_ = ln.Close()
		stopKCPFECPeerResources(peer.ID)
	})
	return peer, tc
}

func TestKCPFECProbeSyncEcho(t *testing.T) {
	echoPort, stop := startLocalTCPEchoTarget(t)
	defer stop()
	peer, tc := startKCPFECTest(t, echoPort)
	if res := probeKCPFEC(peer, tc, ""); !res.Success {
		t.Fatalf("probe: %+v", res)
	}
	if !pushKCPFECParitySync(peer, tc, 3) {
		t.Fatal("parity sync failed")
	}
	addr := startCarrierEntry(t, forwardKCPFECTraffic, peer, tc, strconv.Itoa(echoPort))
	carrierEchoRoundTrip(t, addr, 512*1024)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); carrierEchoRoundTrip(t, addr, 128*1024) }()
	}
	wg.Wait()
}

func TestKCPFEC50MBSHA256(t *testing.T) {
	srcPort, sums := startSourceTarget(t, bigTransfer)
	peer, tc := startKCPFECTest(t, srcPort)
	addr := startCarrierEntry(t, forwardKCPFECTraffic, peer, tc, strconv.Itoa(srcPort))
	start := time.Now()
	downloadAndCheck(t, addr, bigTransfer, sums, 170*time.Second)
	t.Logf("method 31: 50 MiB in %v (%.1f MB/s)", time.Since(start), float64(bigTransfer)/1e6/time.Since(start).Seconds())
}

// lossyPacketConn drops a fraction of the outgoing datagrams.
type lossyPacketConn struct {
	net.PacketConn
	lossPermille int
	dropped      *atomic.Uint64
}

func (c *lossyPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if mrand.IntN(1000) < c.lossPermille {
		c.dropped.Add(1)
		return len(p), nil
	}
	return c.PacketConn.WriteTo(p, addr)
}

func TestKCPFECRepairsPacketLoss(t *testing.T) {
	var dropped atomic.Uint64
	kcpfecPacketConnHook = func(pc net.PacketConn, _ bool) net.PacketConn {
		return &lossyPacketConn{PacketConn: pc, lossPermille: 80, dropped: &dropped} // 8 % each way
	}
	t.Cleanup(func() { kcpfecPacketConnHook = nil })

	const size = 8 * 1024 * 1024
	srcPort, sums := startSourceTarget(t, size)
	peer, tc := startKCPFECTest(t, srcPort)
	before := kcp.DefaultSnmp.Copy()
	addr := startCarrierEntry(t, forwardKCPFECTraffic, peer, tc, strconv.Itoa(srcPort))
	downloadAndCheck(t, addr, size, sums, 120*time.Second)
	after := kcp.DefaultSnmp.Copy()
	recovered := after.FECRecovered - before.FECRecovered
	t.Logf("8%% loss: %d datagrams dropped, %d packets repaired by FEC, %d retransmits",
		dropped.Load(), recovered, after.RetransSegs-before.RetransSegs)
	if dropped.Load() == 0 {
		t.Fatal("loss simulation did not drop anything")
	}
	if recovered == 0 {
		t.Fatal("FEC repaired no packet under 8% loss")
	}
}

// erroringPacketConn makes a fraction of the sends fail with EPERM, as an
// iptables DROP in OUTPUT does.
type erroringPacketConn struct {
	net.PacketConn
	errPermille int
	failed      *atomic.Uint64
}

func (c *erroringPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if mrand.IntN(1000) < c.errPermille {
		c.failed.Add(1)
		return 0, &net.OpError{Op: "write", Net: "udp", Err: syscall.EPERM}
	}
	return c.PacketConn.WriteTo(p, addr)
}

// A failed send must count as one lost datagram, not kill the KCP session
// (found on a real server: an OUTPUT DROP rule hung every stream for 40 s).
func TestKCPFECSurvivesSendErrors(t *testing.T) {
	var failed atomic.Uint64
	kcpfecPacketConnHook = func(pc net.PacketConn, _ bool) net.PacketConn {
		return &erroringPacketConn{PacketConn: pc, errPermille: 30, failed: &failed}
	}
	t.Cleanup(func() { kcpfecPacketConnHook = nil })
	echoPort, stop := startLocalTCPEchoTarget(t)
	defer stop()
	peer, tc := startKCPFECTest(t, echoPort)
	addr := startCarrierEntry(t, forwardKCPFECTraffic, peer, tc, strconv.Itoa(echoPort))
	for i := 0; i < 3; i++ {
		carrierEchoRoundTrip(t, addr, 1024*1024)
	}
	if failed.Load() == 0 {
		t.Fatal("no send failed")
	}
}

func TestKCPFECWrongKeyIsSilent(t *testing.T) {
	echoPort, stop := startLocalTCPEchoTarget(t)
	defer stop()
	_, tc := startKCPFECTest(t, echoPort)
	c, err := net.Dial("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(tc.ListenPort)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	before := kcpfecAEADDropped.Load()
	junk := make([]byte, 200)
	_, _ = rand.Read(junk)
	_, _ = c.Write(junk)
	_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if n, _ := c.Read(make([]byte, 64)); n != 0 {
		t.Fatal("server answered an unauthenticated datagram")
	}
	if kcpfecAEADDropped.Load() == before {
		t.Fatal("unauthenticated datagram was not counted as dropped")
	}
}

func TestKCPFECForwardPortsEnforced(t *testing.T) {
	echoPort, stop := startLocalTCPEchoTarget(t)
	defer stop()
	other, stop2 := startLocalTCPEchoTarget(t)
	defer stop2()
	peer, tc := startKCPFECTest(t, echoPort)
	addr := startCarrierEntry(t, forwardKCPFECTraffic, peer, tc, strconv.Itoa(other))
	carrierExpectRefused(t, addr)
	if _, err := bpDialForward(kcpfecAuthLabel, kcpfecCarrier.dialConn, peer, tc, strconv.Itoa(other), 5*time.Second); err == nil || !strings.Contains(err.Error(), "forbidden") {
		t.Fatalf("expected forbidden, got %v", err)
	}
}

// A replayed or forged stream token is refused even on an authenticated session.
func TestBPStreamTokenRequired(t *testing.T) {
	echoPort, stop := startLocalTCPEchoTarget(t)
	defer stop()
	peer, tc := startKCPFECTest(t, echoPort)
	sess, err := bpSession(kcpfecAuthLabel, kcpfecCarrier.dialConn, peer, tc, 5*time.Second, false)
	if err != nil {
		t.Fatal(err)
	}
	st, err := sess.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	key, _ := carrierPeerAuthKey(peer)
	tok, _ := carrierSignToken(key, kcpfecAuthLabel, "probe")
	req := "forward:" + strconv.Itoa(echoPort) + " " + tok // token bound to another purpose
	var b bytes.Buffer
	_ = binary.Write(&b, binary.BigEndian, uint16(len(req)))
	b.WriteString(req)
	_, _ = st.Write(b.Bytes())
	_ = st.SetReadDeadline(time.Now().Add(5 * time.Second))
	var status [1]byte
	if _, err := io.ReadFull(st, status[:]); err != nil || status[0] != bpStatusDenied {
		t.Fatalf("expected denied status, got %v %v", status, err)
	}
}

// ---------------------------------------------------------------------------
// Method 32: Chameleon
// ---------------------------------------------------------------------------

func startChameleonTest(t *testing.T, forwardPort int, covers string) (ServerPeer, TunnelConfig) {
	t.Helper()
	peer, tc := bpSetup(t, chameleonMethodID, forwardPort)
	tc.ChameleonCovers = covers
	ln, err := startChameleonServerListener(peer, tc)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(func() {
		_ = ln.Close()
		stopChameleonPeerResources(peer.ID)
	})
	return peer, tc
}

func TestChameleonEachCoverProbeSyncEcho(t *testing.T) {
	for _, cover := range chameleonAllCovers {
		t.Run(cover, func(t *testing.T) {
			echoPort, stop := startLocalTCPEchoTarget(t)
			defer stop()
			peer, tc := startChameleonTest(t, echoPort, cover)
			if res := probeChameleon(peer, tc, ""); !res.Success {
				t.Fatalf("probe: %+v", res)
			}
			if !pushChameleonParitySync(peer, tc, 2) {
				t.Fatal("parity sync failed")
			}
			addr := startCarrierEntry(t, forwardChameleonTraffic, peer, tc, strconv.Itoa(echoPort))
			carrierEchoRoundTrip(t, addr, 700*1024)
		})
	}
}

func TestChameleon50MBSHA256(t *testing.T) {
	srcPort, sums := startSourceTarget(t, bigTransfer)
	peer, tc := startChameleonTest(t, srcPort, chameleonDefaultCovers)
	addr := startCarrierEntry(t, forwardChameleonTraffic, peer, tc, strconv.Itoa(srcPort))
	start := time.Now()
	downloadAndCheck(t, addr, bigTransfer, sums, 170*time.Second)
	t.Logf("method 32: 50 MiB in %v (%.1f MB/s)", time.Since(start), float64(bigTransfer)/1e6/time.Since(start).Seconds())
}

func TestChameleonNeverSameCoverTwice(t *testing.T) {
	covers, _ := parseChameleonCovers(chameleonDefaultCovers)
	last := ""
	seen := map[string]int{}
	for i := 0; i < 300; i++ {
		c := chameleonPickCover("test-key", covers)
		if c == last {
			t.Fatalf("cover %q chosen twice in a row", c)
		}
		last = c
		seen[c]++
	}
	if len(seen) != 3 {
		t.Fatalf("not every cover was used: %v", seen)
	}
	if c := chameleonPickCover("single", []string{"noise"}); c != "noise" {
		t.Fatal("single cover")
	}
	for i := 0; i < 50; i++ {
		if a := chameleonRotationAge(); a < 2*time.Minute || a > 30*time.Minute {
			t.Fatalf("rotation age %v outside 2–30 min", a)
		}
	}
}

func TestChameleonDemux(t *testing.T) {
	if chameleonDemux([]byte("POST /api/v2/logs")) != chameleonCoverNDJSON || chameleonDemux([]byte("GET / HTTP/1.1\r\n")) != chameleonCoverNDJSON {
		t.Fatal("http")
	}
	if chameleonDemux([]byte("Zq9-_aB3xYk2LmN0pQr")) != chameleonCoverASCII6 {
		t.Fatal("ascii6")
	}
	misses := 0
	for i := 0; i < 2000; i++ {
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		if chameleonDemux(b) != chameleonCoverNoise {
			misses++
		}
	}
	if misses > 0 {
		t.Fatalf("%d random streams misclassified", misses)
	}
	// The ascii6 cover really is printable 6-bit text.
	psk := bytes.Repeat([]byte{7}, 32)
	a := chameleonAlphabet(psk)
	if len(a) != 64 || a == chameleonAlphabetBase {
		t.Fatalf("alphabet not permuted: %q", a)
	}
	for i := 0; i < len(a); i++ {
		if !chameleonAlphabetSet[a[i]] || strings.Count(a, string(a[i])) != 1 {
			t.Fatal("alphabet is not a permutation")
		}
	}
}

// Rotation: an open stream survives while new streams move to a fresh
// connection with a different cover.
func TestChameleonRotationKeepsStreams(t *testing.T) {
	oldMin, oldMax := chameleonMinAge, chameleonMaxAge
	chameleonMinAge, chameleonMaxAge = 300*time.Millisecond, 400*time.Millisecond
	t.Cleanup(func() { chameleonMinAge, chameleonMaxAge = oldMin, oldMax })
	var mu sync.Mutex
	var dialed []string
	chameleonDialHook = func(c string) { mu.Lock(); dialed = append(dialed, c); mu.Unlock() }
	t.Cleanup(func() { chameleonDialHook = nil })

	echoPort, stop := startLocalTCPEchoTarget(t)
	defer stop()
	peer, tc := startChameleonTest(t, echoPort, chameleonDefaultCovers)
	addr := startCarrierEntry(t, forwardChameleonTraffic, peer, tc, strconv.Itoa(echoPort))

	long, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer long.Close()
	_ = long.SetDeadline(time.Now().Add(30 * time.Second))
	ping := func(i int) {
		msg := []byte("ping-" + strconv.Itoa(i))
		if _, err := long.Write(msg); err != nil {
			t.Fatalf("long stream write %d: %v", i, err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(long, got); err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("long stream echo %d: %v", i, err)
		}
	}
	ping(0)
	first := bpCurrentSession(t, chameleonAuthLabel, peer, tc)
	for i := 1; i <= 3; i++ {
		time.Sleep(450 * time.Millisecond)
		carrierEchoRoundTrip(t, addr, 64*1024) // a new stream: triggers rotation
		ping(i)                                // the long stream still works
	}
	if cur := bpCurrentSession(t, chameleonAuthLabel, peer, tc); cur == first {
		t.Fatal("session was not rotated")
	}
	if first.IsClosed() {
		t.Fatal("old session closed while its stream was still open")
	}
	_ = long.Close()
	deadline := time.Now().Add(5 * time.Second)
	for !first.IsClosed() && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
	}
	if !first.IsClosed() {
		t.Fatal("drained session was not closed after its last stream ended")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(dialed) < 3 {
		t.Fatalf("expected several rotations, got dials %v", dialed)
	}
	for i := 1; i < len(dialed); i++ {
		if dialed[i] == dialed[i-1] {
			t.Fatalf("same cover twice in a row: %v", dialed)
		}
	}
}

func bpCurrentSession(t *testing.T, label string, peer ServerPeer, tc TunnelConfig) interface{ IsClosed() bool } {
	t.Helper()
	e := bpGetPoolEntry(bpPoolKey(label, peer, tc))
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cur == nil {
		t.Fatal("no current session")
	}
	return e.cur.sess
}

func chameleonRawExchange(t *testing.T, tc TunnelConfig, req []byte) string {
	t.Helper()
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(tc.ListenPort)), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = c.Write(req)
	b, _ := io.ReadAll(c)
	return string(b)
}

func TestChameleonUnauthenticatedLooksLikeAPI(t *testing.T) {
	echoPort, stop := startLocalTCPEchoTarget(t)
	defer stop()
	_, tc := startChameleonTest(t, echoPort, chameleonDefaultCovers)

	resp := chameleonRawExchange(t, tc, []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
	if !strings.HasPrefix(resp, "HTTP/1.1 404") || !strings.Contains(resp, `"error":"not_found"`) || !strings.Contains(resp, "application/json") {
		t.Fatalf("GET /: %q", resp)
	}
	resp = chameleonRawExchange(t, tc, []byte("POST "+chameleonHTTPPath+" HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer 1.2.3\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\n\r\n"))
	if !strings.HasPrefix(resp, "HTTP/1.1 401") || !strings.Contains(resp, `"error":"unauthorized"`) {
		t.Fatalf("bad bearer: %q", resp)
	}
	var body map[string]string
	if i := strings.Index(resp, "\r\n\r\n"); i < 0 || json.Unmarshal([]byte(resp[i+4:]), &body) != nil {
		t.Fatalf("401 body is not JSON: %q", resp)
	}
}

func TestChameleonGarbageGetsNoAnswer(t *testing.T) {
	echoPort, stop := startLocalTCPEchoTarget(t)
	defer stop()
	_, tc := startChameleonTest(t, echoPort, chameleonDefaultCovers)
	for _, payload := range [][]byte{
		bytes.Repeat([]byte("QUJDREVGR0hJSktM"), 20), // looks like ascii6
		func() []byte { b := make([]byte, 400); _, _ = rand.Read(b); return b }(),
	} {
		c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(tc.ListenPort)))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = c.Write(append(payload, '\n'))
		_ = c.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
		n, err := c.Read(make([]byte, 64))
		_ = c.Close()
		var ne net.Error
		if n != 0 || !(errors.As(err, &ne) && ne.Timeout()) {
			t.Fatalf("server answered garbage: n=%d err=%v", n, err)
		}
	}
}

func TestChameleonForwardPortsEnforced(t *testing.T) {
	echoPort, stop := startLocalTCPEchoTarget(t)
	defer stop()
	other, stop2 := startLocalTCPEchoTarget(t)
	defer stop2()
	peer, tc := startChameleonTest(t, echoPort, "noise")
	addr := startCarrierEntry(t, forwardChameleonTraffic, peer, tc, strconv.Itoa(other))
	carrierExpectRefused(t, addr)
}

func TestChameleonNDJSONWireIsLogLines(t *testing.T) {
	// Client side of the cover only: every write is one chunk = one NDJSON line.
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	cv := newChameleonNDJSONCover(a, a, "agent")
	go func() { _, _ = cv.Write([]byte{0, 1, 2, 250}) }()
	br := bufio.NewReader(b)
	sizeLine, _ := br.ReadString('\n')
	n, err := strconv.ParseInt(strings.TrimSpace(sizeLine), 16, 32)
	if err != nil {
		t.Fatal(err)
	}
	line := make([]byte, n)
	if _, err := io.ReadFull(br, line); err != nil {
		t.Fatal(err)
	}
	var ll chameleonLogLine
	if json.Unmarshal(line, &ll) != nil || ll.Service != "agent" || ll.Payload != "AAEC+g==" || line[len(line)-1] != '\n' {
		t.Fatalf("not an NDJSON log line: %q", line)
	}
}

// ---------------------------------------------------------------------------
// Method 33: TCP + PCK over an in-memory segment link (no root needed)
// ---------------------------------------------------------------------------

type memNet struct {
	mu        sync.Mutex
	ports     map[uint16]*memLink
	lossPerm  int
	flagsSeen map[byte]int
	segs      atomic.Uint64
}

type memLink struct {
	n      *memNet
	port   uint16
	in     chan []byte
	closed chan struct{}
	once   sync.Once
}

func (n *memNet) open(port uint16) (pckLink, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if _, busy := n.ports[port]; busy {
		return nil, errors.New("port busy")
	}
	l := &memLink{n: n, port: port, in: make(chan []byte, 4096), closed: make(chan struct{})}
	n.ports[port] = l
	return l, nil
}

func (l *memLink) Send(pkt []byte, dst net.IP) error {
	s, err := decodePCKPacket(pkt)
	if err != nil {
		return err
	}
	l.n.segs.Add(1)
	l.n.mu.Lock()
	l.n.flagsSeen[s.Flags]++
	to := l.n.ports[s.DstPort]
	loss := l.n.lossPerm
	l.n.mu.Unlock()
	if to == nil || (loss > 0 && mrand.IntN(1000) < loss) {
		return nil
	}
	select {
	case to.in <- append([]byte(nil), pkt...):
	default: // queue full: dropped like a congested link
	}
	return nil
}

func (l *memLink) Recv(buf []byte) (int, error) {
	select {
	case p := <-l.in:
		return copy(buf, p), nil
	case <-l.closed:
		return 0, net.ErrClosed
	}
}

func (l *memLink) Close() error {
	l.once.Do(func() {
		close(l.closed)
		l.n.mu.Lock()
		delete(l.n.ports, l.port)
		l.n.mu.Unlock()
	})
	return nil
}

func installMemNet(t *testing.T, lossPerm int) *memNet {
	t.Helper()
	n := &memNet{ports: map[uint16]*memLink{}, lossPerm: lossPerm, flagsSeen: map[byte]int{}}
	old := pckLinkFactory
	pckLinkFactory = n.open
	pckSkipFirewallForTest.Store(true)
	t.Cleanup(func() {
		pckLinkFactory = old
		pckSkipFirewallForTest.Store(false)
	})
	return n
}

func TestPCKSegmentEncoding(t *testing.T) {
	src, dst := net.IPv4(10, 1, 2, 3), net.IPv4(10, 9, 8, 7)
	payload := []byte("hello segment")
	pkt, err := encodePCKPacket(pckSegment{SrcIP: src, DstIP: dst, SrcPort: 40000, DstPort: 28033, Seq: 1000, Ack: 2000,
		Flags: tcpFlagPSH | tcpFlagACK, TSVal: 77, TSEcr: 66, Payload: payload}, 4242)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkt) != 20+32+len(payload) || pkt[9] != 6 || pkt[6]&0x40 == 0 {
		t.Fatal("bad IPv4 header")
	}
	s, err := decodePCKPacket(pkt)
	if err != nil {
		t.Fatal(err)
	}
	if !s.SrcIP.Equal(src) || !s.DstIP.Equal(dst) || s.Seq != 1000 || s.Ack != 2000 || s.TSVal != 77 || s.TSEcr != 66 ||
		s.Flags != tcpFlagPSH|tcpFlagACK || !bytes.Equal(s.Payload, payload) || s.Window != pckWindow {
		t.Fatalf("round trip: %+v", s)
	}
	bad := append([]byte(nil), pkt...)
	bad[len(bad)-1] ^= 1
	if _, err := decodePCKPacket(bad); err == nil {
		t.Fatal("corrupted payload passed the TCP checksum")
	}
	rst := append([]byte(nil), pkt...)
	rst[20+13] = tcpFlagRST
	if _, err := decodePCKPacket(rst); err == nil {
		t.Fatal("RST accepted")
	}
}

// Sequence and acknowledgement numbers track the bytes exchanged.
func TestPCKSeqAckTracking(t *testing.T) {
	n := installMemNet(t, 0)
	la, _ := n.open(41001)
	lb, _ := n.open(41002)
	flags, _ := parsePCKFlags("PA,A")
	ip := net.IPv4(127, 0, 0, 1)
	a := newPCKConn(la, ip, 41001, nil, flags, nil)
	b := newPCKConn(lb, ip, 41002, nil, flags, nil)
	defer a.Close()
	defer b.Close()
	bAddr := &net.UDPAddr{IP: ip, Port: 41002}
	aAddr := &net.UDPAddr{IP: ip, Port: 41001}
	buf := make([]byte, 2048)
	if _, err := a.WriteTo(make([]byte, 100), bAddr); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.ReadFrom(buf); err != nil {
		t.Fatal(err)
	}
	_, _ = b.WriteTo(make([]byte, 50), aAddr)
	_, _, _ = a.ReadFrom(buf)
	_, _ = a.WriteTo(make([]byte, 10), bAddr)
	fa := a.flows[bAddr.String()]
	fb := b.flows[aAddr.String()]
	if fa.sndNxt-fb.rcvNxt != 10 || fb.sndNxt != fa.rcvNxt {
		t.Fatalf("seq/ack not tracking: a.snd=%d b.rcv=%d b.snd=%d a.rcv=%d", fa.sndNxt, fb.rcvNxt, fb.sndNxt, fa.rcvNxt)
	}
	if n.flagsSeen[tcpFlagPSH|tcpFlagACK] == 0 || n.flagsSeen[tcpFlagACK] == 0 {
		t.Fatalf("flag pattern PA,A not used: %v", n.flagsSeen)
	}
}

func startPCKTest(t *testing.T, forwardPort int, lossPerm int) (ServerPeer, TunnelConfig, *memNet) {
	t.Helper()
	n := installMemNet(t, lossPerm)
	peer, tc := bpSetup(t, pckMethodID, forwardPort)
	tc.PCKFlags = "PA,A,PA,PAU"
	ln, err := pckCarrier.startServer(peer, tc)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(func() {
		_ = ln.Close()
		stopPCKPeerResources(peer.ID)
	})
	return peer, tc, n
}

func TestPCKEndToEndOverMemoryLink(t *testing.T) {
	echoPort, stop := startLocalTCPEchoTarget(t)
	defer stop()
	peer, tc, n := startPCKTest(t, echoPort, 0)
	if res := probePCK(peer, tc, ""); !res.Success {
		t.Fatalf("probe: %+v", res)
	}
	if !pushPCKParitySync(peer, tc, 1) {
		t.Fatal("sync failed")
	}
	addr := startCarrierEntry(t, forwardPCKTraffic, peer, tc, strconv.Itoa(echoPort))
	carrierEchoRoundTrip(t, addr, 2*1024*1024)
	n.mu.Lock()
	defer n.mu.Unlock()
	for f := range n.flagsSeen {
		if f&tcpFlagACK == 0 || f&(tcpFlagSYN|tcpFlagRST|tcpFlagFIN) != 0 {
			t.Fatalf("unexpected flags 0x%02x on the wire", f)
		}
	}
	if n.flagsSeen[tcpFlagPSH|tcpFlagACK|tcpFlagURG] == 0 {
		t.Fatalf("PAU never sent: %v", n.flagsSeen)
	}
}

func TestPCKLossyLinkSHA256(t *testing.T) {
	const size = 8 * 1024 * 1024
	srcPort, sums := startSourceTarget(t, size)
	peer, tc, _ := startPCKTest(t, srcPort, 50) // 5 % segment loss
	addr := startCarrierEntry(t, forwardPCKTraffic, peer, tc, strconv.Itoa(srcPort))
	downloadAndCheck(t, addr, size, sums, 120*time.Second)
}

func TestPCKFirewallRules(t *testing.T) {
	r := pckRules(28033)
	if len(r) != 3 {
		t.Fatal("expected 3 rules")
	}
	joined := strings.Join(iptablesArgs("-I", r[0]), " ")
	if joined != "-t filter -I OUTPUT -p tcp --sport 28033 --tcp-flags RST RST -m comment --comment sahand-pck-28033 -j DROP" {
		t.Fatalf("rule 0: %s", joined)
	}
	if !strings.Contains(strings.Join(iptablesArgs("-D", r[1]), " "), "-t raw -D PREROUTING -p tcp --dport 28033") {
		t.Fatal("rule 1")
	}
}
