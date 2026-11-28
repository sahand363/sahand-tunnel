package main

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// Harness: the master talks UDP straight to the agent's authoritative DNS
// server on loopback (DNSResolver "direct"), no recursive resolver involved.
// ---------------------------------------------------------------------------

// dnsFreeUDPTCPPort returns a port free for both UDP and TCP on loopback.
func dnsFreeUDPTCPPort(t *testing.T) int {
	t.Helper()
	for i := 0; i < 50; i++ {
		u, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero})
		if err != nil {
			continue
		}
		port := u.LocalAddr().(*net.UDPAddr).Port
		l, err := net.Listen("tcp", net.JoinHostPort("0.0.0.0", strconv.Itoa(port)))
		_ = u.Close()
		if err != nil {
			continue
		}
		_ = l.Close()
		return port
	}
	t.Fatal("no free UDP+TCP port")
	return 0
}

func setupDNSTestEnv(t *testing.T) (ServerPeer, TunnelConfig, int) {
	t.Helper()
	peer, tc, echoPort := setupCarrierTestEnv(t, 16)
	if !tc.Implemented {
		t.Fatalf("method 16 must be implemented")
	}
	tc.ListenPort = dnsFreeUDPTCPPort(t)
	tc.DNSDomain = "t.example.com"
	tc.DNSResolver = "direct"
	t.Cleanup(func() { stopDNSTransportPeerResources(peer.ID) })
	return peer, tc, echoPort
}

func startDNSTestServer(t *testing.T, peer ServerPeer, tc TunnelConfig) {
	t.Helper()
	pc, ln := startDNSTransportServer(peer, tc)
	if pc == nil || ln == nil {
		t.Fatalf("startDNSTransportServer: udp=%v tcp=%v", pc, ln)
	}
	t.Cleanup(func() {
		_ = pc.Close()
		_ = ln.Close()
	})
}

// dnsRawStream opens a smux stream on a fresh session and sends an arbitrary
// route/token header, then a framed payload and FIN, and returns whatever comes
// back (nil + error when the server drops the stream).
func dnsRawStream(t *testing.T, peer ServerPeer, tc TunnelConfig, route, token string, payload []byte) ([]byte, error) {
	t.Helper()
	sess, err := dnsDialSession(peer, tc)
	if err != nil {
		t.Fatalf("dial session: %v", err)
	}
	defer sess.Close()
	st, err := sess.mux.OpenStream()
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	defer st.Close()
	if err := dnsWriteStreamHeader(st, route, token); err != nil {
		t.Fatalf("write header: %v", err)
	}
	_ = st.SetDeadline(time.Now().Add(20 * time.Second))
	fs := newDNSFramedStream(st)
	if _, err := fs.Write(payload); err != nil {
		return nil, err
	}
	_ = fs.CloseWrite()
	return io.ReadAll(fs)
}

// ---------------------------------------------------------------------------
// Traffic
// ---------------------------------------------------------------------------

func TestDNSTunnelTrafficRoundTrip(t *testing.T) {
	peer, tc, echoPort := setupDNSTestEnv(t)
	startDNSTestServer(t, peer, tc)
	addr := startCarrierEntry(t, forwardDNSTransportTraffic, peer, tc, strconv.Itoa(echoPort))

	carrierEchoRoundTrip(t, addr, 64*1024)

	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			carrierEchoRoundTrip(t, addr, 64*1024)
		}()
	}
	wg.Wait()
}

func TestDNSTunnelTrafficOverTCPDNS(t *testing.T) {
	peer, tc, echoPort := setupDNSTestEnv(t)
	startDNSTestServer(t, peer, tc)
	tc.DNSResolver = "tcp:127.0.0.1:" + strconv.Itoa(tc.ListenPort)
	addr := startCarrierEntry(t, forwardDNSTransportTraffic, peer, tc, strconv.Itoa(echoPort))
	carrierEchoRoundTrip(t, addr, 16*1024)
}

func TestDNSTunnelProbe(t *testing.T) {
	peer, tc, _ := setupDNSTestEnv(t)
	startDNSTestServer(t, peer, tc)
	res := probeDNSTransport(peer, tc, "")
	if !res.Success {
		t.Fatalf("probe failed: %+v", res)
	}
	if got := probeSingleMethod(peer, tc); !got.Success {
		t.Fatalf("probeSingleMethod failed: %+v", got)
	}
}

func TestDNSTunnelRejectsBadTokenAndReplay(t *testing.T) {
	peer, tc, _ := setupDNSTestEnv(t)
	startDNSTestServer(t, peer, tc)

	bad, _ := carrierSignToken(carrierRandomKey(t), dnsAuthLabel, dnsRouteProbe)
	if out, err := dnsRawStream(t, peer, tc, dnsRouteProbe, bad, []byte("ping")); err == nil || len(out) > 0 {
		t.Fatalf("wrong key: expected the stream to be dropped, got %q err=%v", out, err)
	}

	key, err := carrierPeerAuthKey(peer)
	if err != nil {
		t.Fatal(err)
	}
	// A token is bound to its route.
	tokSync, _ := carrierSignToken(key, dnsAuthLabel, dnsRouteSync)
	if out, err := dnsRawStream(t, peer, tc, dnsRouteProbe, tokSync, []byte("ping")); err == nil || len(out) > 0 {
		t.Fatalf("route-mismatched token: expected drop, got %q err=%v", out, err)
	}

	good, _ := carrierSignToken(key, dnsAuthLabel, dnsRouteProbe)
	out, err := dnsRawStream(t, peer, tc, dnsRouteProbe, good, []byte("ping"))
	if err != nil || string(out) != "ping" {
		t.Fatalf("valid token: got %q err=%v", out, err)
	}
	if out, err := dnsRawStream(t, peer, tc, dnsRouteProbe, good, []byte("ping")); err == nil || len(out) > 0 {
		t.Fatalf("replayed token: expected drop, got %q err=%v", out, err)
	}

}

func TestDNSTunnelRefusesPortNotInForwardPorts(t *testing.T) {
	peer, tc, _ := setupDNSTestEnv(t)
	startDNSTestServer(t, peer, tc)
	other, stop := startLocalTCPEchoTarget(t)
	defer stop()
	addr := startCarrierEntry(t, forwardDNSTransportTraffic, peer, tc, strconv.Itoa(other))
	carrierExpectRefused(t, addr)

	key, _ := carrierPeerAuthKey(peer)
	route := dnsRouteTCP + strconv.Itoa(other)
	tok, _ := carrierSignToken(key, dnsAuthLabel, route)
	if out, err := dnsRawStream(t, peer, tc, route, tok, []byte("hello")); err == nil || len(out) > 0 {
		t.Fatalf("non-allowed port: expected drop, got %q err=%v", out, err)
	}
}

func TestDNSTunnelParitySync(t *testing.T) {
	peer, tc, _ := setupDNSTestEnv(t)
	startDNSTestServer(t, peer, tc)
	if !pushDNSTransportParitySync(peer, tc, 7) {
		t.Fatalf("parity sync with the right key was not accepted")
	}
	if !pushParitySyncOverMethod(peer, tc, 7) {
		t.Fatalf("pushParitySyncOverMethod(16) was not accepted")
	}

	key, _ := carrierPeerAuthKey(peer)
	tok, _ := carrierSignToken(key, dnsAuthLabel, dnsRouteSync)
	if out, err := dnsRawStream(t, peer, tc, dnsRouteSync, tok, carrierForgedSyncJSON(t, peer, tc)); err == nil || len(out) > 0 {
		t.Fatalf("forged sync: expected refusal, got %q err=%v", out, err)
	}

	bad, _ := carrierSignToken(carrierRandomKey(t), dnsAuthLabel, dnsRouteSync)
	raw, _ := json.Marshal(carrierBuildSyncPacket(peer, tc, 1))
	if out, err := dnsRawStream(t, peer, tc, dnsRouteSync, bad, raw); err == nil || len(out) > 0 {
		t.Fatalf("sync with wrong key: expected refusal, got %q err=%v", out, err)
	}
}

// ---------------------------------------------------------------------------
// DNS protocol robustness
// ---------------------------------------------------------------------------

func dnsTestBuildPlainQuery(txID uint16, name string, qtype uint16) []byte {
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], txID)
	binary.BigEndian.PutUint16(hdr[2:4], dnsFlagsStandardQuery)
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	out := append([]byte(nil), hdr[:]...)
	out = append(out, encodeDNSQName(name)...)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], dnsClassINet)
	return append(out, tail[:]...)
}

func dnsTestUDPExchange(t *testing.T, port int, q []byte) []byte {
	t.Helper()
	c, err := net.Dial("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write(q); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		return nil
	}
	return buf[:n]
}

func dnsTestRcode(t *testing.T, resp []byte, txID uint16) uint16 {
	t.Helper()
	if len(resp) < 12 {
		t.Fatalf("short/no response: %x", resp)
	}
	if got := binary.BigEndian.Uint16(resp[0:2]); got != txID {
		t.Fatalf("txid mismatch: got %d want %d", got, txID)
	}
	flags := binary.BigEndian.Uint16(resp[2:4])
	if flags&dnsFlagResponse == 0 {
		t.Fatalf("QR bit not set")
	}
	return flags & 0x000F
}

func TestDNSTunnelMalformedAndForeignQueries(t *testing.T) {
	peer, tc, _ := setupDNSTestEnv(t)
	startDNSTestServer(t, peer, tc)
	port := tc.ListenPort

	// Foreign domain -> REFUSED (we are not authoritative for it).
	if rc := dnsTestRcode(t, dnsTestUDPExchange(t, port, dnsTestBuildPlainQuery(0x1111, "www.google.com", dnsTypeTXT)), 0x1111); rc != dnsRcodeRefused {
		t.Fatalf("foreign domain: rcode %d, want REFUSED", rc)
	}
	// A suffix that only looks similar is still foreign.
	if rc := dnsTestRcode(t, dnsTestUDPExchange(t, port, dnsTestBuildPlainQuery(0x1112, "aaaa.xt.example.com", dnsTypeTXT)), 0x1112); rc != dnsRcodeRefused {
		t.Fatalf("look-alike domain: rcode %d, want REFUSED", rc)
	}
	// Our zone, undecodable data label -> NXDOMAIN.
	if rc := dnsTestRcode(t, dnsTestUDPExchange(t, port, dnsTestBuildPlainQuery(0x2222, "not-base32!.t.example.com", dnsTypeTXT)), 0x2222); rc != dnsRcodeNXDomain {
		t.Fatalf("bad data label: rcode %d, want NXDOMAIN", rc)
	}
	// Zone apex (no data) and a too-short client id -> NXDOMAIN.
	if rc := dnsTestRcode(t, dnsTestUDPExchange(t, port, dnsTestBuildPlainQuery(0x3333, "t.example.com", dnsTypeA())), 0x3333); rc != dnsRcodeNXDomain {
		t.Fatalf("apex: rcode %d, want NXDOMAIN", rc)
	}
	if rc := dnsTestRcode(t, dnsTestUDPExchange(t, port, dnsTestBuildPlainQuery(0x3334, "mfrgg.t.example.com", dnsTypeTXT)), 0x3334); rc != dnsRcodeNXDomain {
		t.Fatalf("short client id: rcode %d, want NXDOMAIN", rc)
	}
	// Header claiming a question that is not there -> FORMERR.
	var hdrOnly [12]byte
	binary.BigEndian.PutUint16(hdrOnly[0:2], 0x4444)
	binary.BigEndian.PutUint16(hdrOnly[4:6], 1)
	if rc := dnsTestRcode(t, dnsTestUDPExchange(t, port, hdrOnly[:]), 0x4444); rc != dnsRcodeFormErr {
		t.Fatalf("missing question: rcode %d, want FORMERR", rc)
	}
	// Truncated label inside the question -> FORMERR.
	trunc := dnsTestBuildPlainQuery(0x4445, "abc.t.example.com", dnsTypeTXT)
	trunc = trunc[:14]
	if rc := dnsTestRcode(t, dnsTestUDPExchange(t, port, trunc), 0x4445); rc != dnsRcodeFormErr {
		t.Fatalf("truncated label: rcode %d, want FORMERR", rc)
	}
	// Garbage shorter than a header and a DNS *response* are dropped silently.
	if resp := dnsTestUDPExchange(t, port, []byte{1, 2, 3, 4, 5}); resp != nil {
		t.Fatalf("garbage got a reply: %x", resp)
	}
	respLike := dnsTestBuildPlainQuery(0x5555, "x.t.example.com", dnsTypeTXT)
	binary.BigEndian.PutUint16(respLike[2:4], dnsFlagsStandardResponse)
	if resp := dnsTestUDPExchange(t, port, respLike); resp != nil {
		t.Fatalf("response packet got a reply: %x", resp)
	}

	// Over TCP DNS the same rules apply.
	c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if err := writeRFC1035TCPMessage(c, dnsTestBuildPlainQuery(0x6666, "example.org", dnsTypeTXT)); err != nil {
		t.Fatal(err)
	}
	resp, err := readRFC1035TCPMessage(c)
	if err != nil {
		t.Fatalf("tcp read: %v", err)
	}
	if rc := dnsTestRcode(t, resp, 0x6666); rc != dnsRcodeRefused {
		t.Fatalf("tcp foreign: rcode %d, want REFUSED", rc)
	}
	_, _ = c.Write([]byte{0xff, 0xff, 0x00}) // bogus length prefix, then hang up
	_ = c.Close()

	// The server is still healthy afterwards.
	if res := probeDNSTransport(peer, tc, ""); !res.Success {
		t.Fatalf("probe after malformed traffic failed: %+v", res)
	}
}

func dnsTypeA() uint16 { return 1 }

func TestDNSTunnelWireCodec(t *testing.T) {
	domain := "t.example.com"
	id := []byte("12345678")
	payload := make([]byte, dnsUpstreamRawCapacity(domain)-len(id)-dnsQueryNonceLen)
	for i := range payload {
		payload[i] = byte(i * 7)
	}
	q := dnsBuildQuery(0xabcd, domain, id, payload)
	_, next, err := dnsReadName(q, 12)
	if err != nil {
		t.Fatal(err)
	}
	if next-12 > 255 {
		t.Fatalf("qname too long: %d", next-12)
	}
	if q2 := dnsBuildQuery(0xabcd, domain, id, nil); string(q2) == string(dnsBuildQuery(0xabcd, domain, id, nil)) {
		t.Fatalf("identical poll queries: QNAME nonce missing")
	}
	pq, rc, ok := dnsParseQuery(q, domain)
	if !ok || rc != dnsRcodeNoError {
		t.Fatalf("parse: rc=%d", rc)
	}
	if string(pq.clientID) != string(id) || string(pq.payload) != string(payload) {
		t.Fatalf("payload mismatch")
	}
	if pq.ednsSize != int(dnsEDNSPayloadMax) {
		t.Fatalf("edns size %d", pq.ednsSize)
	}
	// Upper-cased by a resolver (0x20 randomisation) still decodes.
	upper := append([]byte(nil), q...)
	for i := 12; i < next; i++ {
		if upper[i] >= 'a' && upper[i] <= 'z' && i%2 == 0 {
			upper[i] -= 32
		}
	}
	if pq2, _, ok := dnsParseQuery(upper, domain); !ok || string(pq2.payload) != string(payload) {
		t.Fatalf("mixed-case query did not decode")
	}

	dgrams := [][]byte{[]byte("one"), make([]byte, 300), []byte("three")}
	resp := dnsBuildResponse(pq.txID, pq.questionWire, dnsRcodeNoError, dnsPackDatagrams(dgrams))
	body, err := dnsParseTXTResponse(resp)
	if err != nil {
		t.Fatal(err)
	}
	got := dnsUnpackDatagrams(body)
	if len(got) != 3 || string(got[0]) != "one" || len(got[1]) != 300 || string(got[2]) != "three" {
		t.Fatalf("datagram round trip mismatch: %d", len(got))
	}
	if budget := dnsDownstreamBudget(512, len(pq.questionWire)); budget <= 0 || budget > 512 {
		t.Fatalf("budget for 512: %d", budget)
	}
}

func TestDNSTunnelCatalogueAndSelection(t *testing.T) {
	var found bool
	for _, m := range methodCatalogue {
		if m.ID == 16 {
			found = true
			if !m.Implemented || m.Name != "DNS Tunnel (dnstt-style, slow)" {
				t.Fatalf("catalogue entry: %+v", m)
			}
		}
	}
	if !found || !isExperimentalMethod(16) {
		t.Fatalf("method 16 must be present and experimental")
	}
	tunnels := defaultTunnelsForServer()
	for _, idx := range sortedTunnelIndices(tunnels) {
		if tunnels[idx].ID == 16 {
			t.Fatalf("disabled DNS tunnel must not be auto-selected")
		}
	}
	for i := range tunnels {
		if tunnels[i].ID == 16 {
			tunnels[i].Enabled = true
		}
	}
	order := sortedTunnelIndices(tunnels)
	if tunnels[order[len(order)-1]].ID != 16 {
		t.Fatalf("enabled DNS tunnel must be the last resort")
	}
}
