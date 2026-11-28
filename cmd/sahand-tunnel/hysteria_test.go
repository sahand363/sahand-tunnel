package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func setupHy2TestEnv(t *testing.T, obfs string) (ServerPeer, TunnelConfig) {
	t.Helper()
	peer, tc, _ := setupCarrierTestEnv(t, 29)
	tc.ListenPort = freeUDPPort(t)
	tc.Hy2Obfs = obfs
	t.Cleanup(func() { stopHysteriaPeerResources(peer.ID) })
	return peer, tc
}

func startHy2TestServer(t *testing.T, peer ServerPeer, tc TunnelConfig) *hy2Server {
	t.Helper()
	pc, err := startHysteriaServer(peer, tc)
	if err != nil {
		t.Fatalf("startHysteriaServer: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	return pc.(*hy2ServerHandle).srv
}

func hy2TestDialQUIC(t *testing.T, peer ServerPeer, tc TunnelConfig) *hy2ClientConn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := hy2DialQUIC(ctx, peer, tc)
	if err != nil {
		t.Fatalf("hy2DialQUIC: %v", err)
	}
	t.Cleanup(c.close)
	return c
}

func hy2TestCtx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestHysteriaSalamanderRoundTrip(t *testing.T) {
	key := carrierRandomKey(t)
	for _, size := range []int{1, 31, 32, 33, 1200, 1452} {
		in := make([]byte, size)
		_, _ = rand.Read(in)
		enc := make([]byte, size+hy2SaltLen)
		n, err := hy2SalamanderEncode(key, in, enc)
		if err != nil || n != size+hy2SaltLen {
			t.Fatalf("encode size %d: n=%d err=%v", size, n, err)
		}
		if size >= 16 && bytes.Equal(enc[hy2SaltLen:n], in) {
			t.Fatalf("payload not obfuscated")
		}
		dec := make([]byte, size)
		m, ok := hy2SalamanderDecode(key, enc[:n], dec)
		if !ok || m != size || !bytes.Equal(dec, in) {
			t.Fatalf("decode size %d mismatch", size)
		}
		// A different key must not recover the payload.
		wrong := make([]byte, size)
		if _, ok := hy2SalamanderDecode(carrierRandomKey(t), enc[:n], wrong); ok && size >= 16 && bytes.Equal(wrong, in) {
			t.Fatalf("wrong key decoded payload")
		}
	}
	// Two encodings of the same packet differ (fresh salt).
	in := []byte("same packet, same key")
	a := make([]byte, len(in)+hy2SaltLen)
	b := make([]byte, len(in)+hy2SaltLen)
	_, _ = hy2SalamanderEncode(key, in, a)
	_, _ = hy2SalamanderEncode(key, in, b)
	if bytes.Equal(a, b) {
		t.Fatalf("salt not random")
	}
	if _, ok := hy2SalamanderDecode(key, a[:hy2SaltLen], make([]byte, 16)); ok {
		t.Fatalf("runt packet accepted")
	}

	// PacketConn wrapper round trip over loopback UDP.
	ua, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	ub, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer ua.Close()
	defer ub.Close()
	sa, sb := newHy2SalamanderConn(ua, key), newHy2SalamanderConn(ub, key)
	msg := []byte("hello salamander")
	if _, err := sa.WriteTo(msg, ub.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	_ = sb.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2048)
	n, _, err := sb.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], msg) {
		t.Fatalf("wrapper round trip: %v %q", err, buf[:n])
	}
}

func TestHysteriaParsePortHop(t *testing.T) {
	if got := parseHy2PortHop("28100-28104"); len(got) != 5 || got[0] != 28100 || got[4] != 28104 {
		t.Fatalf("range: %v", got)
	}
	if got := parseHy2PortHop("30000, 30002-30003,30000"); len(got) != 3 {
		t.Fatalf("list: %v", got)
	}
	for _, bad := range []string{"", "abc", "5-3", "0-10", "1-70000", "1000-3000"} {
		if got := parseHy2PortHop(bad); got != nil {
			t.Fatalf("%q should be rejected, got %d ports", bad, len(got))
		}
	}
}

func TestHysteriaTrafficRoundTrip(t *testing.T) {
	for _, obfs := range []string{"salamander", "none"} {
		t.Run(obfs, func(t *testing.T) {
			peer, tc := setupHy2TestEnv(t, obfs)
			startHy2TestServer(t, peer, tc)
			addr := startCarrierEntry(t, forwardHysteriaTraffic, peer, tc, tc.ForwardPorts)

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
		})
	}
}

func TestHysteriaBandwidthNegotiationShapes(t *testing.T) {
	peer, tc := setupHy2TestEnv(t, "salamander")
	tc.Hy2UpMbps = 40
	tc.Hy2DownMbps = 80
	srv := startHy2TestServer(t, peer, tc)
	addr := startCarrierEntry(t, forwardHysteriaTraffic, peer, tc, tc.ForwardPorts)
	carrierEchoRoundTrip(t, addr, 256*1024)

	c, err := hy2GetClient(hy2TestCtx(t), peer, tc)
	if err != nil {
		t.Fatal(err)
	}
	if !c.shaped.rateLimited(c.logical) {
		t.Fatalf("client send rate not capped")
	}
	if srv.shaped.count.Load() == 0 {
		t.Fatalf("server send rate not capped")
	}
}

func TestHysteriaProbe(t *testing.T) {
	peer, tc := setupHy2TestEnv(t, "salamander")
	startHy2TestServer(t, peer, tc)
	res := probeHysteria(peer, tc, "")
	if !res.Success {
		t.Fatalf("probe failed: %+v", res)
	}

	// Probe against a closed port fails cleanly.
	tc2 := tc
	tc2.ListenPort = freeUDPPort(t)
	if res := probeHysteria(peer, tc2, ""); res.Success {
		t.Fatalf("probe to closed port succeeded")
	}
}

func TestHysteriaRejectsBadTokenAndReplay(t *testing.T) {
	peer, tc := setupHy2TestEnv(t, "salamander")
	startHy2TestServer(t, peer, tc)
	ctx := hy2TestCtx(t)

	// Wrong key.
	c := hy2TestDialQUIC(t, peer, tc)
	bad, _ := carrierSignToken(carrierRandomKey(t), hy2AuthLabel, hy2AuthPurpose)
	if err := c.authenticate(ctx, bad); !errors.Is(err, errHy2AuthRejected) || !strings.Contains(err.Error(), "404") {
		t.Fatalf("bad token: want 404 rejection, got %v", err)
	}
	if err := c.authenticate(ctx, "garbage"); !errors.Is(err, errHy2AuthRejected) {
		t.Fatalf("garbage token: want rejection, got %v", err)
	}
	// A tunnel stream on the unauthenticated connection is reset.
	if _, _, err := c.openStreamWithKey(ctx, hy2RouteProbe, carrierRandomKey(t), nil); err == nil {
		t.Fatalf("tunnel stream accepted on unauthenticated connection")
	}

	// Valid token works once, replay is rejected.
	key, _ := carrierPeerAuthKey(peer)
	good, _ := carrierSignToken(key, hy2AuthLabel, hy2AuthPurpose)
	c2 := hy2TestDialQUIC(t, peer, tc)
	if err := c2.authenticate(ctx, good); err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}
	c3 := hy2TestDialQUIC(t, peer, tc)
	if err := c3.authenticate(ctx, good); !errors.Is(err, errHy2AuthRejected) {
		t.Fatalf("replayed token: want rejection, got %v", err)
	}

	// Authenticated conn, but a stream MAC from another key is refused.
	str, status, err := c2.openStreamWithKey(ctx, hy2RouteProbe, carrierRandomKey(t), nil)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	hy2AbortStream(str)
	if status != hy2StatusUnauthorized {
		t.Fatalf("forged stream MAC: want unauthorized, got %d", status)
	}
}

func TestHysteriaMasqueradeForUnauthenticatedH3(t *testing.T) {
	// obfs=none: a stock HTTP/3 client sees an nginx-like 404.
	peer, tc := setupHy2TestEnv(t, "none")
	startHy2TestServer(t, peer, tc)

	tr := &http3.Transport{TLSClientConfig: carrierClientTLSConfig(peer, tc, []string{"h3"})}
	defer tr.Close()
	client := &http.Client{Transport: tr, Timeout: 6 * time.Second}
	for _, req := range []struct{ method, path string }{{"GET", "/"}, {"GET", "/index.html"}, {"POST", "/auth"}} {
		r, _ := http.NewRequest(req.method, "https://127.0.0.1:"+strconv.Itoa(tc.ListenPort)+req.path, nil)
		resp, err := client.Do(r)
		if err != nil {
			t.Fatalf("%s %s: %v", req.method, req.path, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound || !strings.Contains(string(body), "404 Not Found") || resp.Header.Get("Server") != "nginx" {
			t.Fatalf("%s %s: got %d %q", req.method, req.path, resp.StatusCode, body)
		}
		if resp.ProtoMajor != 3 {
			t.Fatalf("not HTTP/3: %s", resp.Proto)
		}
	}

	// obfs=salamander: the same authenticated-less GET through the obfuscated
	// socket still gets the masquerade page...
	peer2, tc2 := setupHy2TestEnv(t, "salamander")
	startHy2TestServer(t, peer2, tc2)
	c := hy2TestDialQUIC(t, peer2, tc2)
	r, _ := http.NewRequestWithContext(hy2TestCtx(t), "GET", "https://"+carrierSNI(tc2)+"/", nil)
	resp, err := c.h3.RoundTrip(r)
	if err != nil {
		t.Fatalf("salamander GET: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("salamander GET: got %d", resp.StatusCode)
	}
	// ...while a plain (non-obfuscated) QUIC client gets no answer at all.
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	conn, err := quic.DialAddr(ctx, "127.0.0.1:"+strconv.Itoa(tc2.ListenPort), carrierClientTLSConfig(peer2, tc2, []string{"h3"}), &quic.Config{})
	if err == nil {
		_ = conn.CloseWithError(0, "")
		t.Fatalf("plain QUIC handshake succeeded against a salamander server")
	}
}

func TestHysteriaRefusesPortNotInForwardPorts(t *testing.T) {
	peer, tc := setupHy2TestEnv(t, "salamander")
	startHy2TestServer(t, peer, tc)
	other, stop := startLocalTCPEchoTarget(t)
	defer stop()
	addr := startCarrierEntry(t, forwardHysteriaTraffic, peer, tc, strconv.Itoa(other))
	carrierExpectRefused(t, addr)

	c, err := hy2Dial(hy2TestCtx(t), peer, tc)
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	str, status, err := c.openStream(hy2TestCtx(t), hy2RouteTCP+strconv.Itoa(other), nil)
	if err != nil {
		t.Fatal(err)
	}
	hy2AbortStream(str)
	if status != hy2StatusForbidden {
		t.Fatalf("non-allowed port: want forbidden, got %d", status)
	}
}

func TestHysteriaParitySync(t *testing.T) {
	peer, tc := setupHy2TestEnv(t, "salamander")
	startHy2TestServer(t, peer, tc)
	if !pushHysteriaParitySync(peer, tc, 7) {
		t.Fatalf("parity sync with the right key was not accepted")
	}

	c, err := hy2Dial(hy2TestCtx(t), peer, tc)
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	status, _, err := hy2SyncExchange(hy2TestCtx(t), c, carrierForgedSyncJSON(t, peer, tc))
	if err != nil {
		t.Fatal(err)
	}
	if status != hy2StatusForbidden {
		t.Fatalf("forged sync: want forbidden, got %d", status)
	}

	// Sync over a stream with a forged MAC is refused before processing.
	raw, _ := json.Marshal(carrierBuildSyncPacket(peer, tc, 1))
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(raw)))
	str, st, err := c.openStreamWithKey(hy2TestCtx(t), hy2RouteSync, carrierRandomKey(t), append(lenBuf[:], raw...))
	if err != nil {
		t.Fatal(err)
	}
	hy2AbortStream(str)
	if st != hy2StatusUnauthorized {
		t.Fatalf("sync with forged MAC: want unauthorized, got %d", st)
	}
}

func TestHysteriaPortHopping(t *testing.T) {
	orig := hy2HopInterval
	hy2HopInterval = 100 * time.Millisecond
	t.Cleanup(func() { hy2HopInterval = orig })

	peer, tc := setupHy2TestEnv(t, "salamander")
	hops := []string{}
	seen := map[int]bool{tc.ListenPort: true}
	for len(hops) < 4 {
		p := freeUDPPort(t)
		if seen[p] {
			continue
		}
		seen[p] = true
		hops = append(hops, strconv.Itoa(p))
	}
	tc.Hy2PortHop = strings.Join(hops, ",")
	srv := startHy2TestServer(t, peer, tc)
	mp, ok := srv.base.(*hy2MultiPortConn)
	if !ok {
		t.Fatalf("server did not bind a multi-port socket")
	}

	addr := startCarrierEntry(t, forwardHysteriaTraffic, peer, tc, tc.ForwardPorts)
	carrierEchoRoundTrip(t, addr, 64*1024)
	pooled, err := hy2GetClient(hy2TestCtx(t), peer, tc)
	if err != nil {
		t.Fatal(err)
	}
	hopConn, ok := pooled.udp.(*hy2HopClientConn)
	if !ok {
		t.Fatalf("client is not using a hopping socket")
	}
	hopPorts := func() int {
		used := 0
		for _, p := range hops {
			n, _ := strconv.Atoi(p)
			if mp.hitsByPort()[n] > 0 {
				used++
			}
		}
		return used
	}
	if hits := mp.hitsByPort()[tc.ListenPort]; hits != 0 {
		t.Fatalf("hopping client used listen_port directly (%d packets)", hits)
	}
	// One QUIC connection must survive while its destination port changes.
	deadline := time.Now().Add(6 * time.Second)
	for hopPorts() < 3 && time.Now().Before(deadline) {
		carrierEchoRoundTrip(t, addr, 256*1024)
		time.Sleep(120 * time.Millisecond)
	}
	if hopPorts() < 3 {
		t.Fatalf("client never hopped across ports: %v", mp.hitsByPort())
	}
	again, err := hy2GetClient(hy2TestCtx(t), peer, tc)
	if err != nil || again != pooled || again.udp != hopConn {
		t.Fatalf("connection was re-dialled instead of surviving hops (err=%v)", err)
	}

	if res := probeHysteria(peer, tc, ""); !res.Success {
		t.Fatalf("probe with hopping failed: %+v", res)
	}
}
