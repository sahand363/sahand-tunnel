package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"sync"
	"testing"
	"time"
)

func startLPTestServer(t *testing.T, peer ServerPeer, tc TunnelConfig) {
	t.Helper()
	ln, err := startHTTPLongPollingServerListener(peer, tc)
	if err != nil {
		t.Fatalf("startHTTPLongPollingServerListener: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
}

func lpTestClient(t *testing.T, peer ServerPeer, tc TunnelConfig) *lpClient {
	t.Helper()
	hc := lpNewHTTPClient(peer, tc)
	t.Cleanup(hc.CloseIdleConnections)
	return newLPClient(hc, peer, tc)
}

// lpRawOpen sends an open request with an arbitrary bearer token.
func lpRawOpen(t *testing.T, c *lpClient, sid, route, token string, payload []byte) (int, []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	body := append([]byte(route+"\n"), payload...)
	req, err := c.newReq(ctx, http.MethodPost, c.base+"/"+sid, body, token)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	return resp.StatusCode, b
}

func TestHTTPLongPollingTrafficRoundTrip(t *testing.T) {
	peer, tc, echoPort := setupCarrierTestEnv(t, 18)
	startLPTestServer(t, peer, tc)
	addr := startCarrierEntry(t, forwardHTTPLongPollingTraffic, peer, tc, strconv.Itoa(echoPort))

	carrierEchoRoundTrip(t, addr, 512*1024)

	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			carrierEchoRoundTrip(t, addr, 80*1024)
		}()
	}
	wg.Wait()
}

func TestHTTPLongPollingProbe(t *testing.T) {
	peer, tc, _ := setupCarrierTestEnv(t, 18)
	startLPTestServer(t, peer, tc)
	res := probeHTTPLongPolling(peer, tc, "")
	if !res.Success {
		t.Fatalf("probe failed: %+v", res)
	}
}

func TestHTTPLongPollingRejectsBadTokenAndReplay(t *testing.T) {
	peer, tc, echoPort := setupCarrierTestEnv(t, 18)
	startLPTestServer(t, peer, tc)
	c := lpTestClient(t, peer, tc)

	sid, _ := randomHex(16)
	bad, _ := carrierSignToken(carrierRandomKey(t), lpAuthLabel, "open|"+sid+"|"+lpRouteProbe)
	if code, _ := lpRawOpen(t, c, sid, lpRouteProbe, bad, []byte("x")); code != http.StatusUnauthorized {
		t.Fatalf("wrong key: want 401, got %d", code)
	}

	key, err := carrierPeerAuthKey(peer)
	if err != nil {
		t.Fatal(err)
	}
	// A token is bound to its session id.
	otherSID, _ := randomHex(16)
	tokOther, _ := carrierSignToken(key, lpAuthLabel, "open|"+otherSID+"|"+lpRouteProbe)
	if code, _ := lpRawOpen(t, c, sid, lpRouteProbe, tokOther, []byte("x")); code != http.StatusUnauthorized {
		t.Fatalf("sid-mismatched token: want 401, got %d", code)
	}

	good, _ := carrierSignToken(key, lpAuthLabel, "open|"+sid+"|"+lpRouteProbe)
	if code, body := lpRawOpen(t, c, sid, lpRouteProbe, good, []byte("ping")); code != http.StatusOK || string(body) != "ping" {
		t.Fatalf("valid token: got %d %q", code, body)
	}
	if code, _ := lpRawOpen(t, c, sid, lpRouteProbe, good, []byte("ping")); code != http.StatusUnauthorized {
		t.Fatalf("replayed token: want 401, got %d", code)
	}

	// Per-request session MAC: a request signed with the wrong session key is ignored.
	s, err := dialHTTPLongPollingStream(c, strconv.Itoa(echoPort))
	if err != nil {
		t.Fatalf("dial session: %v", err)
	}
	defer s.abort()
	forged := &lpClientSession{c: c, sid: s.sid, sessKey: carrierRandomKey(t), ctx: s.ctx, cancel: func() {}}
	if err := forged.sendUp(1, []byte("evil")); !errors.Is(err, errLPGone) {
		t.Fatalf("forged session MAC: want errLPGone, got %v", err)
	}
}

func TestHTTPLongPollingRefusesPortNotInForwardPorts(t *testing.T) {
	peer, tc, _ := setupCarrierTestEnv(t, 18)
	startLPTestServer(t, peer, tc)
	other, stop := startLocalTCPEchoTarget(t)
	defer stop()
	addr := startCarrierEntry(t, forwardHTTPLongPollingTraffic, peer, tc, strconv.Itoa(other))
	carrierExpectRefused(t, addr)

	c := lpTestClient(t, peer, tc)
	if _, err := dialHTTPLongPollingStream(c, strconv.Itoa(other)); err == nil {
		t.Fatalf("expected open for a non-allowed port to fail")
	}
}

func TestHTTPLongPollingParitySync(t *testing.T) {
	peer, tc, _ := setupCarrierTestEnv(t, 18)
	startLPTestServer(t, peer, tc)
	if !pushHTTPLongPollingParitySync(peer, tc, 7) {
		t.Fatalf("parity sync with the right key was not accepted")
	}

	c := lpTestClient(t, peer, tc)
	key, _ := carrierPeerAuthKey(peer)
	sid, _ := randomHex(16)
	tok, _ := carrierSignToken(key, lpAuthLabel, "open|"+sid+"|"+lpRouteSync)
	if code, _ := lpRawOpen(t, c, sid, lpRouteSync, tok, carrierForgedSyncJSON(t, peer, tc)); code != http.StatusForbidden {
		t.Fatalf("forged sync: want 403, got %d", code)
	}
	sid2, _ := randomHex(16)
	bad, _ := carrierSignToken(carrierRandomKey(t), lpAuthLabel, "open|"+sid2+"|"+lpRouteSync)
	raw, _ := json.Marshal(carrierBuildSyncPacket(peer, tc, 1))
	if code, _ := lpRawOpen(t, c, sid2, lpRouteSync, bad, raw); code != http.StatusUnauthorized {
		t.Fatalf("sync with wrong key: want 401, got %d", code)
	}
}

// Upstream packets that arrive out of order (and duplicated) are reassembled
// by sequence number before they reach the target.
func TestHTTPLongPollingOutOfOrderReassembly(t *testing.T) {
	peer, tc, echoPort := setupCarrierTestEnv(t, 18)
	startLPTestServer(t, peer, tc)
	c := lpTestClient(t, peer, tc)

	s, err := dialHTTPLongPollingStream(c, strconv.Itoa(echoPort))
	if err != nil {
		t.Fatalf("dial session: %v", err)
	}
	defer s.cancel()

	parts := [][]byte{
		bytes.Repeat([]byte("A"), 40*1024),
		bytes.Repeat([]byte("B"), 30*1024),
		bytes.Repeat([]byte("C"), 20*1024),
		[]byte("tail-D"),
	}
	order := []int{3, 1, 0, 2, 1} // seq 4, 2, 1, 3 and a duplicate of 2
	for _, idx := range order {
		if err := s.sendUp(uint64(idx+1), parts[idx]); err != nil {
			t.Fatalf("sendUp seq %d: %v", idx+1, err)
		}
	}
	if err := s.sendUp(uint64(len(parts)+1), []byte{}); err != nil { // FIN
		t.Fatalf("sendUp FIN: %v", err)
	}

	want := bytes.Join(parts, nil)
	var got []byte
	deadline := time.Now().Add(30 * time.Second)
	var n uint64 = 1
	for time.Now().Before(deadline) {
		data, finished, err := s.poll(n)
		if err != nil {
			t.Fatalf("poll %d: %v", n, err)
		}
		if finished {
			break
		}
		if len(data) == 0 {
			continue
		}
		if n == 1 {
			// A retried poll n must return the very same bytes (reliable delivery).
			again, _, err := s.poll(1)
			if err != nil || !bytes.Equal(again, data) {
				t.Fatalf("re-poll 1: got %d bytes (err %v), want %d identical bytes", len(again), err, len(data))
			}
		}
		got = append(got, data...)
		n++
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("reassembly mismatch: got %d bytes, want %d", len(got), len(want))
	}

}
