package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"sync"
	"testing"
	"time"
)

func startHTTP2TestServer(t *testing.T, peer ServerPeer, tc TunnelConfig) {
	t.Helper()
	ln, err := startHTTP2ServerListener(peer, tc)
	if err != nil {
		t.Fatalf("startHTTP2ServerListener: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
}

// h2RawStatus sends one request on route with the given bearer token and
// returns the HTTP status and body.
func h2RawStatus(t *testing.T, peer ServerPeer, tc TunnelConfig, route, token string, body []byte) (int, []byte) {
	t.Helper()
	tr := h2NewTransport(peer, tc)
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := h2NewRequest(ctx, peer, tc, route, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("h2NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	return resp.StatusCode, b
}

func TestHTTP2TrafficRoundTrip(t *testing.T) {
	peer, tc, echoPort := setupCarrierTestEnv(t, 3)
	startHTTP2TestServer(t, peer, tc)
	addr := startCarrierEntry(t, forwardHTTP2Traffic, peer, tc, strconv.Itoa(echoPort))

	carrierEchoRoundTrip(t, addr, 256*1024)

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			carrierEchoRoundTrip(t, addr, 96*1024)
		}()
	}
	wg.Wait()
}

func TestHTTP2Probe(t *testing.T) {
	peer, tc, _ := setupCarrierTestEnv(t, 3)
	startHTTP2TestServer(t, peer, tc)
	res := probeHTTP2(peer, tc, "")
	if !res.Success {
		t.Fatalf("probe failed: %+v", res)
	}
}

func TestHTTP2RejectsBadTokenAndReplay(t *testing.T) {
	peer, tc, _ := setupCarrierTestEnv(t, 3)
	startHTTP2TestServer(t, peer, tc)

	bad, _ := carrierSignToken(carrierRandomKey(t), h2AuthLabel, h2RouteProbe)
	if code, _ := h2RawStatus(t, peer, tc, h2RouteProbe, bad, []byte("x")); code != http.StatusUnauthorized {
		t.Fatalf("wrong key: want 401, got %d", code)
	}
	if code, _ := h2RawStatus(t, peer, tc, h2RouteProbe, "garbage", []byte("x")); code != http.StatusUnauthorized {
		t.Fatalf("garbage token: want 401, got %d", code)
	}

	key, err := carrierPeerAuthKey(peer)
	if err != nil {
		t.Fatal(err)
	}
	good, _ := carrierSignToken(key, h2AuthLabel, h2RouteProbe)
	code, body := h2RawStatus(t, peer, tc, h2RouteProbe, good, []byte("ping"))
	if code != http.StatusOK || string(body) != "ping" {
		t.Fatalf("valid token: got %d %q", code, body)
	}
	if code, _ := h2RawStatus(t, peer, tc, h2RouteProbe, good, []byte("ping")); code != http.StatusUnauthorized {
		t.Fatalf("replayed token: want 401, got %d", code)
	}
}

func TestHTTP2RefusesPortNotInForwardPorts(t *testing.T) {
	peer, tc, _ := setupCarrierTestEnv(t, 3)
	startHTTP2TestServer(t, peer, tc)
	other, stop := startLocalTCPEchoTarget(t)
	defer stop()
	addr := startCarrierEntry(t, forwardHTTP2Traffic, peer, tc, strconv.Itoa(other))
	carrierExpectRefused(t, addr)

	// Direct: an authenticated request for a non-allowed port gets 403.
	key, _ := carrierPeerAuthKey(peer)
	route := h2RouteTCP + strconv.Itoa(other)
	tok, _ := carrierSignToken(key, h2AuthLabel, route)
	if code, _ := h2RawStatus(t, peer, tc, route, tok, nil); code != http.StatusForbidden {
		t.Fatalf("non-allowed port: want 403, got %d", code)
	}
}

func TestHTTP2ParitySync(t *testing.T) {
	peer, tc, _ := setupCarrierTestEnv(t, 3)
	startHTTP2TestServer(t, peer, tc)
	if !pushHTTP2ParitySync(peer, tc, 7) {
		t.Fatalf("parity sync with the right key was not accepted")
	}

	key, _ := carrierPeerAuthKey(peer)
	tok, _ := carrierSignToken(key, h2AuthLabel, h2RouteSync)
	if code, _ := h2RawStatus(t, peer, tc, h2RouteSync, tok, carrierForgedSyncJSON(t, peer, tc)); code != http.StatusForbidden {
		t.Fatalf("forged sync: want 403, got %d", code)
	}
	bad, _ := carrierSignToken(carrierRandomKey(t), h2AuthLabel, h2RouteSync)
	raw, _ := json.Marshal(carrierBuildSyncPacket(peer, tc, 1))
	if code, _ := h2RawStatus(t, peer, tc, h2RouteSync, bad, raw); code != http.StatusUnauthorized {
		t.Fatalf("sync with wrong key: want 401, got %d", code)
	}
}
