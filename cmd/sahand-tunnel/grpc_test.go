package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// ---------------------------------------------------------------------------
// Shared harness for the carrier tests (methods 02, 03, 18).
// ---------------------------------------------------------------------------

// setupCarrierTestEnv prepares appCfg/localCert, a local echo target and the
// tunnel config for methodID listening on a free loopback port.
func setupCarrierTestEnv(t *testing.T, methodID int) (ServerPeer, TunnelConfig, int) {
	t.Helper()
	peer, _ := setupWSSTestEnv(t)

	stateMu.RLock()
	certPEM, keyPEM, pin := appCfg.TLSCertPEM, appCfg.TLSKeyPEM, appCfg.CertPin
	stateMu.RUnlock()
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}
	stateMu.Lock()
	origCert := localCert
	localCert = cert
	stateMu.Unlock()
	t.Cleanup(func() {
		stateMu.Lock()
		localCert = origCert
		stateMu.Unlock()
	})

	echoPort, stopEcho := startLocalTCPEchoTarget(t)
	t.Cleanup(stopEcho)

	var tc TunnelConfig
	found := false
	for _, c := range peer.Tunnels {
		if c.ID == methodID {
			tc = c
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("method %d not in default tunnels", methodID)
	}
	tc.Enabled = true
	tc.ListenPort = allocateFreeTCPPort(t)
	tc.ForwardPorts = strconv.Itoa(echoPort)
	tc.CertPin = pin
	tc.SpeedLimitMBps = ""
	return peer, tc, echoPort
}

// startCarrierEntry runs a loopback entry listener that hands every accepted
// client to fwd (the method's forward*Traffic).
func startCarrierEntry(t *testing.T, fwd func(net.Conn, ServerPeer, TunnelConfig, string), peer ServerPeer, tc TunnelConfig, targetPort string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("entry listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go fwd(c, peer, tc, targetPort)
		}
	}()
	return ln.Addr().String()
}

// carrierEchoRoundTrip pushes size random bytes through the tunnel to the echo
// target while concurrently reading the echo back, then half-closes and
// expects a clean EOF after exactly the same bytes.
func carrierEchoRoundTrip(t *testing.T, addr string, size int) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial entry: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

	payload := make([]byte, size)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	writeErr := make(chan error, 1)
	go func() {
		_, err := conn.Write(payload)
		if err == nil {
			err = conn.(*net.TCPConn).CloseWrite()
		}
		writeErr <- err
	}()
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read echo: %v (got %d/%d bytes)", err, len(got), size)
	}
	if werr := <-writeErr; werr != nil {
		t.Fatalf("write: %v", werr)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo mismatch: got %d bytes, want %d", len(got), size)
	}
}

// carrierExpectRefused expects the tunnel to close the client without relaying.
func carrierExpectRefused(t *testing.T, addr string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial entry: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	_, _ = conn.Write([]byte("should-not-be-relayed"))
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if n > 0 {
		t.Fatalf("expected refusal, but %d bytes were relayed: %q", n, buf[:n])
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("expected the tunnel to close the connection, got timeout")
	}
}

func carrierRandomKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

func carrierForgedSyncJSON(t *testing.T, peer ServerPeer, tc TunnelConfig) []byte {
	t.Helper()
	pkt := carrierBuildSyncPacket(peer, tc, 1)
	pkt.PeerID = "forged-peer-id"
	raw, err := json.Marshal(pkt)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// ---------------------------------------------------------------------------
// Method 02 — gRPC
// ---------------------------------------------------------------------------

func startGRPCTestServer(t *testing.T, peer ServerPeer, tc TunnelConfig) {
	t.Helper()
	ln, err := startGRPCServerListener(peer, tc)
	if err != nil {
		t.Fatalf("startGRPCServerListener: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
}

func TestGRPCTrafficRoundTrip(t *testing.T) {
	peer, tc, echoPort := setupCarrierTestEnv(t, 2)
	startGRPCTestServer(t, peer, tc)
	addr := startCarrierEntry(t, forwardGRPCTraffic, peer, tc, strconv.Itoa(echoPort))

	carrierEchoRoundTrip(t, addr, 256*1024)

	// Several concurrent streams share one HTTP/2 connection.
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

func TestGRPCProbe(t *testing.T) {
	peer, tc, _ := setupCarrierTestEnv(t, 2)
	startGRPCTestServer(t, peer, tc)
	res := probeGRPC(peer, tc, "")
	if !res.Success {
		t.Fatalf("probe failed: %+v", res)
	}
}

func grpcRawCall(t *testing.T, peer ServerPeer, tc TunnelConfig, route, token string, msg []byte) ([]byte, error) {
	t.Helper()
	cc, err := grpcNewClientConn(peer, tc)
	if err != nil {
		t.Fatalf("grpcNewClientConn: %v", err)
	}
	defer cc.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctx = metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer "+token, grpcRouteKey, route))
	cs, err := cc.NewStream(ctx, &grpcTunStreamDesc, grpcFullMethod)
	if err != nil {
		return nil, err
	}
	if err := cs.SendMsg(&msg); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	_ = cs.CloseSend()
	var out []byte
	err = cs.RecvMsg(&out)
	return out, err
}

func TestGRPCRejectsBadTokenAndReplay(t *testing.T) {
	peer, tc, _ := setupCarrierTestEnv(t, 2)
	startGRPCTestServer(t, peer, tc)

	badTok, err := carrierSignToken(carrierRandomKey(t), grpcAuthLabel, grpcRouteProbe)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := grpcRawCall(t, peer, tc, grpcRouteProbe, badTok, []byte("x")); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("wrong key: want Unauthenticated, got %v", err)
	}
	if _, err := grpcRawCall(t, peer, tc, grpcRouteProbe, "garbage", []byte("x")); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("garbage token: want Unauthenticated, got %v", err)
	}

	key, err := carrierPeerAuthKey(peer)
	if err != nil {
		t.Fatal(err)
	}
	// A token for one route must not authorise another route.
	tokProbe, _ := carrierSignToken(key, grpcAuthLabel, grpcRouteProbe)
	if _, err := grpcRawCall(t, peer, tc, grpcRouteTCP+"1", tokProbe, []byte("x")); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("route-mismatched token: want Unauthenticated, got %v", err)
	}

	good, _ := carrierSignToken(key, grpcAuthLabel, grpcRouteProbe)
	out, err := grpcRawCall(t, peer, tc, grpcRouteProbe, good, []byte("ping"))
	if err != nil || string(out) != "ping" {
		t.Fatalf("valid token: got %q, %v", out, err)
	}
	if _, err := grpcRawCall(t, peer, tc, grpcRouteProbe, good, []byte("ping")); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("replayed token: want Unauthenticated, got %v", err)
	}
}

func TestGRPCRefusesPortNotInForwardPorts(t *testing.T) {
	peer, tc, _ := setupCarrierTestEnv(t, 2)
	startGRPCTestServer(t, peer, tc)
	other, stop := startLocalTCPEchoTarget(t)
	defer stop()
	addr := startCarrierEntry(t, forwardGRPCTraffic, peer, tc, strconv.Itoa(other))
	carrierExpectRefused(t, addr)
}

func TestGRPCParitySync(t *testing.T) {
	peer, tc, _ := setupCarrierTestEnv(t, 2)
	startGRPCTestServer(t, peer, tc)
	if !pushGRPCParitySync(peer, tc, 7) {
		t.Fatalf("parity sync with the right key was not accepted")
	}

	// Forged peer identity inside an authenticated sync is refused.
	key, _ := carrierPeerAuthKey(peer)
	tok, _ := carrierSignToken(key, grpcAuthLabel, grpcRouteSync)
	if _, err := grpcRawCall(t, peer, tc, grpcRouteSync, tok, carrierForgedSyncJSON(t, peer, tc)); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("forged sync: want PermissionDenied, got %v", err)
	}
	// Wrong key.
	bad, _ := carrierSignToken(carrierRandomKey(t), grpcAuthLabel, grpcRouteSync)
	raw, _ := json.Marshal(carrierBuildSyncPacket(peer, tc, 1))
	if _, err := grpcRawCall(t, peer, tc, grpcRouteSync, bad, raw); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("sync with wrong key: want Unauthenticated, got %v", err)
	}
}
