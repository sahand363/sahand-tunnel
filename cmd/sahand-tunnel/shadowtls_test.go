package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// setupShadowTLSTestEnv starts a method-05 server whose handshake server is a
// local TLS 1.3 server (startRealityFakeDest, reality_test.go) answering every
// read with "FAKE-DEST:<data>".
func setupShadowTLSTestEnv(t *testing.T) (ServerPeer, TunnelConfig, int, *realityFakeDest) {
	t.Helper()
	peer, tc, echoPort := setupCarrierTestEnv(t, 5)
	if !tc.Implemented || tc.Name != "ShadowTLS v3" || tc.ShadowTLSHandshake != shadowtlsDefaultHandshake || tc.SNI != shadowtlsDefaultSNI {
		t.Fatalf("unexpected catalogue entry for 05: %+v", tc)
	}
	if !isExperimentalMethod(5) {
		t.Fatalf("method 05 must stay experimental")
	}
	dest := startRealityFakeDest(t)
	tc.ShadowTLSHandshake = dest.addr
	tc.SNI = realityTestSNI
	ln, err := startShadowTLSServerListener(peer, tc)
	if err != nil {
		t.Fatalf("startShadowTLSServerListener: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return peer, tc, echoPort, dest
}

func TestShadowTLSCatalogueAndMigration(t *testing.T) {
	var def TunnelConfig
	for _, tc := range defaultTunnelsForServer() {
		if tc.ID == 5 {
			def = tc
		}
	}
	if def.Name != "ShadowTLS v3" || def.ListenPort != 28005 || !def.Experimental ||
		def.ShadowTLSHandshake != shadowtlsDefaultHandshake || def.SNI != shadowtlsDefaultSNI {
		t.Fatalf("defaults: %+v", def)
	}
	// Old 05 (HTTPS proxy) config: legacy SNI is replaced, handshake added.
	old := TunnelConfig{ID: 5, Name: "HTTPS Proxy (legacy, same as HTTP CONNECT)", ListenPort: 28005, ForwardPorts: "443", SNI: shadowtlsLegacySNI}
	custom := TunnelConfig{ID: 5, ListenPort: 28005, ForwardPorts: "443", SNI: "cdn.example.org"}
	for _, c := range []struct {
		in      TunnelConfig
		wantSNI string
	}{{old, shadowtlsDefaultSNI}, {custom, "cdn.example.org"}} {
		var got TunnelConfig
		for _, tc := range normalizeTunnels([]TunnelConfig{c.in}) {
			if tc.ID == 5 {
				got = tc
			}
		}
		if got.Name != "ShadowTLS v3" || got.SNI != c.wantSNI || got.ShadowTLSHandshake != shadowtlsDefaultHandshake || got.ForwardPorts != "443" {
			t.Fatalf("normalize %+v -> %+v", c.in, got)
		}
	}
	// An explicit handshake server is kept and the SNI is no longer touched.
	set := TunnelConfig{ID: 5, ListenPort: 28005, ForwardPorts: "443", SNI: shadowtlsLegacySNI, ShadowTLSHandshake: "www.speedtest.net:443"}
	for _, tc := range normalizeTunnels([]TunnelConfig{set}) {
		if tc.ID == 5 && (tc.SNI != shadowtlsLegacySNI || tc.ShadowTLSHandshake != "www.speedtest.net:443") {
			t.Fatalf("explicit handshake config changed: %+v", tc)
		}
	}
	if got := shadowtlsClientSNI(TunnelConfig{ShadowTLSHandshake: "www.example.com"}); got != "www.example.com" {
		t.Fatalf("SNI fallback = %q", got)
	}
	if got := shadowtlsHandshakeAddr(TunnelConfig{ShadowTLSHandshake: "www.example.com"}); got != "www.example.com:443" {
		t.Fatalf("handshake addr = %q", got)
	}
}

func TestShadowTLSPasswordAndClientHelloHMAC(t *testing.T) {
	root := carrierRandomKey(t)
	a, err := shadowtlsDerivePassword(root)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := shadowtlsDerivePassword(append([]byte(nil), root...))
	c, _ := shadowtlsDerivePassword(carrierRandomKey(t))
	if !bytes.Equal(a, b) || bytes.Equal(a, c) {
		t.Fatal("password derivation must be deterministic and key-specific")
	}

	// Minimal ClientHello record: header | type | len24 | version | random | sid.
	hello := make([]byte, 4+2+32+1+32+40)
	hello[0] = stClientHello
	hello[4+2+32] = stSessionIDSize
	for i := 4 + 2 + 32 + 1 + 32; i < len(hello); i++ {
		hello[i] = byte(i)
	}
	if err := stSignClientHello(a, hello); err != nil {
		t.Fatal(err)
	}
	frame := append([]byte{stTypeHandshake, 3, 1, 0, byte(len(hello))}, hello...)
	if !stVerifyClientHello(a, frame) {
		t.Fatal("signed ClientHello rejected")
	}
	if stVerifyClientHello(c, frame) {
		t.Fatal("ClientHello accepted with the wrong password")
	}
	tampered := append([]byte(nil), frame...)
	tampered[len(tampered)-1] ^= 1
	if stVerifyClientHello(a, tampered) {
		t.Fatal("tampered ClientHello accepted")
	}
}

// Data records are chained: tampering, reordering or replay is detected.
func TestShadowTLSVerifiedConnRejectsTampering(t *testing.T) {
	pw := carrierRandomKey(t)
	sr := carrierRandomKey(t)
	var wire bytes.Buffer
	w := &stVerifiedConn{Conn: &bufConn{w: &wire}, add: stHMAC(pw, sr, []byte("C"))}
	for _, m := range []string{"one", "two", "three"} {
		if _, err := w.Write([]byte(m)); err != nil {
			t.Fatal(err)
		}
	}
	recs := wire.Bytes()
	r1 := len("one") + stRecordHMACHdr
	r2 := r1 + len("two") + stRecordHMACHdr

	read := func(data []byte) (string, error) {
		r := &stVerifiedConn{Conn: &bufConn{r: bytes.NewReader(data), w: io.Discard}, verify: stHMAC(pw, sr, []byte("C"))}
		var out []byte
		buf := make([]byte, 64)
		for {
			n, err := r.Read(buf)
			out = append(out, buf[:n]...)
			if err != nil {
				if err == io.EOF {
					return string(out), nil
				}
				return string(out), err
			}
		}
	}
	if got, err := read(recs); err != nil || got != "onetwothree" {
		t.Fatalf("clean stream: %q %v", got, err)
	}
	bad := append([]byte(nil), recs...)
	bad[r1+stRecordHMACHdr] ^= 1
	if _, err := read(bad); err == nil {
		t.Fatal("tampered record accepted")
	}
	swapped := append(append(append([]byte(nil), recs[r1:r2]...), recs[:r1]...), recs[r2:]...)
	if _, err := read(swapped); err == nil {
		t.Fatal("reordered records accepted")
	}
	replayed := append(append([]byte(nil), recs[:r1]...), recs[:r1]...)
	if _, err := read(replayed); err == nil {
		t.Fatal("replayed record accepted")
	}
}

type bufConn struct {
	net.Conn
	r io.Reader
	w io.Writer
}

func (c *bufConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c *bufConn) Write(p []byte) (int, error) { return c.w.Write(p) }

func TestShadowTLSTrafficRoundTrip(t *testing.T) {
	peer, tc, echoPort, _ := setupShadowTLSTestEnv(t)
	addr := startCarrierEntry(t, forwardShadowTLSTraffic, peer, tc, strconv.Itoa(echoPort))

	carrierEchoRoundTrip(t, addr, 256*1024)

	// Parallel streams share one smux session over one ShadowTLS connection.
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			carrierEchoRoundTrip(t, addr, 300*1024)
		}()
	}
	wg.Wait()
}

func TestShadowTLSProbe(t *testing.T) {
	peer, tc, _, _ := setupShadowTLSTestEnv(t)
	res := probeShadowTLS(peer, tc, "")
	if !res.Success {
		t.Fatalf("probe failed: %+v", res)
	}
	if res := probeSingleMethod(peer, tc); !res.Success {
		t.Fatalf("probeSingleMethod(05) failed: %+v", res)
	}
}

// A plain TLS client (no ShadowTLS password) is relayed to the handshake
// server and receives that server's certificate and responses.
func TestShadowTLSPlainTLSClientSeesHandshakeServerCertificate(t *testing.T) {
	_, tc, _, dest := setupShadowTLSTestEnv(t)
	for _, sni := range []string{realityTestSNI, "other.example.com"} {
		before := dest.accepted.Load()
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp",
			net.JoinHostPort("127.0.0.1", strconv.Itoa(tc.ListenPort)),
			&tls.Config{ServerName: sni, InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}})
		if err != nil {
			t.Fatalf("sni %s: plain TLS dial: %v", sni, err)
		}
		state := c.ConnectionState()
		if len(state.PeerCertificates) == 0 || !bytes.Equal(state.PeerCertificates[0].Raw, dest.certDER) {
			c.Close()
			t.Fatalf("sni %s: did not receive the handshake server certificate", sni)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Write([]byte("GET / HTTP/1.1\r\n")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 64)
		n, err := c.Read(buf)
		if err != nil || !strings.HasPrefix(string(buf[:n]), "FAKE-DEST:") {
			t.Fatalf("sni %s: expected handshake server response, got %q err=%v", sni, buf[:n], err)
		}
		c.Close()
		if dest.accepted.Load() <= before {
			t.Fatalf("sni %s: handshake server saw no connection", sni)
		}
	}

	// Non-TLS garbage is relayed as well (the server never answers on its own).
	before := dest.accepted.Load()
	raw, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(tc.ListenPort)), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = raw.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.ReadAll(raw)
	raw.Close()
	if dest.accepted.Load() <= before {
		t.Fatal("garbage connection was not relayed to the handshake server")
	}
}

// A ShadowTLS client with the wrong password is relayed to the handshake
// server; its handshake then fails because the server's records carry no
// valid ShadowTLS HMAC.
func TestShadowTLSWrongKeyFallsBackToRelay(t *testing.T) {
	_, tc, _, dest := setupShadowTLSTestEnv(t)
	wrong, err := shadowtlsDerivePassword(carrierRandomKey(t))
	if err != nil {
		t.Fatal(err)
	}
	before := dest.accepted.Load()
	raw, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(tc.ListenPort)), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(8 * time.Second))
	conn, err := shadowtlsClientHandshake(raw, realityTestSNI, wrong)
	if err == nil {
		conn.Close()
		t.Fatal("handshake with the wrong ShadowTLS password succeeded")
	}
	if dest.accepted.Load() <= before {
		t.Fatalf("wrong-key connection was not relayed to the handshake server (err=%v)", err)
	}
}

func TestShadowTLSRefusesPortNotInForwardPorts(t *testing.T) {
	peer, tc, _, _ := setupShadowTLSTestEnv(t)
	other, stop := startLocalTCPEchoTarget(t)
	defer stop()
	addr := startCarrierEntry(t, forwardShadowTLSTraffic, peer, tc, strconv.Itoa(other))
	carrierExpectRefused(t, addr)

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	sess, err := shadowtlsDialSession(ctx, peer, tc)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	if _, err := shadowtlsOpenStream(sess, peer, realityPurposeForward+strconv.Itoa(other), nil); err == nil || !strings.Contains(err.Error(), "forbidden") {
		t.Fatalf("non-allowed port: want forbidden, got %v", err)
	}
}

func TestShadowTLSStreamAuthRejectsBadTokenAndReplay(t *testing.T) {
	peer, tc, echoPort, _ := setupShadowTLSTestEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	sess, err := shadowtlsDialSession(ctx, peer, tc)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	try := func(purpose, token string) byte {
		st, err := sess.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		_ = st.SetDeadline(time.Now().Add(5 * time.Second))
		if err := realityWriteHeader(st, purpose, token); err != nil {
			t.Fatal(err)
		}
		var s [1]byte
		if _, err := io.ReadFull(st, s[:]); err != nil {
			t.Fatalf("read status: %v", err)
		}
		return s[0]
	}
	purpose := realityPurposeForward + strconv.Itoa(echoPort)
	bad, _ := carrierSignToken(carrierRandomKey(t), shadowtlsAuthLabel, purpose)
	if s := try(purpose, bad); s != realityStatusUnauthorized {
		t.Fatalf("wrong key: want unauthorized, got %d", s)
	}
	key, _ := carrierPeerAuthKey(peer)
	good, _ := carrierSignToken(key, shadowtlsAuthLabel, purpose)
	if s := try(purpose, good); s != realityStatusOK {
		t.Fatalf("valid token: want OK, got %d", s)
	}
	if s := try(purpose, good); s != realityStatusUnauthorized {
		t.Fatalf("replayed token: want unauthorized, got %d", s)
	}
	other, _ := carrierSignToken(key, shadowtlsAuthLabel, realityPurposeProbe)
	if s := try(purpose, other); s != realityStatusUnauthorized {
		t.Fatalf("purpose mismatch: want unauthorized, got %d", s)
	}
	// A REALITY token (other carrier label) is not valid here.
	foreign, _ := carrierSignToken(key, realityAuthLabel, purpose)
	if s := try(purpose, foreign); s != realityStatusUnauthorized {
		t.Fatalf("foreign label: want unauthorized, got %d", s)
	}
}

func TestShadowTLSParitySync(t *testing.T) {
	peer, tc, _, _ := setupShadowTLSTestEnv(t)
	if !pushParitySyncOverMethod(peer, tc, 7) {
		t.Fatal("parity sync with the right key was not accepted")
	}
	_, err := shadowtlsSendSync(peer, tc, carrierForgedSyncJSON(t, peer, tc))
	if err == nil || !strings.Contains(err.Error(), "forbidden") {
		t.Fatalf("forged sync: want forbidden, got %v", err)
	}
	if _, err := shadowtlsSendSync(peer, tc, []byte("{not json")); err == nil {
		t.Fatal("malformed sync accepted")
	}
	raw, _ := json.Marshal(carrierBuildSyncPacket(peer, tc, 1))
	if sr, err := shadowtlsSendSync(peer, tc, raw); err != nil || !sr.OK {
		t.Fatalf("second valid sync: %+v %v", sr, err)
	}
}
