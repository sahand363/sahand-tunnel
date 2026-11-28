package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/reality"
)

const realityTestSNI = "www.microsoft.com"

// realityFakeDest is a local TLS 1.3 server standing in for the camouflage
// target (www.microsoft.com). It answers every line with "FAKE-DEST:<line>".
type realityFakeDest struct {
	addr     string
	certDER  []byte
	accepted atomic.Int64
}

func startRealityFakeDest(t *testing.T) *realityFakeDest {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(4242),
		Subject:      pkix.Name{CommonName: realityTestSNI, Organization: []string{"Fake Dest Corp"}},
		DNSNames:     []string{realityTestSNI},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"h2", "http/1.1"},
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	d := &realityFakeDest{addr: ln.Addr().String(), certDER: der}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			d.accepted.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(20 * time.Second))
				buf := make([]byte, 4096)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						if _, werr := c.Write(append([]byte("FAKE-DEST:"), buf[:n]...)); werr != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()
	// Skip the background post-handshake record probing (5 s per dest) by
	// pre-seeding its result: the fake dest sends no post-handshake records.
	for alpn := 0; alpn < 3; alpn++ {
		k := d.addr + " " + realityTestSNI + " " + strconv.Itoa(alpn)
		reality.GlobalPostHandshakeRecordsLens.Store(k, []int{})
		reality.GlobalMaxCSSMsgCount.Store(k, 16)
	}
	return d
}

func setupRealityTestEnv(t *testing.T) (ServerPeer, TunnelConfig, int, *realityFakeDest) {
	t.Helper()
	peer, tc, echoPort := setupCarrierTestEnv(t, 28)
	if !tc.Implemented || tc.Name != "REALITY" || tc.RealityDest != realityDefaultDest || tc.RealitySNI != realityDefaultSNI {
		t.Fatalf("unexpected catalogue entry for 28: %+v", tc)
	}
	if !isExperimentalMethod(28) {
		t.Fatalf("method 28 must stay experimental")
	}
	dest := startRealityFakeDest(t)
	tc.RealityDest = dest.addr
	tc.RealitySNI = realityTestSNI
	ln, err := startRealityServerListener(peer, tc)
	if err != nil {
		t.Fatalf("startRealityServerListener: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return peer, tc, echoPort, dest
}

func TestRealityKeyDerivationDeterministic(t *testing.T) {
	root := carrierRandomKey(t)
	a, err := realityDeriveKeys(root)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := realityDeriveKeys(append([]byte(nil), root...))
	if !bytes.Equal(a.priv, b.priv) || !bytes.Equal(a.pub, b.pub) || a.shortID != b.shortID {
		t.Fatal("derivation not deterministic")
	}
	c, _ := realityDeriveKeys(carrierRandomKey(t))
	if bytes.Equal(a.pub, c.pub) || a.shortID == c.shortID {
		t.Fatal("different roots must give different keys")
	}
}

func TestRealityTrafficRoundTrip(t *testing.T) {
	peer, tc, echoPort, _ := setupRealityTestEnv(t)
	addr := startCarrierEntry(t, forwardRealityTraffic, peer, tc, strconv.Itoa(echoPort))

	carrierEchoRoundTrip(t, addr, 256*1024)

	// Parallel streams share one smux session over one REALITY connection.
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

func TestRealityProbe(t *testing.T) {
	peer, tc, _, _ := setupRealityTestEnv(t)
	res := probeReality(peer, tc, "")
	if !res.Success {
		t.Fatalf("probe failed: %+v", res)
	}
}

// A plain TLS client (no REALITY key) must land on the camouflage target and
// receive the target's own certificate and responses.
func TestRealityPlainTLSClientSeesDestCertificate(t *testing.T) {
	_, tc, _, dest := setupRealityTestEnv(t)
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
			t.Fatalf("sni %s: did not receive the dest certificate", sni)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Write([]byte("GET / HTTP/1.1\r\n")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 64)
		n, err := c.Read(buf)
		if err != nil || !strings.HasPrefix(string(buf[:n]), "FAKE-DEST:") {
			t.Fatalf("sni %s: expected dest response, got %q err=%v", sni, buf[:n], err)
		}
		c.Close()
		if dest.accepted.Load() <= before {
			t.Fatalf("sni %s: dest saw no connection", sni)
		}
	}
}

// A uTLS REALITY client with the wrong key is forwarded to the dest; it then
// sees the dest's (untrusted, self-signed) certificate and fails.
func TestRealityWrongKeyForwardedToDest(t *testing.T) {
	_, tc, _, dest := setupRealityTestEnv(t)
	wrong, err := realityDeriveKeys(carrierRandomKey(t))
	if err != nil {
		t.Fatal(err)
	}
	before := dest.accepted.Load()
	raw, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(tc.ListenPort)), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	conn, err := realityClientHandshake(ctx, raw, realityTestSNI, wrong.pub, wrong.shortID)
	if err == nil {
		conn.Close()
		t.Fatal("handshake with the wrong REALITY key succeeded")
	}
	if dest.accepted.Load() <= before {
		t.Fatalf("wrong-key connection was not forwarded to dest (err=%v)", err)
	}
}

func TestRealityRefusesPortNotInForwardPorts(t *testing.T) {
	peer, tc, _, _ := setupRealityTestEnv(t)
	other, stop := startLocalTCPEchoTarget(t)
	defer stop()
	addr := startCarrierEntry(t, forwardRealityTraffic, peer, tc, strconv.Itoa(other))
	carrierExpectRefused(t, addr)

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	sess, err := realityDialSession(ctx, peer, tc)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	if _, err := realityOpenStream(sess, peer, realityPurposeForward+strconv.Itoa(other), nil); err == nil || !strings.Contains(err.Error(), "forbidden") {
		t.Fatalf("non-allowed port: want forbidden, got %v", err)
	}
}

func TestRealityStreamAuthRejectsBadTokenAndReplay(t *testing.T) {
	peer, tc, echoPort, _ := setupRealityTestEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	sess, err := realityDialSession(ctx, peer, tc)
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
	bad, _ := carrierSignToken(carrierRandomKey(t), realityAuthLabel, purpose)
	if s := try(purpose, bad); s != realityStatusUnauthorized {
		t.Fatalf("wrong key: want unauthorized, got %d", s)
	}
	key, _ := carrierPeerAuthKey(peer)
	good, _ := carrierSignToken(key, realityAuthLabel, purpose)
	if s := try(purpose, good); s != realityStatusOK {
		t.Fatalf("valid token: want OK, got %d", s)
	}
	if s := try(purpose, good); s != realityStatusUnauthorized {
		t.Fatalf("replayed token: want unauthorized, got %d", s)
	}
	// Token bound to another purpose.
	other, _ := carrierSignToken(key, realityAuthLabel, realityPurposeProbe)
	if s := try(purpose, other); s != realityStatusUnauthorized {
		t.Fatalf("purpose mismatch: want unauthorized, got %d", s)
	}
}

func TestRealityParitySync(t *testing.T) {
	peer, tc, _, _ := setupRealityTestEnv(t)
	if !pushRealityParitySync(peer, tc, 7) {
		t.Fatal("parity sync with the right key was not accepted")
	}
	_, err := realitySendSync(peer, tc, carrierForgedSyncJSON(t, peer, tc))
	if err == nil || !strings.Contains(err.Error(), "forbidden") {
		t.Fatalf("forged sync: want forbidden, got %v", err)
	}
	if _, err := realitySendSync(peer, tc, []byte("{not json")); err == nil {
		t.Fatal("malformed sync accepted")
	}
	// A packet that names the right peer but arrives as a replayed stream
	// token is refused before it is parsed (covered by the stream auth test);
	// a well-formed packet for the bound peer is accepted again.
	raw, _ := json.Marshal(carrierBuildSyncPacket(peer, tc, 1))
	if sr, err := realitySendSync(peer, tc, raw); err != nil || !sr.OK {
		t.Fatalf("second valid sync: %+v %v", sr, err)
	}
}
