package main

// Method 28 — REALITY (EXPERIMENTAL).
//
// Server: github.com/xtls/reality (the TLS 1.3 server library used by Xray).
// Every TCP connection on the method's port is first proxied, byte for byte,
// to the camouflage target `reality_dest` (default www.microsoft.com:443).
// Only when the ClientHello carries a valid REALITY credential in its
// session_id (X25519 ECDH with the server's REALITY key + short id + client
// timestamp, AES-GCM sealed over the ClientHello) does the server take over
// the handshake and finish it with a temporary certificate HMAC-signed by the
// shared ECDH secret. Probes, scanners and clients without the key therefore
// talk to the real site and see ITS certificate chain.
//
// Client: uTLS (github.com/refraction-networking/utls) with the Chrome
// fingerprint (HelloChrome_Auto, which carries the X25519MLKEM768 key share
// the REALITY server requires). realityClientHandshake below is adapted from
// Xray-core transport/internet/reality/reality.go (UClient /
// VerifyPeerCertificate), Copyright (c) XTLS, licensed under the Mozilla
// Public License 2.0 (https://mozilla.org/MPL/2.0/). Changes: no spider
// traffic after an unauthenticated handshake, certificate parsed from
// rawCerts instead of reflection, Sahand key derivation.
//
// Keys: the REALITY X25519 private key and the 8-byte short id are derived
// with HKDF from derivePeerAuthKey (the pairing-secret root key shared by both
// peers, same as methods 02/03/18), so nothing extra has to be exchanged and
// the public key is never sent on the wire.
//
// Inside the tunnel: one smux (github.com/xtaci/smux, protocol v2 with
// per-stream flow control) session per TLS connection; the client keeps one
// shared session per peer/port for forwarded traffic. Every stream begins with
// an authenticated header
//
//	uint16 len | purpose "\n" token
//
// token = carrierSignToken(rootKey, "reality-tun", purpose) (timestamp window +
// single-use nonce), purpose = "probe" | "sync" | "forward:<port>". The server
// answers one status byte; forward targets are checked against ForwardPorts and
// sync packets must name the authenticated (bound) peer.

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
	"github.com/xtaci/smux"
	"github.com/xtls/reality"
)

const (
	realityAuthLabel      = "reality-tun"
	realityDefaultDest    = "www.microsoft.com:443"
	realityDefaultSNI     = "www.microsoft.com"
	realityPurposeProbe   = "probe"
	realityPurposeSync    = "sync"
	realityPurposeForward = "forward:"
	realityMaxHeader      = 2048
	realityMaxSync        = 256 * 1024
	realityProbeLen       = 16
	realityHandshakeTO    = 10 * time.Second
	realityStreamHdrTO    = 15 * time.Second

	realityStatusOK           byte = 0
	realityStatusUnauthorized byte = 1
	realityStatusForbidden    byte = 2
	realityStatusBadGateway   byte = 3
	realityStatusBadRequest   byte = 4
)

// ---------------------------------------------------------------------------
// Configuration helpers
// ---------------------------------------------------------------------------

func realityDest(tc TunnelConfig) string {
	d := strings.TrimSpace(tc.RealityDest)
	if d == "" {
		return realityDefaultDest
	}
	if _, _, err := net.SplitHostPort(d); err != nil {
		return net.JoinHostPort(strings.Trim(d, "[]"), "443")
	}
	return d
}

// realityServerNames parses reality_sni (comma/space separated). When empty the
// host part of reality_dest is used.
func realityServerNames(tc TunnelConfig) []string {
	var out []string
	seen := map[string]bool{}
	for _, f := range strings.FieldsFunc(tc.RealitySNI, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' }) {
		f = strings.ToLower(strings.TrimSpace(f))
		if f != "" && !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	if len(out) == 0 {
		host, _, err := net.SplitHostPort(realityDest(tc))
		if err != nil || host == "" || net.ParseIP(host) != nil {
			host = realityDefaultSNI
		}
		out = []string{strings.ToLower(host)}
	}
	return out
}

func realityClientSNI(tc TunnelConfig) string { return realityServerNames(tc)[0] }

type realityKeys struct {
	priv    []byte // X25519 private key (32 bytes)
	pub     []byte // X25519 public key (32 bytes)
	shortID [8]byte
}

// realityDeriveKeys derives the REALITY key pair and short id from the peer
// root key (derivePeerAuthKey). Both peers compute the same values.
func realityDeriveKeys(rootKey []byte) (realityKeys, error) {
	var k realityKeys
	if len(rootKey) == 0 {
		return k, errors.New("reality: empty root key")
	}
	priv, err := hkdf.Key(sha256.New, rootKey, []byte("sahand-reality-v1"), "x25519-server-key", 32)
	if err != nil {
		return k, err
	}
	pk, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return k, err
	}
	sid, err := hkdf.Key(sha256.New, rootKey, []byte("sahand-reality-v1"), "short-id", 8)
	if err != nil {
		return k, err
	}
	k.priv = pk.Bytes()
	k.pub = pk.PublicKey().Bytes()
	copy(k.shortID[:], sid)
	return k, nil
}

func realityPeerKeys(peer ServerPeer) (realityKeys, []byte, error) {
	root, err := carrierPeerAuthKey(peer)
	if err != nil {
		return realityKeys{}, nil, err
	}
	k, err := realityDeriveKeys(root)
	return k, root, err
}

// realityServerConfig builds the xtls/reality server config. Without a usable
// peer key every connection is simply forwarded to the camouflage target.
func realityServerConfig(peer ServerPeer, tc TunnelConfig) *reality.Config {
	names := map[string]bool{}
	for _, n := range realityServerNames(tc) {
		names[n] = true
	}
	cfg := &reality.Config{
		DialContext:            (&net.Dialer{Timeout: 8 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		Type:                   "tcp",
		Dest:                   realityDest(tc),
		ServerNames:            names,
		ShortIds:               map[[8]byte]bool{},
		MaxTimeDiff:            time.Duration(carrierAuthSkewSec) * time.Second,
		SessionTicketsDisabled: true,
		NextProtos:             []string{"h2", "http/1.1"},
	}
	if k, _, err := realityPeerKeys(peer); err == nil {
		cfg.PrivateKey = k.priv
		cfg.ShortIds[k.shortID] = true
	} else {
		junk := make([]byte, 32)
		_, _ = rand.Read(junk)
		cfg.PrivateKey = junk // no short id is accepted: pure camouflage
	}
	return cfg
}

func realitySmuxConfig() *smux.Config {
	c := smux.DefaultConfig()
	c.Version = 2
	c.KeepAliveInterval = 15 * time.Second
	c.KeepAliveTimeout = 45 * time.Second
	c.MaxReceiveBuffer = 4 * 1024 * 1024
	c.MaxStreamBuffer = 1024 * 1024
	return c
}

// ---------------------------------------------------------------------------
// Stream header
// ---------------------------------------------------------------------------

func realityWriteHeader(w io.Writer, purpose, token string) error {
	body := purpose + "\n" + token
	if len(body) > realityMaxHeader {
		return errors.New("reality: header too large")
	}
	buf := make([]byte, 2+len(body))
	binary.BigEndian.PutUint16(buf, uint16(len(body)))
	copy(buf[2:], body)
	_, err := w.Write(buf)
	return err
}

func realityReadHeader(r io.Reader) (string, string, error) {
	var lb [2]byte
	if _, err := io.ReadFull(r, lb[:]); err != nil {
		return "", "", err
	}
	n := int(binary.BigEndian.Uint16(lb[:]))
	if n == 0 || n > realityMaxHeader {
		return "", "", errors.New("reality: bad header length")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return "", "", err
	}
	purpose, token, ok := strings.Cut(string(body), "\n")
	if !ok || purpose == "" || token == "" {
		return "", "", errors.New("reality: malformed header")
	}
	return purpose, token, nil
}

func realityWriteFrame(w io.Writer, b []byte) error {
	buf := make([]byte, 4+len(b))
	binary.BigEndian.PutUint32(buf, uint32(len(b)))
	copy(buf[4:], b)
	_, err := w.Write(buf)
	return err
}

func realityReadFrame(r io.Reader, max int) ([]byte, error) {
	var lb [4]byte
	if _, err := io.ReadFull(r, lb[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(lb[:])
	if n > uint32(max) {
		return nil, errors.New("reality: frame too large")
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

type realityServer struct {
	peer ServerPeer
	tc   TunnelConfig
	ln   net.Listener

	mu     sync.Mutex
	closed bool
	conns  map[net.Conn]struct{}
}

func startRealityServerListener(boundPeer ServerPeer, tc TunnelConfig) (net.Listener, error) {
	ln, err := net.Listen("tcp", carrierListenAddr(tc))
	if err != nil {
		return nil, err
	}
	s := &realityServer{peer: boundPeer, tc: tc, ln: ln, conns: make(map[net.Conn]struct{})}
	// Learn the target's post-handshake record pattern once per dest/SNI
	// (required when not using reality.NewListener).
	go reality.DetectPostHandshakeRecordsLens(realityServerConfig(boundPeer, tc))
	go s.acceptLoop()
	return &carrierListener{Listener: ln, onClose: s.shutdown}, nil
}

func (s *realityServer) track(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.conns[c] = struct{}{}
	return true
}

func (s *realityServer) untrack(c net.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

func (s *realityServer) shutdown() {
	s.mu.Lock()
	s.closed = true
	conns := s.conns
	s.conns = make(map[net.Conn]struct{})
	s.mu.Unlock()
	for c := range conns {
		_ = c.Close()
	}
}

func (s *realityServer) acceptLoop() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handleConn(c)
	}
}

func (s *realityServer) handleConn(c net.Conn) {
	defer func() { _ = recover() }() // reality.Server asserts *net.TCPConn
	if !s.track(c) {
		_ = c.Close()
		return
	}
	defer s.untrack(c)
	enableKeepAlive(c)
	remoteHost, _, _ := net.SplitHostPort(c.RemoteAddr().String())

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// Blocks for the whole lifetime of a camouflaged (forwarded) connection and
	// returns an error for it; returns the TLS conn for authenticated clients.
	rc, err := reality.Server(ctx, c, realityServerConfig(s.peer, s.tc))
	if err != nil {
		_ = c.Close()
		return
	}
	defer rc.Close()

	sess, err := smux.Server(rc, realitySmuxConfig())
	if err != nil {
		return
	}
	defer sess.Close()
	for {
		st, err := sess.AcceptStream()
		if err != nil {
			return
		}
		go s.handleStream(st, remoteHost)
	}
}

func realityReply(st *smux.Stream, status byte) error {
	_, err := st.Write([]byte{status})
	return err
}

func (s *realityServer) handleStream(st *smux.Stream, remoteHost string) {
	_ = st.SetDeadline(time.Now().Add(realityStreamHdrTO))
	purpose, token, err := realityReadHeader(st)
	if err != nil {
		_ = st.Close()
		return
	}
	key, kerr := carrierPeerAuthKey(s.peer)
	if kerr != nil || carrierVerifyToken(key, realityAuthLabel, purpose, token) != nil {
		_ = realityReply(st, realityStatusUnauthorized)
		_ = st.Close()
		return
	}

	switch {
	case purpose == realityPurposeProbe:
		defer st.Close()
		ping := make([]byte, realityProbeLen)
		if _, err := io.ReadFull(st, ping); err != nil {
			return
		}
		if realityReply(st, realityStatusOK) != nil {
			return
		}
		if _, err := st.Write(ping); err != nil {
			return
		}
		markPeerConnectedInbound(s.peer.ID, remoteHost, s.tc.ID, s.tc.ListenPort, 1)

	case purpose == realityPurposeSync:
		defer st.Close()
		raw, err := realityReadFrame(st, realityMaxSync)
		if err != nil {
			return
		}
		var pkt SyncPacket
		if json.Unmarshal(raw, &pkt) != nil {
			_ = realityReply(st, realityStatusBadRequest)
			return
		}
		resp, err := carrierHandleSync(s.peer, remoteHost, pkt)
		if err != nil {
			_ = realityReply(st, realityStatusForbidden)
			return
		}
		out, err := json.Marshal(resp)
		if err != nil {
			return
		}
		if realityReply(st, realityStatusOK) != nil {
			return
		}
		_ = realityWriteFrame(st, out)

	case strings.HasPrefix(purpose, realityPurposeForward):
		if !s.tc.Enabled {
			_ = realityReply(st, realityStatusForbidden)
			_ = st.Close()
			return
		}
		port, err := carrierAuthorizeTarget(s.tc, strings.TrimPrefix(purpose, realityPurposeForward))
		if err != nil {
			_ = realityReply(st, realityStatusForbidden)
			_ = st.Close()
			return
		}
		target, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), 5*time.Second)
		if err != nil {
			_ = realityReply(st, realityStatusBadGateway)
			_ = st.Close()
			return
		}
		enableKeepAlive(target)
		if realityReply(st, realityStatusOK) != nil {
			_ = target.Close()
			_ = st.Close()
			return
		}
		_ = st.SetDeadline(time.Time{})
		carrierPipe(st, target, s.tc.SpeedLimitMBps)

	default:
		_ = realityReply(st, realityStatusBadRequest)
		_ = st.Close()
	}
}

// ---------------------------------------------------------------------------
// Client handshake (adapted from Xray-core, MPL-2.0 — see header)
// ---------------------------------------------------------------------------

type realityUConn struct {
	*utls.UConn
	serverName string
	authKey    []byte
	verified   bool
}

func (c *realityUConn) verifyPeerCertificate(rawCerts [][]byte, _ [][]*x509.Certificate) error {
	if len(rawCerts) == 0 {
		return errors.New("reality: no certificate")
	}
	certs := make([]*x509.Certificate, 0, len(rawCerts))
	for _, rc := range rawCerts {
		cert, err := x509.ParseCertificate(rc)
		if err != nil {
			return err
		}
		certs = append(certs, cert)
	}
	if pub, ok := certs[0].PublicKey.(ed25519.PublicKey); ok {
		h := hmac.New(sha512.New, c.authKey)
		h.Write(pub)
		if hmac.Equal(h.Sum(nil), certs[0].Signature) {
			c.verified = true
			return nil
		}
	}
	// Not our server: behave like a browser (accept a valid real chain, reject
	// anything else). The caller drops the connection afterwards.
	opts := x509.VerifyOptions{DNSName: c.serverName, Intermediates: x509.NewCertPool()}
	for _, cert := range certs[1:] {
		opts.Intermediates.AddCert(cert)
	}
	_, err := certs[0].Verify(opts)
	return err
}

// realityClientHandshake performs the REALITY client handshake over raw.
func realityClientHandshake(ctx context.Context, raw net.Conn, serverName string, serverPub []byte, shortID [8]byte) (net.Conn, error) {
	uc := &realityUConn{serverName: serverName}
	cfg := &utls.Config{
		VerifyPeerCertificate:  uc.verifyPeerCertificate,
		ServerName:             serverName,
		InsecureSkipVerify:     true, // verification done in verifyPeerCertificate
		SessionTicketsDisabled: true,
	}
	uc.UConn = utls.UClient(raw, cfg, utls.HelloChrome_Auto)
	if err := uc.BuildHandshakeState(); err != nil {
		return nil, err
	}
	hello := uc.HandshakeState.Hello
	if len(hello.Raw) < 39+32 {
		return nil, errors.New("reality: unexpected ClientHello layout")
	}
	hello.SessionId = make([]byte, 32)
	copy(hello.Raw[39:], hello.SessionId) // fixed location of session_id
	hello.SessionId[0] = 1                // client "version" (unchecked by our server)
	hello.SessionId[1] = 8
	hello.SessionId[2] = 0
	hello.SessionId[3] = 0 // reserved
	binary.BigEndian.PutUint32(hello.SessionId[4:], uint32(time.Now().Unix()))
	copy(hello.SessionId[8:], shortID[:])

	publicKey, err := ecdh.X25519().NewPublicKey(serverPub)
	if err != nil {
		return nil, fmt.Errorf("reality: bad public key: %w", err)
	}
	if uc.HandshakeState.State13.KeyShareKeys == nil {
		return nil, errors.New("reality: fingerprint has no TLS 1.3 key share")
	}
	ecdhe := uc.HandshakeState.State13.KeyShareKeys.Ecdhe
	if ecdhe == nil {
		ecdhe = uc.HandshakeState.State13.KeyShareKeys.MlkemEcdhe
	}
	if ecdhe == nil {
		return nil, errors.New("reality: fingerprint has no X25519 key share")
	}
	shared, err := ecdhe.ECDH(publicKey)
	if err != nil {
		return nil, err
	}
	if uc.authKey, err = hkdf.Key(sha256.New, shared, hello.Random[:20], "REALITY", 32); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(uc.authKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	aead.Seal(hello.SessionId[:0], hello.Random[20:], hello.SessionId[:16], hello.Raw)
	copy(hello.Raw[39:], hello.SessionId)

	if err := uc.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	if !uc.verified {
		_ = uc.Close()
		return nil, errors.New("reality: handshake rejected (server presented the camouflage certificate)")
	}
	return uc, nil
}

// realityDialConn dials the peer and completes the REALITY handshake.
func realityDialConn(ctx context.Context, p ServerPeer, tc TunnelConfig) (net.Conn, error) {
	keys, _, err := realityPeerKeys(p)
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 20 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", net.JoinHostPort(strings.TrimSpace(p.IP), strconv.Itoa(tc.ListenPort)))
	if err != nil {
		return nil, err
	}
	enableKeepAlive(raw)
	hctx, cancel := context.WithTimeout(ctx, realityHandshakeTO)
	defer cancel()
	conn, err := realityClientHandshake(hctx, raw, realityClientSNI(tc), keys.pub, keys.shortID)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	return conn, nil
}

func realityDialSession(ctx context.Context, p ServerPeer, tc TunnelConfig) (*smux.Session, error) {
	conn, err := realityDialConn(ctx, p, tc)
	if err != nil {
		return nil, err
	}
	sess, err := smux.Client(conn, realitySmuxConfig())
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return sess, nil
}

// realityOpenStream opens an authenticated stream for purpose and waits for
// the server's status byte.
func realityOpenStream(sess *smux.Session, p ServerPeer, purpose string, payload []byte) (*smux.Stream, error) {
	key, err := carrierPeerAuthKey(p)
	if err != nil {
		return nil, err
	}
	tok, err := carrierSignToken(key, realityAuthLabel, purpose)
	if err != nil {
		return nil, err
	}
	st, err := sess.OpenStream()
	if err != nil {
		return nil, err
	}
	_ = st.SetDeadline(time.Now().Add(realityStreamHdrTO))
	if err := realityWriteHeader(st, purpose, tok); err != nil {
		_ = st.Close()
		return nil, err
	}
	if len(payload) > 0 {
		if _, err := st.Write(payload); err != nil {
			_ = st.Close()
			return nil, err
		}
	}
	var status [1]byte
	if _, err := io.ReadFull(st, status[:]); err != nil {
		_ = st.Close()
		return nil, err
	}
	if status[0] != realityStatusOK {
		_ = st.Close()
		return nil, realityStatusError(status[0])
	}
	return st, nil
}

func realityStatusError(s byte) error {
	switch s {
	case realityStatusUnauthorized:
		return errors.New("reality stream rejected: unauthenticated")
	case realityStatusForbidden:
		return errors.New("reality stream rejected: forbidden")
	case realityStatusBadGateway:
		return errors.New("reality stream rejected: target refused")
	default:
		return errors.New("reality stream rejected: bad request")
	}
}

// ---------------------------------------------------------------------------
// Client: shared session pool for forwarded traffic
// ---------------------------------------------------------------------------

type realityPoolEntry struct {
	mu   sync.Mutex
	sess *smux.Session
}

var (
	realityPoolMu sync.Mutex
	realityPool   = make(map[string]*realityPoolEntry)
)

func realityPoolKey(p ServerPeer, tc TunnelConfig) string {
	return strings.Join([]string{p.ID, strings.TrimSpace(p.IP), strconv.Itoa(tc.ListenPort), realityDest(tc), strings.Join(realityServerNames(tc), ",")}, "|")
}

func realitySharedSession(p ServerPeer, tc TunnelConfig, fresh bool) (*smux.Session, error) {
	key := realityPoolKey(p, tc)
	realityPoolMu.Lock()
	e, ok := realityPool[key]
	if !ok {
		e = &realityPoolEntry{}
		realityPool[key] = e
	}
	realityPoolMu.Unlock()

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.sess != nil && (fresh || e.sess.IsClosed()) {
		_ = e.sess.Close()
		e.sess = nil
	}
	if e.sess != nil {
		return e.sess, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	sess, err := realityDialSession(ctx, p, tc)
	if err != nil {
		return nil, err
	}
	e.sess = sess
	return sess, nil
}

func dialRealityStream(p ServerPeer, tc TunnelConfig, targetPort string) (*smux.Stream, error) {
	purpose := realityPurposeForward + strings.TrimSpace(targetPort)
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		sess, err := realitySharedSession(p, tc, attempt > 0)
		if err != nil {
			return nil, err
		}
		st, err := realityOpenStream(sess, p, purpose, nil)
		if err == nil {
			_ = st.SetDeadline(time.Time{})
			return st, nil
		}
		lastErr = err
		if strings.HasPrefix(err.Error(), "reality stream rejected") {
			return nil, err // server answered: do not retry
		}
	}
	return nil, lastErr
}

func forwardRealityTraffic(client net.Conn, p ServerPeer, tc TunnelConfig, targetPort string) {
	defer client.Close()
	st, err := dialRealityStream(p, tc, targetPort)
	if err != nil {
		return
	}
	carrierPipe(st, client, tc.SpeedLimitMBps)
}

// ---------------------------------------------------------------------------
// Probe and parity sync (fresh connection each time, like methods 02/03)
// ---------------------------------------------------------------------------

func probeReality(p ServerPeer, tc TunnelConfig, _ string) MethodResult {
	start := time.Now()
	err := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		sess, err := realityDialSession(ctx, p, tc)
		if err != nil {
			return err
		}
		defer sess.Close()
		ping := make([]byte, realityProbeLen)
		if _, err := rand.Read(ping); err != nil {
			return err
		}
		st, err := realityOpenStream(sess, p, realityPurposeProbe, ping)
		if err != nil {
			return err
		}
		defer st.Close()
		pong := make([]byte, realityProbeLen)
		if _, err := io.ReadFull(st, pong); err != nil {
			return err
		}
		if !hmac.Equal(ping, pong) {
			return errors.New("probe echo mismatch")
		}
		return nil
	}()
	return carrierProbeResult(tc, start, err)
}

func pushRealityParitySync(p ServerPeer, tc TunnelConfig, latencyMS int64) bool {
	raw, err := json.Marshal(carrierBuildSyncPacket(p, tc, latencyMS))
	if err != nil {
		return false
	}
	sr, err := realitySendSync(p, tc, raw)
	if err != nil || !sr.OK {
		return false
	}
	applySyncResponseToPeer(p.ID, sr)
	return true
}

func realitySendSync(p ServerPeer, tc TunnelConfig, raw []byte) (SyncResponse, error) {
	var sr SyncResponse
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sess, err := realityDialSession(ctx, p, tc)
	if err != nil {
		return sr, err
	}
	defer sess.Close()
	frame := make([]byte, 4+len(raw))
	binary.BigEndian.PutUint32(frame, uint32(len(raw)))
	copy(frame[4:], raw)
	st, err := realityOpenStream(sess, p, realityPurposeSync, frame)
	if err != nil {
		return sr, err
	}
	defer st.Close()
	out, err := realityReadFrame(st, realityMaxSync)
	if err != nil {
		return sr, err
	}
	err = json.Unmarshal(out, &sr)
	return sr, err
}
