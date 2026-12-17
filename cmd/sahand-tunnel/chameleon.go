package main

// Method 32 — Chameleon (rotating covers). EXPERIMENTAL, off by default,
// never chosen by automatic method selection.
//
// Clean-room implementation inspired by the documented behaviour of
// BackPack's "Chameleon" idea; no BackPack code is used.
//
// One TCP port, several "covers" (what the connection looks like on the wire).
// Every new carrier connection picks one at random from chameleon_covers, and
// never the same cover twice in a row for a peer (when more than one is
// configured). The server tells them apart by the first bytes:
//
//   ndjson  HTTP/1.1 log shipping: `POST /api/v2/logs/bulk` with
//           `Authorization: Bearer <HMAC token>`, `Transfer-Encoding: chunked`,
//           `Content-Type: application/x-ndjson`; every chunk is one NDJSON log
//           line whose "payload" field carries the bytes (base64). The server
//           answers `200` and streams NDJSON lines back the same way.
//           Unauthenticated or unknown requests get a JSON `401`/`404` like an
//           ordinary REST API and the connection is closed.
//   ascii6  printable-ASCII 6-bit encoding: newline-terminated lines over a
//           64-character URL-safe alphabet permuted per peer (from the
//           pairing secret), i.e. 6 bits per character.
//   noise   no framing at all: the encrypted records below are sent as they
//           are, a stream of uniformly random-looking bytes with masked
//           lengths (like method 10).
//
// Demux: an HTTP method followed by a space → ndjson; 16 characters of the
// 6-bit alphabet → ascii6; anything else → noise. A random stream starts like
// either of the others with probability < 2^-30.
//
// Inside every cover runs the same encrypted channel, built from Sahand's
// existing Noise wire-v3 primitives (noise_stealth.go):
//
//   client hello = sealNoiseHandshakePacket(psk, initiator, 0x31,
//                    ephemeral X25519 pub | unix ts | nonce(16))
//   server hello = sealNoiseHandshakePacket(psk, responder, 0x32,
//                    ephemeral X25519 pub | nonce(16))
//   keys         = noiseHKDF2 / noiseHKDF3 (HMAC-BLAKE2s) over psk and
//                  X25519(eph_c, eph_s) and both hellos' nonces
//   records      = sealNoiseTransportRecord / readNoiseTransportRecord
//                  (ChaCha20-Poly1305, counter nonces, masked length,
//                  random padding on the first records)
//
// psk = derivePeerSubKey(pairing secret, "chameleon-inner-v1"). The client
// hello is rejected unless its timestamp is within the auth window and its
// nonce was never seen (shared replay cache); a server that fails to
// authenticate a noise/ascii6 hello answers nothing and drains the input, like
// method 10. Ephemeral keys give forward secrecy.
//
// On top: one smux session per carrier with a per-stream HMAC one-time token
// and Forwarding Ports enforcement (bp_streams.go). The client's pooled
// carrier is rotated after a random 2–30 min: new streams move to a fresh
// connection (with a different cover) and the old one is closed only after
// its last stream ended.

import (
	"bufio"
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	mrand "math/rand/v2"
)

const (
	chameleonMethodID     = 32
	chameleonAuthLabel    = "chameleon"
	chameleonHTTPLabel    = "chameleon-http"
	chameleonPSKLabel     = "chameleon-inner-v1"
	chameleonAlphabetBase = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

	chameleonCoverNDJSON = "ndjson"
	chameleonCoverASCII6 = "ascii6"
	chameleonCoverNoise  = "noise"

	chameleonDefaultCovers = "ndjson,ascii6,noise"
	chameleonHTTPPath      = "/api/v2/logs/bulk"

	chameleonHelloClient byte = 0x31
	chameleonHelloServer byte = 0x32

	chameleonHandshakeTO   = 10 * time.Second
	chameleonDemuxPeek     = 16
	chameleonMaxLine       = 96 * 1024
	chameleonMaxHTTPHeader = 16 * 1024
	chameleonPaddedRecords = 8
)

// Rotation age bounds of a pooled client carrier (variables for tests).
var (
	chameleonMinAge = 2 * time.Minute
	chameleonMaxAge = 30 * time.Minute
)

var chameleonAllCovers = []string{chameleonCoverNDJSON, chameleonCoverASCII6, chameleonCoverNoise}

// parseChameleonCovers validates a comma/space separated cover list.
func parseChameleonCovers(s string) ([]string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		s = chameleonDefaultCovers
	}
	seen := map[string]bool{}
	var out []string
	for _, f := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
		ok := false
		for _, c := range chameleonAllCovers {
			if f == c {
				ok = true
			}
		}
		if !ok {
			return nil, fmt.Errorf("chameleon_covers: unknown cover %q (use ndjson, ascii6, noise)", f)
		}
		if !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("chameleon_covers: empty")
	}
	return out, nil
}

func chameleonCoversFor(tc TunnelConfig) []string {
	c, err := parseChameleonCovers(tc.ChameleonCovers)
	if err != nil {
		c, _ = parseChameleonCovers(chameleonDefaultCovers)
	}
	return c
}

// ---------------------------------------------------------------------------
// Cover choice: random, never the same twice in a row per peer + endpoint
// ---------------------------------------------------------------------------

var (
	chameleonLastMu    sync.Mutex
	chameleonLastCover = map[string]string{}
)

func chameleonPickCover(key string, covers []string) string {
	chameleonLastMu.Lock()
	defer chameleonLastMu.Unlock()
	last := chameleonLastCover[key]
	cands := covers
	if len(covers) > 1 {
		cands = make([]string, 0, len(covers))
		for _, c := range covers {
			if c != last {
				cands = append(cands, c)
			}
		}
	}
	c := cands[mrand.IntN(len(cands))]
	chameleonLastCover[key] = c
	return c
}

func chameleonRotationAge() time.Duration {
	span := chameleonMaxAge - chameleonMinAge
	if span <= 0 {
		return chameleonMinAge
	}
	return chameleonMinAge + time.Duration(mrand.Int64N(int64(span)))
}

// ---------------------------------------------------------------------------
// Keys and the 6-bit alphabet
// ---------------------------------------------------------------------------

func chameleonPSK(peer ServerPeer) ([]byte, error) {
	return bpPeerSubKey(peer, chameleonPSKLabel)
}

// chameleonAlphabet returns the per-peer permutation of the URL-safe base64
// alphabet (deterministic Fisher–Yates driven by SHA-256 of the psk).
func chameleonAlphabet(psk []byte) string {
	a := []byte(chameleonAlphabetBase)
	seed := sha256.Sum256(append([]byte("sahand-chameleon-alphabet-v1|"), psk...))
	stream := seed[:]
	ctr := 0
	next := func() uint32 {
		if ctr+4 > len(stream) {
			s := sha256.Sum256(stream)
			stream = s[:]
			ctr = 0
		}
		v := binary.BigEndian.Uint32(stream[ctr:])
		ctr += 4
		return v
	}
	for i := len(a) - 1; i > 0; i-- {
		j := int(next() % uint32(i+1))
		a[i], a[j] = a[j], a[i]
	}
	return string(a)
}

var chameleonAlphabetSet = func() [256]bool {
	var t [256]bool
	for i := 0; i < len(chameleonAlphabetBase); i++ {
		t[chameleonAlphabetBase[i]] = true
	}
	return t
}()

// ---------------------------------------------------------------------------
// Cover framings (io.ReadWriteCloser over the TCP connection)
// ---------------------------------------------------------------------------

// noise cover: the raw connection, read through the demux buffer.
type chameleonRawCover struct {
	net.Conn
	r io.Reader
}

func (c *chameleonRawCover) Read(p []byte) (int, error) { return c.r.Read(p) }

// ascii6 cover: one line per write, 6 bits per printable character.
type chameleonASCII6Cover struct {
	net.Conn
	enc  *base64.Encoding
	br   *bufio.Reader
	wmu  sync.Mutex
	rbuf []byte
}

func newChameleonASCII6Cover(conn net.Conn, br *bufio.Reader, psk []byte) *chameleonASCII6Cover {
	return &chameleonASCII6Cover{
		Conn: conn,
		enc:  base64.NewEncoding(chameleonAlphabet(psk)).WithPadding(base64.NoPadding).Strict(),
		br:   br,
	}
}

func (c *chameleonASCII6Cover) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	line := make([]byte, c.enc.EncodedLen(len(p))+1)
	c.enc.Encode(line, p)
	line[len(line)-1] = '\n'
	if _, err := c.Conn.Write(line); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *chameleonASCII6Cover) Read(p []byte) (int, error) {
	for len(c.rbuf) == 0 {
		line, err := c.br.ReadSlice('\n')
		if err != nil {
			if errors.Is(err, bufio.ErrBufferFull) {
				return 0, errors.New("chameleon: ascii6 line too long")
			}
			return 0, err
		}
		line = line[:len(line)-1]
		if len(line) == 0 {
			continue
		}
		dec := make([]byte, c.enc.DecodedLen(len(line)))
		n, err := c.enc.Decode(dec, line)
		if err != nil {
			return 0, errors.New("chameleon: bad ascii6 line")
		}
		c.rbuf = dec[:n]
	}
	n := copy(p, c.rbuf)
	c.rbuf = c.rbuf[n:]
	return n, nil
}

// ndjson cover: chunked HTTP body, one NDJSON line per chunk.
type chameleonNDJSONCover struct {
	net.Conn
	body    io.Reader // chunk-decoded HTTP body of the peer
	lines   *bufio.Reader
	service string

	wmu  sync.Mutex
	seq  uint64
	rbuf []byte
}

type chameleonLogLine struct {
	TS      string `json:"ts"`
	Level   string `json:"level"`
	Service string `json:"service"`
	Host    string `json:"host,omitempty"`
	Seq     uint64 `json:"seq"`
	Event   string `json:"event"`
	Payload string `json:"payload"`
}

func newChameleonNDJSONCover(conn net.Conn, body io.Reader, service string) *chameleonNDJSONCover {
	return &chameleonNDJSONCover{
		Conn:    conn,
		body:    body,
		lines:   bufio.NewReaderSize(body, chameleonMaxLine),
		service: service,
	}
}

var chameleonLogEvents = []string{"batch", "flush", "metrics", "trace", "audit"}
var chameleonLogLevels = []string{"info", "info", "info", "debug", "warn"}

func (c *chameleonNDJSONCover) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.seq++
	line, err := json.Marshal(chameleonLogLine{
		TS:      time.Now().UTC().Format(time.RFC3339Nano),
		Level:   chameleonLogLevels[mrand.IntN(len(chameleonLogLevels))],
		Service: c.service,
		Seq:     c.seq,
		Event:   chameleonLogEvents[mrand.IntN(len(chameleonLogEvents))],
		Payload: base64.StdEncoding.EncodeToString(p),
	})
	if err != nil {
		return 0, err
	}
	line = append(line, '\n')
	var b bytes.Buffer
	b.Grow(len(line) + 16)
	b.WriteString(strconv.FormatInt(int64(len(line)), 16))
	b.WriteString("\r\n")
	b.Write(line)
	b.WriteString("\r\n")
	if _, err := c.Conn.Write(b.Bytes()); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *chameleonNDJSONCover) Read(p []byte) (int, error) {
	for len(c.rbuf) == 0 {
		line, err := c.lines.ReadSlice('\n')
		if err != nil {
			if errors.Is(err, bufio.ErrBufferFull) {
				return 0, errors.New("chameleon: ndjson line too long")
			}
			return 0, err
		}
		var ll chameleonLogLine
		if json.Unmarshal(line, &ll) != nil {
			return 0, errors.New("chameleon: bad ndjson line")
		}
		dec, err := base64.StdEncoding.DecodeString(ll.Payload)
		if err != nil {
			return 0, errors.New("chameleon: bad ndjson payload")
		}
		c.rbuf = dec
	}
	n := copy(p, c.rbuf)
	c.rbuf = c.rbuf[n:]
	return n, nil
}

// Close ends the chunked body properly before closing the socket.
func (c *chameleonNDJSONCover) Close() error {
	c.wmu.Lock()
	_ = c.Conn.SetWriteDeadline(time.Now().Add(time.Second))
	_, _ = c.Conn.Write([]byte("0\r\n\r\n"))
	c.wmu.Unlock()
	return c.Conn.Close()
}

// ---------------------------------------------------------------------------
// Encrypted channel (Noise wire-v3 primitives)
// ---------------------------------------------------------------------------

type chameleonSecureConn struct {
	cover io.ReadWriteCloser

	wmu    sync.Mutex
	tx     *noiseCipherState
	txRecs int

	rmu  sync.Mutex
	rx   *noiseCipherState
	rbuf []byte

	closeOnce sync.Once
}

func (c *chameleonSecureConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > noiseMaxPlaintextLen {
			n = noiseMaxPlaintextLen
		}
		pad := 0
		if c.txRecs < chameleonPaddedRecords {
			pad = randomIntN(noiseMaxFramePad + 1)
		}
		rec, err := sealNoiseTransportRecord(c.tx, noiseFrameTypeData, p[:n], pad)
		if err != nil {
			return total, err
		}
		if _, err := c.cover.Write(rec); err != nil {
			return total, err
		}
		c.txRecs++
		total += n
		p = p[n:]
	}
	return total, nil
}

func (c *chameleonSecureConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	for len(c.rbuf) == 0 {
		typ, data, err := readNoiseTransportRecord(c.cover, c.rx)
		if err != nil {
			return 0, err
		}
		switch typ {
		case noiseFrameTypeData:
			c.rbuf = data
		case noiseFrameTypeClose:
			return 0, io.EOF
		}
	}
	n := copy(p, c.rbuf)
	c.rbuf = c.rbuf[n:]
	return n, nil
}

func (c *chameleonSecureConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		err = c.cover.Close()
		c.tx.Zeroize()
		c.rx.Zeroize()
	})
	return err
}

// chameleonDeriveKeys returns (client→server, server→client) cipher states.
func chameleonDeriveKeys(psk, dh, nonceC, nonceS []byte) (*noiseCipherState, *noiseCipherState) {
	ikm := make([]byte, 0, len(dh)+len(nonceC)+len(nonceS))
	ikm = append(append(append(ikm, dh...), nonceC...), nonceS...)
	ck, _ := noiseHKDF2(psk, []byte("sahand-chameleon-v1"))
	kC2S, kS2C, mixed := noiseHKDF3(ck[:], ikm)
	mC2S, mS2C := noiseHKDF2(mixed[:], []byte("mask"))
	clear(ikm)
	return newNoiseCipherState(kC2S, mC2S), newNoiseCipherState(kS2C, mS2C)
}

func chameleonClientHandshake(cover io.ReadWriteCloser, psk []byte) (*chameleonSecureConn, error) {
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	body := make([]byte, 32+8+16)
	copy(body, eph.PublicKey().Bytes())
	binary.BigEndian.PutUint64(body[32:40], uint64(time.Now().Unix()))
	if _, err := rand.Read(body[40:]); err != nil {
		return nil, err
	}
	hello, err := sealNoiseHandshakePacket(psk, true, chameleonHelloClient, body,
		noiseRandomPadLen(noiseHandshakePadMin, noiseHandshakePadMax))
	if err != nil {
		return nil, err
	}
	if _, err := cover.Write(hello); err != nil {
		return nil, err
	}
	typ, sbody, err := readNoiseHandshakePacket(cover, psk, false)
	if err != nil {
		return nil, err
	}
	if typ != chameleonHelloServer || len(sbody) != 32+16 {
		return nil, errors.New("chameleon: bad server hello")
	}
	pub, err := ecdh.X25519().NewPublicKey(sbody[:32])
	if err != nil {
		return nil, err
	}
	dh, err := eph.ECDH(pub)
	if err != nil {
		return nil, err
	}
	c2s, s2c := chameleonDeriveKeys(psk, dh, body[40:56], sbody[32:48])
	clear(dh)
	return &chameleonSecureConn{cover: cover, tx: c2s, rx: s2c}, nil
}

func chameleonServerHandshake(cover io.ReadWriteCloser, psk []byte) (*chameleonSecureConn, error) {
	typ, body, err := readNoiseHandshakePacket(cover, psk, true)
	if err != nil {
		return nil, err
	}
	if typ != chameleonHelloClient || len(body) != 32+8+16 {
		return nil, errors.New("chameleon: bad client hello")
	}
	ts := int64(binary.BigEndian.Uint64(body[32:40]))
	now := time.Now().Unix()
	if d := now - ts; d < -carrierAuthSkewSec || d > carrierAuthSkewSec {
		return nil, errors.New("chameleon: client hello expired")
	}
	if !tunnelAuthNonces.checkAndStore("chameleon|"+hex.EncodeToString(body[40:56]), now) {
		return nil, errors.New("chameleon: client hello replayed")
	}
	cpub, err := ecdh.X25519().NewPublicKey(body[:32])
	if err != nil {
		return nil, err
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	dh, err := eph.ECDH(cpub)
	if err != nil {
		return nil, err
	}
	sbody := make([]byte, 32+16)
	copy(sbody, eph.PublicKey().Bytes())
	if _, err := rand.Read(sbody[32:]); err != nil {
		return nil, err
	}
	hello, err := sealNoiseHandshakePacket(psk, false, chameleonHelloServer, sbody,
		noiseRandomPadLen(noiseHandshakePadMin, noiseHandshakePadMax))
	if err != nil {
		return nil, err
	}
	if _, err := cover.Write(hello); err != nil {
		return nil, err
	}
	c2s, s2c := chameleonDeriveKeys(psk, dh, body[40:56], sbody[32:48])
	clear(dh)
	return &chameleonSecureConn{cover: cover, tx: s2c, rx: c2s}, nil
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

type chameleonServer struct {
	*bpServer
	ln   net.Listener
	once sync.Once
}

func (s *chameleonServer) Close() error {
	err := s.ln.Close()
	s.once.Do(s.shutdown)
	return err
}
func (s *chameleonServer) Accept() (net.Conn, error) { return s.ln.Accept() }
func (s *chameleonServer) Addr() net.Addr            { return s.ln.Addr() }

func startChameleonServerListener(peer ServerPeer, tc TunnelConfig) (net.Listener, error) {
	ln, err := net.Listen("tcp", carrierListenAddr(tc))
	if err != nil {
		return nil, err
	}
	srv := &chameleonServer{bpServer: newBPServer(peer, tc, chameleonAuthLabel), ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.handleConn(c)
		}
	}()
	return srv, nil
}

func chameleonLooksHTTP(b []byte) bool {
	for _, m := range []string{"GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE "} {
		if bytes.HasPrefix(b, []byte(m)) {
			return true
		}
	}
	return false
}

func chameleonLooksASCII6(b []byte) bool {
	if len(b) < chameleonDemuxPeek {
		return false
	}
	for _, x := range b[:chameleonDemuxPeek] {
		if !chameleonAlphabetSet[x] {
			return false
		}
	}
	return true
}

// chameleonDemux classifies a connection by its first bytes.
func chameleonDemux(first []byte) string {
	switch {
	case chameleonLooksHTTP(first):
		return chameleonCoverNDJSON
	case chameleonLooksASCII6(first):
		return chameleonCoverASCII6
	default:
		return chameleonCoverNoise
	}
}

func (s *chameleonServer) handleConn(conn net.Conn) {
	enableKeepAlive(conn)
	_ = conn.SetDeadline(time.Now().Add(chameleonHandshakeTO))
	remoteHost := extractHostOnly(conn.RemoteAddr().String())
	br := bufio.NewReaderSize(conn, chameleonMaxLine)
	first, err := br.Peek(chameleonDemuxPeek)
	if err != nil && len(first) == 0 {
		_ = conn.Close()
		return
	}
	psk, err := chameleonPSK(s.peer)
	if err != nil {
		_ = conn.Close()
		return
	}

	var cover io.ReadWriteCloser
	switch chameleonDemux(first) {
	case chameleonCoverNDJSON:
		cover = s.acceptHTTPCover(conn, br)
		if cover == nil {
			return
		}
	case chameleonCoverASCII6:
		cover = newChameleonASCII6Cover(conn, br, psk)
	default:
		cover = &chameleonRawCover{Conn: conn, r: br}
	}

	sc, err := chameleonServerHandshake(cover, psk)
	if err != nil {
		if _, isHTTP := cover.(*chameleonNDJSONCover); isHTTP {
			_ = cover.Close()
			return
		}
		drainNoisePreAuth(conn) // no answer, no early close (until the deadline)
		_ = conn.Close()
		return
	}
	_ = conn.SetDeadline(time.Time{})
	s.serveConn(sc, remoteHost)
}

func chameleonJSONError(conn net.Conn, code int, errName, msg string) {
	body, _ := json.Marshal(map[string]string{"error": errName, "message": msg})
	body = append(body, '\n')
	resp := fmt.Sprintf("HTTP/1.1 %d %s\r\nServer: nginx\r\nDate: %s\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n",
		code, http.StatusText(code), time.Now().UTC().Format(http.TimeFormat), len(body))
	if code == http.StatusUnauthorized {
		resp += "WWW-Authenticate: Bearer realm=\"logs\", error=\"invalid_token\"\r\n"
	}
	_, _ = conn.Write(append([]byte(resp+"\r\n"), body...))
}

// acceptHTTPCover parses and authenticates the log-upload request; on any
// failure it answers like a REST API (401/404 JSON) and closes.
func (s *chameleonServer) acceptHTTPCover(conn net.Conn, br *bufio.Reader) io.ReadWriteCloser {
	req, err := http.ReadRequest(br)
	if err != nil {
		chameleonJSONError(conn, http.StatusBadRequest, "bad_request", "malformed request")
		_ = conn.Close()
		return nil
	}
	if req.Method != http.MethodPost || req.URL.Path != chameleonHTTPPath {
		chameleonJSONError(conn, http.StatusNotFound, "not_found", "route not found")
		_ = conn.Close()
		return nil
	}
	auth := req.Header.Get("Authorization")
	tok, ok := strings.CutPrefix(auth, "Bearer ")
	key, kerr := carrierPeerAuthKey(s.peer)
	if !ok || kerr != nil || carrierVerifyToken(key, chameleonHTTPLabel, "upload", strings.TrimSpace(tok)) != nil {
		chameleonJSONError(conn, http.StatusUnauthorized, "unauthorized", "missing or invalid bearer token")
		_ = conn.Close()
		return nil
	}
	if !strings.HasPrefix(strings.ToLower(req.Header.Get("Content-Type")), "application/x-ndjson") ||
		len(req.TransferEncoding) == 0 || req.TransferEncoding[0] != "chunked" {
		chameleonJSONError(conn, http.StatusUnsupportedMediaType, "unsupported_media_type", "expected chunked application/x-ndjson")
		_ = conn.Close()
		return nil
	}
	hdr := "HTTP/1.1 200 OK\r\nServer: nginx\r\nDate: " + time.Now().UTC().Format(http.TimeFormat) +
		"\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\nCache-Control: no-store\r\nX-Request-Id: " +
		chameleonRequestID() + "\r\n\r\n"
	if _, err := conn.Write([]byte(hdr)); err != nil {
		_ = conn.Close()
		return nil
	}
	return newChameleonNDJSONCover(conn, req.Body, "ingest")
}

func chameleonRequestID() string {
	h, _ := randomHex(16)
	return h
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

var chameleonUserAgents = []string{
	"logship/2.4.1 (linux; amd64)",
	"vector/0.41.1 (x86_64-unknown-linux-gnu)",
	"fluent-bit/3.1.9",
	"filebeat/8.15.2 (amd64)",
}

func chameleonDialCover(peer ServerPeer, tc TunnelConfig, cover string, psk []byte, timeout time.Duration) (io.ReadWriteCloser, error) {
	host := strings.TrimSpace(peer.IP)
	if host == "" {
		return nil, errors.New("remote IP missing")
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(tc.ListenPort)), timeout)
	if err != nil {
		return nil, err
	}
	enableKeepAlive(conn)
	_ = conn.SetDeadline(time.Now().Add(timeout + chameleonHandshakeTO))
	switch cover {
	case chameleonCoverASCII6:
		return newChameleonASCII6Cover(conn, bufio.NewReaderSize(conn, chameleonMaxLine), psk), nil
	case chameleonCoverNDJSON:
		key, err := carrierPeerAuthKey(peer)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		tok, err := carrierSignToken(key, chameleonHTTPLabel, "upload")
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		hostHdr := strings.TrimSpace(tc.SNI)
		if hostHdr == "" {
			hostHdr = host
		}
		req := "POST " + chameleonHTTPPath + " HTTP/1.1\r\n" +
			"Host: " + hostHdr + "\r\n" +
			"User-Agent: " + chameleonUserAgents[mrand.IntN(len(chameleonUserAgents))] + "\r\n" +
			"Authorization: Bearer " + tok + "\r\n" +
			"Content-Type: application/x-ndjson\r\n" +
			"Accept: application/x-ndjson\r\n" +
			"Transfer-Encoding: chunked\r\n" +
			"\r\n"
		if _, err := conn.Write([]byte(req)); err != nil {
			_ = conn.Close()
			return nil, err
		}
		br := bufio.NewReaderSize(conn, chameleonMaxLine)
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			_ = conn.Close()
			if resp.StatusCode == http.StatusUnauthorized {
				return nil, errors.New("chameleon: 401 unauthenticated")
			}
			return nil, fmt.Errorf("chameleon: HTTP %d", resp.StatusCode)
		}
		return newChameleonNDJSONCover(conn, resp.Body, "agent"), nil
	default:
		return &chameleonRawCover{Conn: conn, r: conn}, nil
	}
}

// chameleonDialHook lets tests observe the chosen cover. nil in production.
var chameleonDialHook func(cover string)

func chameleonDialConn(peer ServerPeer, tc TunnelConfig, timeout time.Duration) (io.ReadWriteCloser, time.Duration, error) {
	psk, err := chameleonPSK(peer)
	if err != nil {
		return nil, 0, err
	}
	cover := chameleonPickCover(bpPoolKey(chameleonAuthLabel, peer, tc), chameleonCoversFor(tc))
	if h := chameleonDialHook; h != nil {
		h(cover)
	}
	cv, err := chameleonDialCover(peer, tc, cover, psk, timeout)
	if err != nil {
		return nil, 0, err
	}
	sc, err := chameleonClientHandshake(cv, psk)
	if err != nil {
		_ = cv.Close()
		return nil, 0, err
	}
	if nc, ok := chameleonNetConn(cv); ok {
		_ = nc.SetDeadline(time.Time{})
	}
	return sc, chameleonRotationAge(), nil
}

func chameleonNetConn(cv io.ReadWriteCloser) (net.Conn, bool) {
	switch c := cv.(type) {
	case *chameleonRawCover:
		return c.Conn, true
	case *chameleonASCII6Cover:
		return c.Conn, true
	case *chameleonNDJSONCover:
		return c.Conn, true
	}
	return nil, false
}

func startChameleonPeerListeners(peer ServerPeer, tc TunnelConfig, bindEntries bool) []net.Listener {
	var out []net.Listener
	if ln, err := startChameleonServerListener(peer, tc); err == nil {
		out = append(out, ln)
	}
	return append(out, bpBindEntries(peer, tc, bindEntries)...)
}

func forwardChameleonTraffic(client net.Conn, peer ServerPeer, tc TunnelConfig, targetPort string) {
	bpForwardTraffic(chameleonAuthLabel, chameleonDialConn, client, peer, tc, targetPort)
}

func probeChameleon(peer ServerPeer, tc TunnelConfig, _ string) MethodResult {
	return bpProbe(chameleonAuthLabel, chameleonDialConn, peer, tc)
}

func pushChameleonParitySync(peer ServerPeer, tc TunnelConfig, latencyMS int64) bool {
	return bpPushParitySync(chameleonAuthLabel, chameleonDialConn, peer, tc, latencyMS)
}

func stopChameleonPeerResources(peerID string) {
	stopBPPeerSessions(chameleonAuthLabel, peerID)
}
