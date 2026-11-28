package main

// Method 30 — AnyTLS-style (padded TLS). EXPERIMENTAL.
//
// An in-tree implementation of the AnyTLS design (github.com/anytls/anytls-go,
// sing-box "anytls"): the point of AnyTLS is to hide the TLS-in-TLS record
// length signature that plain proxied TLS leaks, by
//
//   - an outer TLS 1.3 connection whose ClientHello is a real Chrome
//     fingerprint (uTLS, HelloChrome_Auto), authenticity by the engine's
//     SHA-256 certificate pin (self-signed carrier cert, same trust model as
//     methods 02/03/18);
//   - a first packet  sha256(password) | uint16 padding0-len | padding0
//     (password derived from the pairing secret, see anytlsPassword);
//   - a session layer that multiplexes streams in frames
//     cmd(uint8) | streamID(uint32 BE) | len(uint16 BE) | data
//     with the AnyTLS command set (waste/SYN/PSH/FIN/settings/alert/
//     update-padding-scheme/SYNACK/heart-request/heart-response/server-settings);
//   - a padding scheme (AnyTLS syntax, "stop=N" + "i=min-max,c,..." lines)
//     that splits and pads the first N writes of every session into records of
//     scheme-chosen sizes, filling the gaps with cmdWaste frames;
//   - client session reuse: a session whose last stream closed goes back into
//     an idle pool (newest first) and is closed after anytlsIdleTimeout.
//
// Differences from upstream AnyTLS (both ends are Sahand, so wire
// compatibility with anytls-go clients is not a goal):
//   - the first bytes of every stream are  uint16 len | "<purpose> <token>"
//     instead of a SOCKS address, purpose ∈ {probe, sync, forward:<port>} and
//     token = carrierSignToken (HMAC of the pairing-derived key with timestamp
//     window and single-use nonce), so every stream is authorised on its own
//     and forward ports are enforced against ForwardPorts;
//   - the server answers every SYN with SYNACK (empty = ok, text = refusal)
//     only after authorising the stream, and the client waits for it;
//   - FIN is a half-close (EOF of one direction); FIN carrying "rst" aborts the
//     stream in both directions;
//   - the server pads its first writes with the same scheme (upstream pads
//     the client direction only);
//   - unauthenticated connections are answered like a plain nginx HTTPS site
//     (HTTP/1.1 404) instead of being dropped.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
)

const (
	anytlsMethodID  = 30
	anytlsAuthLabel = "anytls"

	// AnyTLS default padding scheme (anytls-go padding.DefaultPaddingScheme).
	anytlsDefaultPaddingScheme = "stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000"

	anytlsCmdWaste               = 0
	anytlsCmdSYN                 = 1
	anytlsCmdPSH                 = 2
	anytlsCmdFIN                 = 3
	anytlsCmdSettings            = 4
	anytlsCmdAlert               = 5
	anytlsCmdUpdatePaddingScheme = 6
	anytlsCmdSYNACK              = 7
	anytlsCmdHeartRequest        = 8
	anytlsCmdHeartResponse       = 9
	anytlsCmdServerSettings      = 10

	anytlsHeaderLen       = 7
	anytlsAuthLen         = sha256.Size + 2
	anytlsMaxFrameData    = 16 * 1024
	anytlsStreamRecvCap   = 1 << 20 // per-stream receive buffer before the session reader blocks
	anytlsMaxStreams      = 1024    // per server session
	anytlsMaxRequestLen   = 1024
	anytlsMaxProbeBody    = 256
	anytlsMaxSyncBody     = 256 * 1024
	anytlsMaxAuthPadding  = 16 * 1024
	anytlsHandshakeTO     = 10 * time.Second
	anytlsIdleTimeout     = 30 * time.Second
	anytlsMaxIdleSessions = 8
	anytlsPaddingCheck    = -1
	anytlsMaxSchemeStop   = 1024
	anytlsMaxSchemeSize   = 65535 - anytlsHeaderLen
	anytlsFallbackMaxHead = 8 * 1024
)

var errAnyTLSStreamReset = errors.New("anytls: stream reset by peer")

// ---------------------------------------------------------------------------
// Padding scheme
// ---------------------------------------------------------------------------

type anytlsSizeRange struct{ min, max int } // min == anytlsPaddingCheck → "c"

type anytlsPaddingScheme struct {
	raw   string // canonical form (newline separated), what padding-md5 covers
	stop  int
	rules map[int][]anytlsSizeRange
}

// parseAnyTLSPaddingScheme accepts the AnyTLS syntax; lines may be separated
// by newlines or ';' (handy for a single-line panel field).
func parseAnyTLSPaddingScheme(s string) (*anytlsPaddingScheme, error) {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, ";", "\n")
	ps := &anytlsPaddingScheme{stop: -1, rules: make(map[int][]anytlsSizeRange)}
	var canon []string
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("padding scheme: bad line %q", line)
		}
		k, v = strings.TrimSpace(k), strings.ReplaceAll(strings.TrimSpace(v), " ", "")
		if k == "stop" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 || n > anytlsMaxSchemeStop {
				return nil, fmt.Errorf("padding scheme: bad stop %q", v)
			}
			ps.stop = n
			canon = append(canon, "stop="+strconv.Itoa(n))
			continue
		}
		idx, err := strconv.Atoi(k)
		if err != nil || idx < 0 || idx > anytlsMaxSchemeStop {
			return nil, fmt.Errorf("padding scheme: bad key %q", k)
		}
		if _, dup := ps.rules[idx]; dup {
			return nil, fmt.Errorf("padding scheme: duplicate key %d", idx)
		}
		var ranges []anytlsSizeRange
		for _, part := range strings.Split(v, ",") {
			if part == "c" {
				ranges = append(ranges, anytlsSizeRange{anytlsPaddingCheck, anytlsPaddingCheck})
				continue
			}
			a, b, ok := strings.Cut(part, "-")
			if !ok {
				b = a
			}
			lo, e1 := strconv.Atoi(a)
			hi, e2 := strconv.Atoi(b)
			if e1 != nil || e2 != nil || lo < 1 || hi < lo || hi > anytlsMaxSchemeSize {
				return nil, fmt.Errorf("padding scheme: bad size range %q", part)
			}
			ranges = append(ranges, anytlsSizeRange{lo, hi})
		}
		if len(ranges) == 0 {
			return nil, fmt.Errorf("padding scheme: empty rule %d", idx)
		}
		ps.rules[idx] = ranges
		canon = append(canon, strconv.Itoa(idx)+"="+v)
	}
	if ps.stop < 0 {
		return nil, errors.New("padding scheme: missing stop=")
	}
	ps.raw = strings.Join(canon, "\n")
	return ps, nil
}

func (ps *anytlsPaddingScheme) md5Hex() string {
	sum := md5.Sum([]byte(ps.raw))
	return hex.EncodeToString(sum[:])
}

// recordSizes returns the record payload sizes for write number pkt
// (anytlsPaddingCheck marks a "c": stop when the payload is exhausted).
func (ps *anytlsPaddingScheme) recordSizes(pkt int) []int {
	rs := ps.rules[pkt]
	out := make([]int, 0, len(rs))
	for _, r := range rs {
		if r.min == anytlsPaddingCheck {
			out = append(out, anytlsPaddingCheck)
			continue
		}
		n := r.min
		if r.max > r.min {
			n += mrand.IntN(r.max - r.min + 1)
		}
		out = append(out, n)
	}
	return out
}

var anytlsDefaultScheme = func() *anytlsPaddingScheme {
	ps, err := parseAnyTLSPaddingScheme(anytlsDefaultPaddingScheme)
	if err != nil {
		panic(err)
	}
	return ps
}()

// anytlsSchemeFor returns the tunnel's padding scheme; empty or invalid
// values fall back to the AnyTLS default.
func anytlsSchemeFor(tc TunnelConfig) *anytlsPaddingScheme {
	if strings.TrimSpace(tc.AnyTLSPadding) == "" {
		return anytlsDefaultScheme
	}
	ps, err := parseAnyTLSPaddingScheme(tc.AnyTLSPadding)
	if err != nil {
		return anytlsDefaultScheme
	}
	return ps
}

// ---------------------------------------------------------------------------
// Authentication
// ---------------------------------------------------------------------------

// anytlsPassword derives the AnyTLS password from the pairing-derived peer
// key; the wire carries only sha256(password), inside pinned TLS 1.3.
func anytlsPasswordHash(peer ServerPeer) ([]byte, error) {
	key, err := carrierPeerAuthKey(peer)
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("sahand-anytls-password-v1|" + peer.ID))
	password := hex.EncodeToString(mac.Sum(nil))
	sum := sha256.Sum256([]byte(password))
	return sum[:], nil
}

func anytlsBuildAuthPacket(hash []byte, ps *anytlsPaddingScheme) []byte {
	padLen := 0
	if sizes := ps.recordSizes(0); len(sizes) > 0 && sizes[0] > 0 {
		padLen = sizes[0]
	}
	pkt := make([]byte, anytlsAuthLen+padLen)
	copy(pkt, hash)
	binary.BigEndian.PutUint16(pkt[sha256.Size:], uint16(padLen))
	return pkt
}

func anytlsStreamRequest(peer ServerPeer, purpose string) ([]byte, error) {
	key, err := carrierPeerAuthKey(peer)
	if err != nil {
		return nil, err
	}
	tok, err := carrierSignToken(key, anytlsAuthLabel, purpose)
	if err != nil {
		return nil, err
	}
	return []byte(purpose + " " + tok), nil
}

// ---------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------

type anytlsSession struct {
	conn     net.Conn
	r        io.Reader
	isClient bool

	wmu         sync.Mutex
	pending     []byte // client: settings frame, sent with the first stream
	padding     *anytlsPaddingScheme
	sendPadding bool
	pktCounter  int

	mu      sync.Mutex
	streams map[uint32]*anytlsStream
	nextSID uint32

	closed    chan struct{}
	closeOnce sync.Once

	onStream        func(*anytlsStream)  // server: new stream
	onIdle          func(*anytlsSession) // client: last stream closed
	onPaddingUpdate func(string)         // client: server pushed a scheme
	serverScheme    func() *anytlsPaddingScheme

	// client pool bookkeeping (guarded by the pool's mutex)
	idleSince time.Time
	inPool    bool
}

func newAnyTLSSession(conn net.Conn, r io.Reader, isClient bool, ps *anytlsPaddingScheme) *anytlsSession {
	if r == nil {
		r = conn
	}
	return &anytlsSession{
		conn:        conn,
		r:           r,
		isClient:    isClient,
		padding:     ps,
		sendPadding: ps != nil && ps.stop > 0,
		streams:     make(map[uint32]*anytlsStream),
		closed:      make(chan struct{}),
	}
}

func (s *anytlsSession) isClosed() bool {
	select {
	case <-s.closed:
		return true
	default:
		return false
	}
}

func (s *anytlsSession) Close() error {
	s.closeOnce.Do(func() {
		close(s.closed)
		_ = s.conn.Close()
		s.mu.Lock()
		list := make([]*anytlsStream, 0, len(s.streams))
		for _, st := range s.streams {
			list = append(list, st)
		}
		s.streams = map[uint32]*anytlsStream{}
		s.mu.Unlock()
		for _, st := range list {
			st.fail(net.ErrClosed)
		}
	})
	return nil
}

func (s *anytlsSession) numStreams() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.streams)
}

func anytlsFrame(cmd byte, sid uint32, data []byte) []byte {
	f := make([]byte, anytlsHeaderLen+len(data))
	f[0] = cmd
	binary.BigEndian.PutUint32(f[1:5], sid)
	binary.BigEndian.PutUint16(f[5:7], uint16(len(data)))
	copy(f[anytlsHeaderLen:], data)
	return f
}

func anytlsWasteFrame(n int) []byte {
	f := make([]byte, anytlsHeaderLen+n)
	f[0] = anytlsCmdWaste
	binary.BigEndian.PutUint16(f[5:7], uint16(n))
	return f
}

// writeConn writes b (one or more whole frames) to the connection, applying
// the padding scheme to the first `stop` writes of the session exactly like
// anytls-go's Session.writeConn.
func (s *anytlsSession) writeConn(b []byte) (int, error) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if len(s.pending) > 0 {
		b = append(append([]byte{}, s.pending...), b...)
		s.pending = nil
	}
	if !s.sendPadding {
		return s.conn.Write(b)
	}
	s.pktCounter++
	pkt := s.pktCounter
	if pkt >= s.padding.stop {
		s.sendPadding = false
		return s.conn.Write(b)
	}
	n := 0
	for _, l := range s.padding.recordSizes(pkt) {
		remain := len(b)
		if l == anytlsPaddingCheck {
			if remain == 0 {
				break
			}
			continue
		}
		switch {
		case remain > l: // the whole record is payload
			if _, err := s.conn.Write(b[:l]); err != nil {
				return n, err
			}
			n += l
			b = b[l:]
		case remain > 0: // last part of the payload + waste frame up to l
			rec := b
			if padLen := l - remain - anytlsHeaderLen; padLen > 0 {
				rec = append(append(make([]byte, 0, l), b...), anytlsWasteFrame(padLen)...)
			}
			if _, err := s.conn.Write(rec); err != nil {
				return n, err
			}
			n += remain
			b = nil
		default: // pure padding record
			if _, err := s.conn.Write(anytlsWasteFrame(l)); err != nil {
				return n, err
			}
		}
	}
	if len(b) > 0 {
		m, err := s.conn.Write(b)
		return n + m, err
	}
	return n, nil
}

func (s *anytlsSession) writeFrame(cmd byte, sid uint32, data []byte) error {
	_, err := s.writeConn(anytlsFrame(cmd, sid, data))
	return err
}

func (s *anytlsSession) newStream(sid uint32) *anytlsStream {
	st := &anytlsStream{sess: s, id: sid, synack: make(chan string, 1)}
	st.rcond = sync.NewCond(&st.rmu)
	return st
}

// openStream (client) registers a stream, sends SYN + PSH(request) in one write
// (the first one also carries the pending settings frame) and waits for SYNACK.
func (s *anytlsSession) openStream(req []byte, timeout time.Duration) (*anytlsStream, error) {
	if len(req) == 0 || len(req) > anytlsMaxRequestLen {
		return nil, errors.New("anytls: bad stream request")
	}
	s.mu.Lock()
	if s.isClosed() {
		s.mu.Unlock()
		return nil, net.ErrClosed
	}
	s.nextSID++
	sid := s.nextSID
	st := s.newStream(sid)
	s.streams[sid] = st
	s.mu.Unlock()

	hdr := make([]byte, 2+len(req))
	binary.BigEndian.PutUint16(hdr, uint16(len(req)))
	copy(hdr[2:], req)
	buf := append(anytlsFrame(anytlsCmdSYN, sid, nil), anytlsFrame(anytlsCmdPSH, sid, hdr)...)
	if _, err := s.writeConn(buf); err != nil {
		st.Close()
		s.Close()
		return nil, err
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case msg := <-st.synack:
		if msg != "" {
			st.Close()
			return nil, errors.New("anytls: stream rejected: " + msg)
		}
		return st, nil
	case <-s.closed:
		st.Close()
		return nil, errors.New("anytls: session closed before SYNACK")
	case <-timer.C:
		st.Close()
		return nil, errors.New("anytls: SYNACK timeout")
	}
}

func (s *anytlsSession) removeStream(st *anytlsStream) {
	s.mu.Lock()
	if cur, ok := s.streams[st.id]; ok && cur == st {
		delete(s.streams, st.id)
	}
	left := len(s.streams)
	s.mu.Unlock()
	if left == 0 && s.isClient && s.onIdle != nil && !s.isClosed() {
		s.onIdle(s)
	}
}

func (s *anytlsSession) recvLoop() {
	defer s.Close()
	hdr := make([]byte, anytlsHeaderLen)
	for {
		if _, err := io.ReadFull(s.r, hdr); err != nil {
			return
		}
		cmd := hdr[0]
		sid := binary.BigEndian.Uint32(hdr[1:5])
		n := int(binary.BigEndian.Uint16(hdr[5:7]))
		var data []byte
		if n > 0 {
			if cmd == anytlsCmdWaste {
				if _, err := io.CopyN(io.Discard, s.r, int64(n)); err != nil {
					return
				}
				continue
			}
			data = make([]byte, n)
			if _, err := io.ReadFull(s.r, data); err != nil {
				return
			}
		}
		switch cmd {
		case anytlsCmdWaste, anytlsCmdHeartResponse, anytlsCmdServerSettings:
		case anytlsCmdPSH:
			if st := s.lookup(sid); st != nil && len(data) > 0 {
				st.push(data)
			}
		case anytlsCmdFIN:
			if st := s.lookup(sid); st != nil {
				if string(data) == "rst" {
					st.fail(errAnyTLSStreamReset)
				} else {
					st.remoteFin()
				}
			}
		case anytlsCmdSYN:
			if s.isClient || sid == 0 {
				return
			}
			s.mu.Lock()
			_, dup := s.streams[sid]
			full := len(s.streams) >= anytlsMaxStreams
			var st *anytlsStream
			if !dup && !full {
				st = s.newStream(sid)
				s.streams[sid] = st
			}
			s.mu.Unlock()
			if dup {
				return
			}
			if full {
				_ = s.writeFrame(anytlsCmdFIN, sid, []byte("rst"))
				continue
			}
			if s.onStream != nil {
				go s.onStream(st)
			} else {
				st.Close()
			}
		case anytlsCmdSYNACK:
			if st := s.lookup(sid); st != nil {
				select {
				case st.synack <- string(data):
				default:
				}
			}
		case anytlsCmdSettings:
			if s.isClient {
				return
			}
			s.handleSettings(string(data))
		case anytlsCmdUpdatePaddingScheme:
			if s.isClient && s.onPaddingUpdate != nil {
				s.onPaddingUpdate(string(data))
			}
		case anytlsCmdHeartRequest:
			_ = s.writeFrame(anytlsCmdHeartResponse, sid, nil)
		case anytlsCmdAlert:
			return
		default:
			return
		}
	}
}

func (s *anytlsSession) lookup(sid uint32) *anytlsStream {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.streams[sid]
}

func (s *anytlsSession) handleSettings(body string) {
	md5Hex := ""
	for _, line := range strings.Split(body, "\n") {
		if k, v, ok := strings.Cut(line, "="); ok && strings.TrimSpace(k) == "padding-md5" {
			md5Hex = strings.TrimSpace(v)
		}
	}
	if s.serverScheme != nil {
		if ps := s.serverScheme(); ps != nil && !strings.EqualFold(md5Hex, ps.md5Hex()) {
			_ = s.writeFrame(anytlsCmdUpdatePaddingScheme, 0, []byte(ps.raw))
		}
	}
	_ = s.writeFrame(anytlsCmdServerSettings, 0, []byte("v=2"))
}

// ---------------------------------------------------------------------------
// Stream
// ---------------------------------------------------------------------------

type anytlsStream struct {
	sess   *anytlsSession
	id     uint32
	synack chan string

	rmu     sync.Mutex
	rcond   *sync.Cond
	rbuf    [][]byte
	rbufLen int
	rEOF    bool
	rErr    error

	wmu     sync.Mutex  // serialises Write/CloseWrite so FIN follows the data
	wclosed atomic.Bool // set without wmu by fail() so the session reader never blocks on a writer

	closeOnce sync.Once
}

func (st *anytlsStream) push(data []byte) {
	st.rmu.Lock()
	defer st.rmu.Unlock()
	for st.rbufLen >= anytlsStreamRecvCap && st.rErr == nil && !st.sess.isClosed() {
		st.rcond.Wait()
	}
	if st.rErr != nil || st.rEOF {
		return
	}
	st.rbuf = append(st.rbuf, data)
	st.rbufLen += len(data)
	st.rcond.Broadcast()
}

func (st *anytlsStream) remoteFin() {
	st.rmu.Lock()
	st.rEOF = true
	st.rcond.Broadcast()
	st.rmu.Unlock()
}

func (st *anytlsStream) fail(err error) {
	st.rmu.Lock()
	if st.rErr == nil {
		st.rErr = err
	}
	st.rcond.Broadcast()
	st.rmu.Unlock()
	st.wclosed.Store(true)
}

func (st *anytlsStream) Read(p []byte) (int, error) {
	st.rmu.Lock()
	defer st.rmu.Unlock()
	for len(st.rbuf) == 0 && !st.rEOF && st.rErr == nil {
		st.rcond.Wait()
	}
	if len(st.rbuf) > 0 {
		n := copy(p, st.rbuf[0])
		if n == len(st.rbuf[0]) {
			st.rbuf[0] = nil
			st.rbuf = st.rbuf[1:]
		} else {
			st.rbuf[0] = st.rbuf[0][n:]
		}
		st.rbufLen -= n
		st.rcond.Broadcast()
		return n, nil
	}
	if st.rErr != nil {
		return 0, st.rErr
	}
	return 0, io.EOF
}

func (st *anytlsStream) Write(p []byte) (int, error) {
	st.wmu.Lock()
	defer st.wmu.Unlock()
	total := 0
	for len(p) > 0 {
		if st.wclosed.Load() {
			return total, io.ErrClosedPipe
		}
		chunk := p
		if len(chunk) > anytlsMaxFrameData {
			chunk = chunk[:anytlsMaxFrameData]
		}
		if err := st.sess.writeFrame(anytlsCmdPSH, st.id, chunk); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (st *anytlsStream) sendSynAck(msg string) error {
	return st.sess.writeFrame(anytlsCmdSYNACK, st.id, []byte(msg))
}

// CloseWrite sends FIN: the peer reads EOF, the other direction stays open.
func (st *anytlsStream) CloseWrite() error {
	st.wmu.Lock()
	defer st.wmu.Unlock()
	if st.wclosed.Swap(true) {
		return nil
	}
	return st.sess.writeFrame(anytlsCmdFIN, st.id, nil)
}

// Close tears the stream down; if the peer may still send, it is told to stop
// (FIN "rst").
func (st *anytlsStream) Close() error {
	st.closeOnce.Do(func() {
		st.rmu.Lock()
		remoteOpen := !st.rEOF && st.rErr == nil
		if st.rErr == nil {
			st.rErr = net.ErrClosed
		}
		st.rbuf, st.rbufLen = nil, 0
		st.rcond.Broadcast()
		st.rmu.Unlock()

		sendFin := !st.wclosed.Swap(true)
		if !st.sess.isClosed() {
			if remoteOpen {
				_ = st.sess.writeFrame(anytlsCmdFIN, st.id, []byte("rst"))
			} else if sendFin {
				_ = st.sess.writeFrame(anytlsCmdFIN, st.id, nil)
			}
		}
		st.sess.removeStream(st)
	})
	return nil
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

type anytlsServer struct {
	peer   ServerPeer
	tc     TunnelConfig
	scheme *anytlsPaddingScheme
	tlsCfg *tls.Config

	mu       sync.Mutex
	sessions map[*anytlsSession]struct{}
	conns    map[net.Conn]struct{}
	closed   bool
}

func startAnyTLSServerListener(boundPeer ServerPeer, tc TunnelConfig) (net.Listener, error) {
	ln, err := net.Listen("tcp", carrierListenAddr(tc))
	if err != nil {
		return nil, err
	}
	srv := &anytlsServer{
		peer:     boundPeer,
		tc:       tc,
		scheme:   anytlsSchemeFor(tc),
		tlsCfg:   carrierServerTLSConfig([]string{"http/1.1"}),
		sessions: make(map[*anytlsSession]struct{}),
		conns:    make(map[net.Conn]struct{}),
	}
	go srv.serve(ln)
	return &carrierListener{Listener: ln, onClose: srv.closeAll}, nil
}

// startAnyTLSPeerListeners is the engine hook: the carrier listener plus the
// entry ports (master side, Traffic Tunnel on).
func startAnyTLSPeerListeners(peer ServerPeer, tc TunnelConfig, bindEntries bool) []net.Listener {
	var out []net.Listener
	if ln, err := startAnyTLSServerListener(peer, tc); err == nil {
		out = append(out, ln)
	}
	if tc.Enabled && peer.IP != "" && bindEntries {
		for _, fp := range parsePortList(tc.ForwardPorts) {
			targetPort := fp
			entryLn, err := net.Listen("tcp", "0.0.0.0:"+targetPort)
			if err == nil {
				out = append(out, entryLn)
				go acceptTrafficEntryLoop(entryLn, peer, tc, targetPort)
			}
		}
	}
	return out
}

func (srv *anytlsServer) closeAll() {
	srv.mu.Lock()
	srv.closed = true
	sessions := srv.sessions
	conns := srv.conns
	srv.sessions = map[*anytlsSession]struct{}{}
	srv.conns = map[net.Conn]struct{}{}
	srv.mu.Unlock()
	for s := range sessions {
		s.Close()
	}
	for c := range conns {
		_ = c.Close()
	}
}

func (srv *anytlsServer) track(c net.Conn) bool {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.closed {
		return false
	}
	srv.conns[c] = struct{}{}
	return true
}

func (srv *anytlsServer) untrack(c net.Conn) {
	srv.mu.Lock()
	delete(srv.conns, c)
	srv.mu.Unlock()
}

func (srv *anytlsServer) serve(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go srv.handleConn(c)
	}
}

func anytlsLooksLikeHTTP(b []byte) bool {
	for _, m := range []string{"GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE ", "PRI "} {
		if len(b) >= len(m) {
			if string(b[:len(m)]) == m {
				return true
			}
		} else if strings.HasPrefix(m, string(b)) && len(b) > 0 {
			return true
		}
	}
	return false
}

const anytlsNotFoundBody = "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"

// anytlsServeFallback answers like a plain nginx HTTPS site: finish reading an
// HTTP request head (if it is one) and return 404.
func anytlsServeFallback(c net.Conn, r io.Reader, buf []byte) {
	if anytlsLooksLikeHTTP(buf) {
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		tmp := make([]byte, 2048)
		for !bytes.Contains(buf, []byte("\r\n\r\n")) && len(buf) < anytlsFallbackMaxHead {
			n, err := r.Read(tmp)
			buf = append(buf, tmp[:n]...)
			if err != nil {
				break
			}
		}
	}
	_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	resp := "HTTP/1.1 404 Not Found\r\n" +
		"Server: nginx\r\n" +
		"Date: " + time.Now().UTC().Format(http.TimeFormat) + "\r\n" +
		"Content-Type: text/html\r\n" +
		"Content-Length: " + strconv.Itoa(len(anytlsNotFoundBody)) + "\r\n" +
		"Connection: close\r\n\r\n" + anytlsNotFoundBody
	_, _ = io.WriteString(c, resp)
}

func (srv *anytlsServer) handleConn(raw net.Conn) {
	enableKeepAlive(raw)
	tconn := tls.Server(raw, srv.tlsCfg)
	if !srv.track(tconn) {
		_ = raw.Close()
		return
	}
	handedOff := false
	defer func() {
		srv.untrack(tconn)
		if !handedOff {
			_ = tconn.Close()
		}
	}()
	_ = raw.SetDeadline(time.Now().Add(anytlsHandshakeTO))
	if err := tconn.Handshake(); err != nil {
		return
	}
	br := bufio.NewReaderSize(tconn, 32*1024)

	// Read the auth header. Never decide on a partial prefix of the secret
	// hash (that would be a byte-by-byte oracle): wait for the full 34 bytes,
	// or for a complete HTTP request head, or time out.
	buf := make([]byte, 0, 512)
	tmp := make([]byte, 512)
	for len(buf) < anytlsAuthLen && !bytes.Contains(buf, []byte("\r\n\r\n")) {
		n, err := br.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if err != nil {
			if len(buf) > 0 && anytlsLooksLikeHTTP(buf) {
				anytlsServeFallback(tconn, br, buf)
			}
			return
		}
	}
	want, err := anytlsPasswordHash(srv.peer)
	if err != nil || len(buf) < anytlsAuthLen || subtle.ConstantTimeCompare(buf[:sha256.Size], want) != 1 {
		anytlsServeFallback(tconn, br, buf)
		return
	}
	padLen := int(binary.BigEndian.Uint16(buf[sha256.Size:anytlsAuthLen]))
	if padLen > anytlsMaxAuthPadding {
		return
	}
	rest := buf[anytlsAuthLen:]
	if len(rest) >= padLen {
		rest = rest[padLen:]
	} else {
		if _, err := io.CopyN(io.Discard, br, int64(padLen-len(rest))); err != nil {
			return
		}
		rest = nil
	}
	_ = raw.SetDeadline(time.Time{})

	remoteHost, _, _ := net.SplitHostPort(raw.RemoteAddr().String())
	sess := newAnyTLSSession(tconn, io.MultiReader(bytes.NewReader(append([]byte{}, rest...)), br), false, srv.scheme)
	sess.serverScheme = func() *anytlsPaddingScheme { return srv.scheme }
	sess.onStream = func(st *anytlsStream) { srv.handleStream(st, remoteHost) }

	srv.mu.Lock()
	if srv.closed {
		srv.mu.Unlock()
		return
	}
	srv.sessions[sess] = struct{}{}
	delete(srv.conns, tconn)
	srv.mu.Unlock()
	handedOff = true
	sess.recvLoop()
	srv.mu.Lock()
	delete(srv.sessions, sess)
	srv.mu.Unlock()
}

func (srv *anytlsServer) handleStream(st *anytlsStream, remoteHost string) {
	defer st.Close()
	timer := time.AfterFunc(anytlsHandshakeTO, func() { st.Close() })
	var lb [2]byte
	if _, err := io.ReadFull(st, lb[:]); err != nil {
		timer.Stop()
		return
	}
	n := int(binary.BigEndian.Uint16(lb[:]))
	if n == 0 || n > anytlsMaxRequestLen {
		timer.Stop()
		_ = st.sendSynAck("bad request")
		return
	}
	req := make([]byte, n)
	_, err := io.ReadFull(st, req)
	if !timer.Stop() || err != nil {
		return
	}
	purpose, token, ok := strings.Cut(string(req), " ")
	key, kerr := carrierPeerAuthKey(srv.peer)
	if !ok || kerr != nil || carrierVerifyToken(key, anytlsAuthLabel, purpose, token) != nil {
		_ = st.sendSynAck("unauthorized")
		return
	}

	switch {
	case purpose == "probe":
		if st.sendSynAck("") != nil {
			return
		}
		ping, err := io.ReadAll(io.LimitReader(st, anytlsMaxProbeBody))
		if err != nil {
			return
		}
		if _, err := st.Write(ping); err != nil {
			return
		}
		_ = st.CloseWrite()
		markPeerConnectedInbound(srv.peer.ID, remoteHost, srv.tc.ID, srv.tc.ListenPort, 1)

	case purpose == "sync":
		if st.sendSynAck("") != nil {
			return
		}
		raw, err := io.ReadAll(io.LimitReader(st, anytlsMaxSyncBody))
		if err != nil {
			return
		}
		var pkt SyncPacket
		if json.Unmarshal(raw, &pkt) != nil {
			return
		}
		resp, err := carrierHandleSync(srv.peer, remoteHost, pkt)
		if err != nil {
			return // FIN rst: the client gets no response
		}
		out, err := json.Marshal(resp)
		if err != nil {
			return
		}
		if _, err := st.Write(out); err != nil {
			return
		}
		_ = st.CloseWrite()

	case strings.HasPrefix(purpose, "forward:"):
		if !srv.tc.Enabled {
			_ = st.sendSynAck("forbidden")
			return
		}
		port, err := carrierAuthorizeTarget(srv.tc, strings.TrimPrefix(purpose, "forward:"))
		if err != nil {
			_ = st.sendSynAck("forbidden")
			return
		}
		target, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), 5*time.Second)
		if err != nil {
			_ = st.sendSynAck("target unreachable")
			return
		}
		enableKeepAlive(target)
		if st.sendSynAck("") != nil {
			_ = target.Close()
			return
		}
		carrierPipe(st, target, srv.tc.SpeedLimitMBps)

	default:
		_ = st.sendSynAck("bad request")
	}
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

func anytlsClientTLSConfig(p ServerPeer, tc TunnelConfig) *utls.Config {
	pin := peerPin(p, tc)
	return &utls.Config{
		ServerName:         carrierSNI(tc),
		InsecureSkipVerify: true, // pin enforced below
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return verifyCertPin(rawCerts, pin)
		},
	}
}

// anytlsDialSession dials the carrier with a Chrome ClientHello (uTLS),
// requires TLS 1.3, sends the auth packet and starts the session reader.
func anytlsDialSession(ctx context.Context, p ServerPeer, tc TunnelConfig, ps *anytlsPaddingScheme) (*anytlsSession, error) {
	hash, err := anytlsPasswordHash(p)
	if err != nil {
		return nil, err
	}
	remote := net.JoinHostPort(strings.TrimSpace(p.IP), strconv.Itoa(tc.ListenPort))
	d := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 20 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", remote)
	if err != nil {
		return nil, err
	}
	enableKeepAlive(raw)
	deadline := time.Now().Add(anytlsHandshakeTO)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = raw.SetDeadline(deadline)
	uconn := utls.UClient(raw, anytlsClientTLSConfig(p, tc), utls.HelloChrome_Auto)
	if err := uconn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	if uconn.ConnectionState().Version != utls.VersionTLS13 {
		_ = uconn.Close()
		return nil, errors.New("tls: anytls requires TLS 1.3")
	}
	if _, err := uconn.Write(anytlsBuildAuthPacket(hash, ps)); err != nil { // write #0
		_ = uconn.Close()
		return nil, err
	}
	_ = raw.SetDeadline(time.Time{})
	sess := newAnyTLSSession(uconn, nil, true, ps)
	sess.pending = anytlsFrame(anytlsCmdSettings, 0, []byte("v=2\nclient=sahand-tunnel/"+anytlsAuthLabel+"\npadding-md5="+ps.md5Hex()))
	return sess, nil
}

type anytlsClientPool struct {
	key    string
	peerID string
	p      ServerPeer
	tc     TunnelConfig

	scheme atomic.Pointer[anytlsPaddingScheme]

	mu     sync.Mutex
	idle   []*anytlsSession // oldest first
	closed bool
	stop   chan struct{}
}

var (
	anytlsPoolsMu sync.Mutex
	anytlsPools   = make(map[string]*anytlsClientPool)
)

func anytlsPoolKey(p ServerPeer, tc TunnelConfig) string {
	return strings.Join([]string{p.ID, strings.TrimSpace(p.IP), strconv.Itoa(tc.ListenPort), carrierSNI(tc), peerPin(p, tc), anytlsSchemeFor(tc).raw}, "|")
}

func anytlsGetPool(p ServerPeer, tc TunnelConfig) *anytlsClientPool {
	key := anytlsPoolKey(p, tc)
	anytlsPoolsMu.Lock()
	defer anytlsPoolsMu.Unlock()
	if pool, ok := anytlsPools[key]; ok {
		return pool
	}
	pool := &anytlsClientPool{key: key, peerID: p.ID, p: p, tc: tc, stop: make(chan struct{})}
	pool.scheme.Store(anytlsSchemeFor(tc))
	anytlsPools[key] = pool
	go pool.reaper()
	return pool
}

// stopAnyTLSPeerResources closes the client session pools for peerID.
func stopAnyTLSPeerResources(peerID string) {
	anytlsPoolsMu.Lock()
	var victims []*anytlsClientPool
	for k, pool := range anytlsPools {
		if pool.peerID == peerID {
			victims = append(victims, pool)
			delete(anytlsPools, k)
		}
	}
	anytlsPoolsMu.Unlock()
	for _, pool := range victims {
		pool.close()
	}
}

func (pool *anytlsClientPool) close() {
	pool.mu.Lock()
	if pool.closed {
		pool.mu.Unlock()
		return
	}
	pool.closed = true
	idle := pool.idle
	pool.idle = nil
	close(pool.stop)
	pool.mu.Unlock()
	for _, s := range idle {
		s.Close()
	}
}

func (pool *anytlsClientPool) reaper() {
	t := time.NewTicker(anytlsIdleTimeout / 3)
	defer t.Stop()
	for {
		select {
		case <-pool.stop:
			return
		case <-t.C:
			pool.reap(time.Now())
		}
	}
}

func (pool *anytlsClientPool) reap(now time.Time) {
	pool.mu.Lock()
	var victims []*anytlsSession
	keep := pool.idle[:0]
	for _, s := range pool.idle {
		if s.isClosed() || now.Sub(s.idleSince) > anytlsIdleTimeout {
			s.inPool = false
			victims = append(victims, s)
		} else {
			keep = append(keep, s)
		}
	}
	pool.idle = keep
	pool.mu.Unlock()
	for _, s := range victims {
		s.Close()
	}
}

func (pool *anytlsClientPool) put(s *anytlsSession) {
	pool.mu.Lock()
	if pool.closed || s.inPool || s.isClosed() || s.numStreams() > 0 {
		closed := pool.closed
		pool.mu.Unlock()
		if closed {
			s.Close()
		}
		return
	}
	s.inPool = true
	s.idleSince = time.Now()
	pool.idle = append(pool.idle, s)
	var victim *anytlsSession
	if len(pool.idle) > anytlsMaxIdleSessions {
		victim = pool.idle[0]
		victim.inPool = false
		pool.idle = pool.idle[1:]
	}
	pool.mu.Unlock()
	if victim != nil {
		victim.Close()
	}
}

// get returns the newest idle session, or dials a new one (fresh=true).
func (pool *anytlsClientPool) get(ctx context.Context) (*anytlsSession, bool, error) {
	pool.mu.Lock()
	for len(pool.idle) > 0 {
		s := pool.idle[len(pool.idle)-1]
		pool.idle = pool.idle[:len(pool.idle)-1]
		s.inPool = false
		if !s.isClosed() {
			pool.mu.Unlock()
			return s, false, nil
		}
	}
	pool.mu.Unlock()
	s, err := pool.dial(ctx)
	return s, true, err
}

func (pool *anytlsClientPool) dial(ctx context.Context) (*anytlsSession, error) {
	s, err := anytlsDialSession(ctx, pool.p, pool.tc, pool.scheme.Load())
	if err != nil {
		return nil, err
	}
	s.onIdle = pool.put
	s.onPaddingUpdate = func(raw string) {
		if ps, err := parseAnyTLSPaddingScheme(raw); err == nil {
			pool.scheme.Store(ps)
		}
	}
	go s.recvLoop()
	return s, nil
}

// anytlsOpenPooledStream opens an authorised stream over a pooled session,
// retrying once on a fresh session if a reused one turned out to be dead.
func anytlsOpenPooledStream(p ServerPeer, tc TunnelConfig, purpose string) (*anytlsStream, error) {
	pool := anytlsGetPool(p, tc)
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		req, err := anytlsStreamRequest(p, purpose)
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(context.Background(), anytlsHandshakeTO)
		s, fresh, err := pool.get(ctx)
		cancel()
		if err != nil {
			return nil, err
		}
		st, err := s.openStream(req, anytlsHandshakeTO)
		if err == nil {
			return st, nil
		}
		lastErr = err
		if fresh || !s.isClosed() {
			return nil, err
		}
	}
	return nil, lastErr
}

// anytlsOneShot runs one request on a fresh (unpooled) session.
func anytlsOneShot(p ServerPeer, tc TunnelConfig, purpose string, body []byte, limit int64, timeout time.Duration) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	s, err := anytlsDialSession(ctx, p, tc, anytlsSchemeFor(tc))
	if err != nil {
		return nil, err
	}
	defer s.Close()
	go s.recvLoop()
	stop := context.AfterFunc(ctx, func() { s.Close() })
	defer stop()
	req, err := anytlsStreamRequest(p, purpose)
	if err != nil {
		return nil, err
	}
	st, err := s.openStream(req, timeout)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	if len(body) > 0 {
		if _, err := st.Write(body); err != nil {
			return nil, err
		}
	}
	if err := st.CloseWrite(); err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(st, limit))
}

func probeAnyTLS(p ServerPeer, tc TunnelConfig, _ string) MethodResult {
	start := time.Now()
	err := func() error {
		ping := []byte(strconv.FormatInt(time.Now().UnixNano(), 10))
		pong, err := anytlsOneShot(p, tc, "probe", ping, anytlsMaxProbeBody, 5*time.Second)
		if err != nil {
			return err
		}
		if !bytes.Equal(ping, pong) {
			return errors.New("probe echo mismatch")
		}
		return nil
	}()
	return carrierProbeResult(tc, start, err)
}

func pushAnyTLSParitySync(p ServerPeer, tc TunnelConfig, latencyMS int64) bool {
	raw, err := json.Marshal(carrierBuildSyncPacket(p, tc, latencyMS))
	if err != nil {
		return false
	}
	out, err := anytlsOneShot(p, tc, "sync", raw, anytlsMaxSyncBody, 6*time.Second)
	if err != nil {
		return false
	}
	var sr SyncResponse
	if json.Unmarshal(out, &sr) != nil || !sr.OK {
		return false
	}
	applySyncResponseToPeer(p.ID, sr)
	return true
}

func forwardAnyTLSTraffic(client net.Conn, p ServerPeer, tc TunnelConfig, targetPort string) {
	defer client.Close()
	st, err := anytlsOpenPooledStream(p, tc, "forward:"+strings.TrimSpace(targetPort))
	if err != nil {
		return
	}
	carrierPipe(st, client, tc.SpeedLimitMBps)
}
