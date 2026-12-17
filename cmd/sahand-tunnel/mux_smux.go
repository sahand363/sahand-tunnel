package main

// Stream multiplexer of method 22 (WebSocket Multiplex). Method 21 (TCP
// Multiplex), which also used it, was removed on 2026-12-17. Original note:
// shared stream multiplexer for method 21 (TCP Multiplex, raw TCP carrier,
// unencrypted) and method 22 (WebSocket Multiplex, RFC 6455 over TLS).
//
// Both carriers authenticate the whole connection first (21: server nonce +
// HMAC challenge, 22: HMAC in the WebSocket upgrade) and then run one
// github.com/xtaci/smux session (protocol v2) over it. smux v2 gives every
// stream its own receive window (MaxStreamBuffer), so a slow or stalled local
// reader only back-pressures its own stream; the session-wide receive buffer is
// sized to cover StreamLimit full windows, so it cannot be exhausted by stalled
// streams while the stream limit holds.
//
// Stream open header, client -> server (binary, no text markers):
//
//	[kind:1][port:2 BE][tlen:1][master time header: tlen bytes]
//
//	kind 0x01 probe    then 16 random bytes; server answers status + echo
//	kind 0x02 sync     then [u32 len][JSON SyncPacket]; server answers
//	                   status + [u32 len][JSON SyncResponse]
//	kind 0x03 forward  port = requested target (0 = first ForwardPort);
//	                   server answers status, then raw bytes both ways with
//	                   half-close (FIN) propagation
//
// status: 0x00 OK, 0x01 forbidden (traffic toggle off / port not in
// ForwardPorts), 0x02 target refused, 0x03 bad request, 0x04 stream limit.

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xtaci/smux"
)

const (
	muxKindProbe   byte = 0x01
	muxKindSync    byte = 0x02
	muxKindForward byte = 0x03

	muxStatusOK         byte = 0x00
	muxStatusForbidden  byte = 0x01
	muxStatusBadGateway byte = 0x02
	muxStatusBadRequest byte = 0x03
	muxStatusBusy       byte = 0x04

	muxProbeLen      = 16
	muxMaxSyncBytes  = 256 * 1024
	muxHeaderTimeout = 10 * time.Second
	muxDefaultLimit  = 64
)

// Per-stream receive window (smux v2 MaxStreamBuffer) and an optional fixed
// session receive buffer. Variables so tests can shrink them to prove that
// per-stream flow control (not buffer slack) keeps other streams moving.
var (
	muxStreamWindowBytes   = 256 * 1024
	muxSessionBufferForced = 0
)

func muxStreamLimit(tc TunnelConfig) int {
	if tc.StreamLimit > 0 {
		return tc.StreamLimit
	}
	return muxDefaultLimit
}

// muxSmuxConfig sizes the session buffer to hold StreamLimit full windows
// (+1 MiB slack), clamped to [4 MiB, 64 MiB].
func muxSmuxConfig(tc TunnelConfig) *smux.Config {
	c := smux.DefaultConfig()
	c.Version = 2
	c.KeepAliveInterval = 10 * time.Second
	c.KeepAliveTimeout = 30 * time.Second
	c.MaxFrameSize = 32 * 1024
	c.MaxStreamBuffer = muxStreamWindowBytes
	recv := muxStreamLimit(tc)*muxStreamWindowBytes + 1<<20
	if recv < 4<<20 {
		recv = 4 << 20
	}
	if recv > 64<<20 {
		recv = 64 << 20
	}
	if muxSessionBufferForced > 0 {
		recv = muxSessionBufferForced
	}
	c.MaxReceiveBuffer = recv
	if c.MaxStreamBuffer > c.MaxReceiveBuffer {
		c.MaxStreamBuffer = c.MaxReceiveBuffer
	}
	return c
}

// ---------------------------------------------------------------------------
// Stream header
// ---------------------------------------------------------------------------

func muxWriteOpenHeader(w io.Writer, kind byte, port uint16, timeHdr string) error {
	if len(timeHdr) > 255 {
		timeHdr = ""
	}
	buf := make([]byte, 4+len(timeHdr))
	buf[0] = kind
	binary.BigEndian.PutUint16(buf[1:3], port)
	buf[3] = byte(len(timeHdr))
	copy(buf[4:], timeHdr)
	_, err := w.Write(buf)
	return err
}

func muxReadOpenHeader(r io.Reader) (kind byte, port uint16, timeHdr string, err error) {
	var hdr [4]byte
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return
	}
	kind = hdr[0]
	port = binary.BigEndian.Uint16(hdr[1:3])
	if n := int(hdr[3]); n > 0 {
		tb := make([]byte, n)
		if _, err = io.ReadFull(r, tb); err != nil {
			return
		}
		timeHdr = string(tb)
	}
	return
}

func muxWriteFrame(w io.Writer, b []byte) error {
	buf := make([]byte, 4+len(b))
	binary.BigEndian.PutUint32(buf, uint32(len(b)))
	copy(buf[4:], b)
	_, err := w.Write(buf)
	return err
}

func muxReadFrame(r io.Reader, max int) ([]byte, error) {
	var lb [4]byte
	if _, err := io.ReadFull(r, lb[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(lb[:])
	if n == 0 || n > uint32(max) {
		return nil, errors.New("mux: bad frame length")
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}

var errMuxRejected = errors.New("mux stream rejected")

func muxStatusError(s byte) error {
	switch s {
	case muxStatusForbidden:
		return errors.New("mux stream rejected: forbidden")
	case muxStatusBadGateway:
		return errors.New("mux stream rejected: target refused")
	case muxStatusBusy:
		return errors.New("mux stream rejected: stream limit reached")
	default:
		return errors.New("mux stream rejected: bad request")
	}
}

// muxCarrierConn closes the smux session as soon as the carrier fails. smux
// itself only marks the session closed on Close() or keepalive timeout, so
// without this a dead pooled session would look alive until the next
// OpenStream failed.
type muxCarrierConn struct {
	io.ReadWriteCloser
	once   sync.Once
	failed chan struct{}
}

func (c *muxCarrierConn) fail() { c.once.Do(func() { close(c.failed) }) }

func (c *muxCarrierConn) Read(p []byte) (int, error) {
	n, err := c.ReadWriteCloser.Read(p)
	if err != nil {
		c.fail()
	}
	return n, err
}

func (c *muxCarrierConn) Write(p []byte) (int, error) {
	n, err := c.ReadWriteCloser.Write(p)
	if err != nil {
		c.fail()
	}
	return n, err
}

// newMuxSession wraps conn and starts an smux client or server session that
// closes itself when the carrier errors.
func newMuxSession(conn io.ReadWriteCloser, tc TunnelConfig, client bool) (*smux.Session, error) {
	cc := &muxCarrierConn{ReadWriteCloser: conn, failed: make(chan struct{})}
	var sess *smux.Session
	var err error
	if client {
		sess, err = smux.Client(cc, muxSmuxConfig(tc))
	} else {
		sess, err = smux.Server(cc, muxSmuxConfig(tc))
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	go func() {
		select {
		case <-cc.failed:
			_ = sess.Close()
		case <-sess.CloseChan():
		}
	}()
	return sess, nil
}

// ---------------------------------------------------------------------------
// Server side
// ---------------------------------------------------------------------------

// muxServer tracks the sessions accepted on one listener so closing the
// listener (config change / engine restart) tears them down too.
type muxServer struct {
	peer ServerPeer
	tc   TunnelConfig

	mu       sync.Mutex
	closed   bool
	sessions map[*smux.Session]struct{}
}

func newMuxServer(peer ServerPeer, tc TunnelConfig) *muxServer {
	return &muxServer{peer: peer, tc: tc, sessions: make(map[*smux.Session]struct{})}
}

func (m *muxServer) shutdown() {
	m.mu.Lock()
	m.closed = true
	sessions := m.sessions
	m.sessions = make(map[*smux.Session]struct{})
	m.mu.Unlock()
	for s := range sessions {
		_ = s.Close()
	}
}

// serve runs an smux server session on an already-authenticated carrier
// connection until it dies. It takes ownership of conn.
func (m *muxServer) serve(conn io.ReadWriteCloser, remoteHost string) {
	sess, err := newMuxSession(conn, m.tc, false)
	if err != nil {
		return
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		_ = sess.Close()
		return
	}
	m.sessions[sess] = struct{}{}
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		delete(m.sessions, sess)
		m.mu.Unlock()
		_ = sess.Close()
	}()

	limit := muxStreamLimit(m.tc)
	for {
		st, err := sess.AcceptStream()
		if err != nil {
			return
		}
		if sess.NumStreams() > limit {
			_ = muxReply(st, muxStatusBusy)
			_ = st.Close()
			continue
		}
		go m.handleStream(st, remoteHost)
	}
}

func muxReply(st *smux.Stream, status byte) error {
	_, err := st.Write([]byte{status})
	return err
}

func (m *muxServer) handleStream(st *smux.Stream, remoteHost string) {
	_ = st.SetDeadline(time.Now().Add(muxHeaderTimeout))
	kind, port, timeHdr, err := muxReadOpenHeader(st)
	if err != nil {
		_ = st.Close()
		return
	}
	if timeHdr != "" {
		applyMasterTimeHeader(timeHdr)
	}

	switch kind {
	case muxKindProbe:
		defer st.Close()
		ping := make([]byte, muxProbeLen)
		if _, err := io.ReadFull(st, ping); err != nil {
			return
		}
		// Record the inbound contact before answering, so it is done when the
		// prober sees the echo.
		markPeerConnectedInbound(m.peer.ID, remoteHost, m.tc.ID, m.tc.ListenPort, 1)
		reply := make([]byte, 0, 1+muxProbeLen)
		reply = append(reply, muxStatusOK)
		_, _ = st.Write(append(reply, ping...))

	case muxKindSync:
		defer st.Close()
		raw, err := muxReadFrame(st, muxMaxSyncBytes)
		if err != nil {
			return
		}
		var pkt SyncPacket
		if json.Unmarshal(raw, &pkt) != nil {
			_ = muxReply(st, muxStatusBadRequest)
			return
		}
		resp, err := carrierHandleSync(m.peer, remoteHost, pkt)
		if err != nil {
			_ = muxReply(st, muxStatusForbidden)
			return
		}
		out, err := json.Marshal(resp)
		if err != nil {
			return
		}
		if muxReply(st, muxStatusOK) != nil {
			return
		}
		_ = muxWriteFrame(st, out)

	case muxKindForward:
		if !m.tc.Enabled {
			_ = muxReply(st, muxStatusForbidden)
			_ = st.Close()
			return
		}
		requested := ""
		if port != 0 {
			requested = strconv.Itoa(int(port))
		}
		allowed, err := carrierAuthorizeTarget(m.tc, requested)
		if err != nil {
			_ = muxReply(st, muxStatusForbidden)
			_ = st.Close()
			return
		}
		target, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", allowed), 5*time.Second)
		if err != nil {
			_ = muxReply(st, muxStatusBadGateway)
			_ = st.Close()
			return
		}
		enableKeepAlive(target)
		if muxReply(st, muxStatusOK) != nil {
			_ = target.Close()
			_ = st.Close()
			return
		}
		_ = st.SetDeadline(time.Time{})
		carrierPipe(st, target, m.tc.SpeedLimitMBps)

	default:
		_ = muxReply(st, muxStatusBadRequest)
		_ = st.Close()
	}
}

// ---------------------------------------------------------------------------
// Client side: one shared session per peer + endpoint, rebuilt when dead
// ---------------------------------------------------------------------------

// muxDialFunc dials and authenticates the carrier connection (raw TCP for 21,
// WebSocket for 22) and returns it ready for smux.
type muxDialFunc func(peer ServerPeer, tc TunnelConfig, timeout time.Duration) (io.ReadWriteCloser, error)

type muxPoolEntry struct {
	mu   sync.Mutex
	sess *smux.Session
}

var (
	muxPoolMu sync.Mutex
	muxPool   = make(map[string]*muxPoolEntry)
)

func muxPoolKey(label string, peer ServerPeer, tc TunnelConfig) string {
	return strings.Join([]string{label, peer.ID, strings.TrimSpace(peer.IP), strconv.Itoa(tc.ListenPort),
		strings.TrimSpace(tc.SNI), strings.TrimSpace(tc.WSPath)}, "|")
}

// stopMuxPeerSessions closes every pooled session of label for peerID.
func stopMuxPeerSessions(label, peerID string) {
	prefix := label + "|" + peerID + "|"
	var victims []*muxPoolEntry
	muxPoolMu.Lock()
	for k, e := range muxPool {
		if strings.HasPrefix(k, prefix) {
			victims = append(victims, e)
			delete(muxPool, k)
		}
	}
	muxPoolMu.Unlock()
	for _, e := range victims {
		e.mu.Lock()
		if e.sess != nil {
			_ = e.sess.Close()
			e.sess = nil
		}
		e.mu.Unlock()
	}
}

func muxDialSession(dial muxDialFunc, peer ServerPeer, tc TunnelConfig, timeout time.Duration) (*smux.Session, error) {
	conn, err := dial(peer, tc, timeout)
	if err != nil {
		return nil, err
	}
	return newMuxSession(conn, tc, true)
}

// muxSharedSession returns the pooled session, dialing a new one when there is
// none, it died (keepalive timeout / carrier error), or fresh is set.
func muxSharedSession(label string, dial muxDialFunc, peer ServerPeer, tc TunnelConfig, timeout time.Duration, fresh bool) (*smux.Session, error) {
	key := muxPoolKey(label, peer, tc)
	muxPoolMu.Lock()
	e, ok := muxPool[key]
	if !ok {
		e = &muxPoolEntry{}
		muxPool[key] = e
	}
	muxPoolMu.Unlock()

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.sess != nil && (fresh || e.sess.IsClosed()) {
		_ = e.sess.Close()
		e.sess = nil
	}
	if e.sess != nil {
		return e.sess, nil
	}
	sess, err := muxDialSession(dial, peer, tc, timeout)
	if err != nil {
		return nil, err
	}
	e.sess = sess
	return sess, nil
}

// muxOpenStream opens a stream, sends header + payload and waits for the
// server's status byte.
func muxOpenStream(sess *smux.Session, tc TunnelConfig, kind byte, port uint16, payload []byte) (*smux.Stream, error) {
	if sess.NumStreams() >= muxStreamLimit(tc) {
		return nil, errors.New("mux stream limit reached")
	}
	st, err := sess.OpenStream()
	if err != nil {
		return nil, err
	}
	_ = st.SetDeadline(time.Now().Add(muxHeaderTimeout))
	var b bytes.Buffer
	if err := muxWriteOpenHeader(&b, kind, port, buildMasterTimeHeader()); err != nil {
		_ = st.Close()
		return nil, err
	}
	b.Write(payload)
	if _, err := st.Write(b.Bytes()); err != nil {
		_ = st.Close()
		return nil, err
	}
	var status [1]byte
	if _, err := io.ReadFull(st, status[:]); err != nil {
		_ = st.Close()
		return nil, err
	}
	if status[0] != muxStatusOK {
		_ = st.Close()
		return nil, muxStatusError(status[0])
	}
	return st, nil
}

// muxDialForwardStream opens a forward stream on the shared session, retrying
// once on a fresh session when the pooled one turned out to be dead.
func muxDialForwardStream(label string, dial muxDialFunc, peer ServerPeer, tc TunnelConfig, targetPort string, timeout time.Duration) (*smux.Stream, error) {
	portNum, _ := strconv.Atoi(strings.TrimSpace(targetPort))
	if portNum < 0 || portNum > 65535 {
		return nil, errors.New("invalid target port")
	}
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		sess, err := muxSharedSession(label, dial, peer, tc, timeout, attempt > 0)
		if err != nil {
			return nil, err
		}
		st, err := muxOpenStream(sess, tc, muxKindForward, uint16(portNum), nil)
		if err == nil {
			_ = st.SetDeadline(time.Time{})
			return st, nil
		}
		lastErr = err
		if strings.HasPrefix(err.Error(), errMuxRejected.Error()) || strings.Contains(err.Error(), "stream limit") {
			return nil, err // server (or local limit) answered: do not retry
		}
	}
	return nil, lastErr
}

func muxForwardTraffic(label string, dial muxDialFunc, client net.Conn, peer ServerPeer, tc TunnelConfig, targetPort string) {
	defer client.Close()
	st, err := muxDialForwardStream(label, dial, peer, tc, targetPort, 5*time.Second)
	if err != nil {
		return
	}
	carrierPipe(st, client, tc.SpeedLimitMBps)
}

// muxProbe measures one echo round trip on the shared session (dialing it when
// needed) — a successful probe also leaves a warm session for traffic.
func muxProbe(label string, dial muxDialFunc, peer ServerPeer, tc TunnelConfig) MethodResult {
	var start time.Time
	err := func() error {
		var lastErr error
		for attempt := 0; attempt < 2; attempt++ {
			sess, err := muxSharedSession(label, dial, peer, tc, 4*time.Second, attempt > 0)
			if err != nil {
				return err
			}
			ping := make([]byte, muxProbeLen)
			if _, err := rand.Read(ping); err != nil {
				return err
			}
			start = time.Now()
			st, err := muxOpenStream(sess, tc, muxKindProbe, 0, ping)
			if err != nil {
				lastErr = err
				continue
			}
			pong := make([]byte, muxProbeLen)
			_, err = io.ReadFull(st, pong)
			_ = st.Close()
			if err != nil {
				lastErr = err
				continue
			}
			if !bytes.Equal(ping, pong) {
				return errors.New("probe echo mismatch")
			}
			return nil
		}
		return lastErr
	}()
	if start.IsZero() {
		start = time.Now()
	}
	return carrierProbeResult(tc, start, err)
}

func muxPushParitySync(label string, dial muxDialFunc, peer ServerPeer, tc TunnelConfig, latencyMS int64) bool {
	raw, err := json.Marshal(carrierBuildSyncPacket(peer, tc, latencyMS))
	if err != nil {
		return false
	}
	frame := make([]byte, 4+len(raw))
	binary.BigEndian.PutUint32(frame, uint32(len(raw)))
	copy(frame[4:], raw)

	for attempt := 0; attempt < 2; attempt++ {
		sess, err := muxSharedSession(label, dial, peer, tc, 4*time.Second, attempt > 0)
		if err != nil {
			return false
		}
		st, err := muxOpenStream(sess, tc, muxKindSync, 0, frame)
		if err != nil {
			if strings.HasPrefix(err.Error(), errMuxRejected.Error()) {
				return false
			}
			continue
		}
		out, err := muxReadFrame(st, muxMaxSyncBytes)
		_ = st.Close()
		if err != nil {
			continue
		}
		var resp SyncResponse
		if json.Unmarshal(out, &resp) != nil || !resp.OK {
			return false
		}
		applySyncResponseToPeer(peer.ID, resp)
		return true
	}
	return false
}
