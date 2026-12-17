package main

// Shared stream layer for the BackPack-style experimental methods
// 31 (UDP + KCP + FEC), 32 (Chameleon) and 33 (TCP + PCK).
//
// Clean-room implementation: only the documented *behaviour* of the BackPack
// transports inspired these methods; no BackPack code is used.
//
// Every carrier of these methods ends in a reliable, encrypted byte stream
// (a KCP session, a Chameleon cover connection) and runs one
// github.com/xtaci/smux v2 session on top of it. Each smux stream is
// authorised on its own, exactly like methods 16 and 30:
//
//	client -> server   u16 len | "<purpose> <token>"
//	                   purpose ∈ { probe, sync, forward:<port> }
//	                   token   = carrierSignToken(pairing key, label, purpose)
//	                             (HMAC, timestamp window, single-use nonce)
//	server -> client   status byte (0 ok, else refusal) and nothing else on refusal
//
//	probe    client sends 16 bytes, server echoes them
//	sync     client sends u32 len | JSON SyncPacket,
//	         server answers u32 len | JSON SyncResponse
//	forward  raw bytes both ways with half-close; the port must be listed in
//	         the method's Forwarding Ports (carrierAuthorizeTarget)
//
// The client keeps a small pool of sessions per peer + endpoint. A session may
// carry a maximum age (Chameleon rotates its cover connection every 2–30 min):
// once it is reached new streams go to a fresh session, and the old one is
// closed only after its last stream finished, so no stream is ever cut.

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
	bpStatusOK         byte = 0x00
	bpStatusDenied     byte = 0x01 // bad / replayed / expired token
	bpStatusForbidden  byte = 0x02 // traffic off or port not in Forwarding Ports
	bpStatusBadGateway byte = 0x03 // local target refused
	bpStatusBadRequest byte = 0x04
	bpStatusBusy       byte = 0x05

	bpProbeLen      = 16
	bpMaxRequestLen = 512
	bpMaxSyncBytes  = 256 * 1024
	bpHeaderTimeout = 10 * time.Second
	bpDefaultLimit  = 128
)

var errBPRejected = errors.New("stream rejected by peer")

func bpStatusError(s byte) error {
	switch s {
	case bpStatusDenied:
		return errors.New("stream rejected by peer: unauthenticated")
	case bpStatusForbidden:
		return errors.New("stream rejected by peer: forbidden")
	case bpStatusBadGateway:
		return errors.New("stream rejected by peer: target refused")
	case bpStatusBusy:
		return errors.New("stream rejected by peer: stream limit reached")
	default:
		return errors.New("stream rejected by peer: bad request")
	}
}

// bpSmuxConfig: protocol v2 (per-stream windows), keepalive so a dead carrier
// is noticed even without traffic.
func bpSmuxConfig() *smux.Config {
	c := smux.DefaultConfig()
	c.Version = 2
	c.KeepAliveInterval = 10 * time.Second
	c.KeepAliveTimeout = 40 * time.Second
	c.MaxFrameSize = 32 * 1024
	c.MaxReceiveBuffer = 16 * 1024 * 1024
	c.MaxStreamBuffer = 1024 * 1024
	return c
}

func bpStreamLimit(tc TunnelConfig) int {
	if tc.StreamLimit > 0 {
		return tc.StreamLimit
	}
	return bpDefaultLimit
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

// bpServer serves the smux sessions of one method + peer listener and tracks
// them so closing the listener tears every session down.
type bpServer struct {
	peer  ServerPeer
	tc    TunnelConfig
	label string

	mu       sync.Mutex
	closed   bool
	sessions map[*smux.Session]struct{}
}

func newBPServer(peer ServerPeer, tc TunnelConfig, label string) *bpServer {
	return &bpServer{peer: peer, tc: tc, label: label, sessions: make(map[*smux.Session]struct{})}
}

func (s *bpServer) shutdown() {
	s.mu.Lock()
	s.closed = true
	list := s.sessions
	s.sessions = make(map[*smux.Session]struct{})
	s.mu.Unlock()
	for sess := range list {
		_ = sess.Close()
	}
}

// serveConn runs an smux server session over an already secured carrier
// connection until it dies. Takes ownership of conn.
func (s *bpServer) serveConn(conn io.ReadWriteCloser, remoteHost string) {
	sess, err := newMuxSessionWithConfig(conn, bpSmuxConfig(), false)
	if err != nil {
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = sess.Close()
		return
	}
	s.sessions[sess] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.sessions, sess)
		s.mu.Unlock()
		_ = sess.Close()
	}()
	limit := bpStreamLimit(s.tc)
	for {
		st, err := sess.AcceptStream()
		if err != nil {
			return
		}
		if sess.NumStreams() > limit {
			_, _ = st.Write([]byte{bpStatusBusy})
			_ = st.Close()
			continue
		}
		go s.handleStream(st, remoteHost)
	}
}

func bpReadRequest(r io.Reader) (purpose, token string, err error) {
	var lb [2]byte
	if _, err = io.ReadFull(r, lb[:]); err != nil {
		return
	}
	n := int(binary.BigEndian.Uint16(lb[:]))
	if n == 0 || n > bpMaxRequestLen {
		return "", "", errors.New("bad request length")
	}
	b := make([]byte, n)
	if _, err = io.ReadFull(r, b); err != nil {
		return
	}
	p, t, ok := strings.Cut(string(b), " ")
	if !ok || p == "" || t == "" {
		return "", "", errors.New("malformed request")
	}
	return p, t, nil
}

func (s *bpServer) handleStream(st *smux.Stream, remoteHost string) {
	_ = st.SetDeadline(time.Now().Add(bpHeaderTimeout))
	reply := func(b byte) { _, _ = st.Write([]byte{b}) }

	purpose, token, err := bpReadRequest(st)
	if err != nil {
		reply(bpStatusBadRequest)
		_ = st.Close()
		return
	}
	key, kerr := carrierPeerAuthKey(s.peer)
	if kerr != nil || carrierVerifyToken(key, s.label, purpose, token) != nil {
		reply(bpStatusDenied)
		_ = st.Close()
		return
	}

	switch {
	case purpose == "probe":
		defer st.Close()
		ping := make([]byte, bpProbeLen)
		if _, err := io.ReadFull(st, ping); err != nil {
			return
		}
		markPeerConnectedInbound(s.peer.ID, remoteHost, s.tc.ID, s.tc.ListenPort, 1)
		_, _ = st.Write(append([]byte{bpStatusOK}, ping...))

	case purpose == "sync":
		defer st.Close()
		raw, err := muxReadFrame(st, bpMaxSyncBytes)
		if err != nil {
			return
		}
		var pkt SyncPacket
		if json.Unmarshal(raw, &pkt) != nil {
			reply(bpStatusBadRequest)
			return
		}
		resp, err := carrierHandleSync(s.peer, remoteHost, pkt)
		if err != nil {
			reply(bpStatusForbidden)
			return
		}
		out, err := json.Marshal(resp)
		if err != nil {
			return
		}
		reply(bpStatusOK)
		_ = muxWriteFrame(st, out)

	case strings.HasPrefix(purpose, "forward:"):
		if !s.tc.Enabled {
			reply(bpStatusForbidden)
			_ = st.Close()
			return
		}
		port, err := carrierAuthorizeTarget(s.tc, strings.TrimPrefix(purpose, "forward:"))
		if err != nil {
			reply(bpStatusForbidden)
			_ = st.Close()
			return
		}
		target, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), 5*time.Second)
		if err != nil {
			reply(bpStatusBadGateway)
			_ = st.Close()
			return
		}
		enableKeepAlive(target)
		if _, err := st.Write([]byte{bpStatusOK}); err != nil {
			_ = target.Close()
			_ = st.Close()
			return
		}
		_ = st.SetDeadline(time.Time{})
		carrierPipe(st, target, s.tc.SpeedLimitMBps)

	default:
		reply(bpStatusBadRequest)
		_ = st.Close()
	}
}

// newMuxSessionWithConfig is newMuxSession (mux_smux.go) with an explicit
// smux config: the session closes itself as soon as the carrier fails.
func newMuxSessionWithConfig(conn io.ReadWriteCloser, cfg *smux.Config, client bool) (*smux.Session, error) {
	cc := &muxCarrierConn{ReadWriteCloser: conn, failed: make(chan struct{})}
	var sess *smux.Session
	var err error
	if client {
		sess, err = smux.Client(cc, cfg)
	} else {
		sess, err = smux.Server(cc, cfg)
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
// Client pool with graceful rotation
// ---------------------------------------------------------------------------

// bpDialFunc dials and secures one carrier connection and returns it ready
// for smux, together with the maximum age of the session built on it
// (0 = no rotation).
type bpDialFunc func(peer ServerPeer, tc TunnelConfig, timeout time.Duration) (io.ReadWriteCloser, time.Duration, error)

type bpPooledSession struct {
	sess    *smux.Session
	expires time.Time // zero: never rotated
}

type bpPoolEntry struct {
	mu       sync.Mutex
	cur      *bpPooledSession
	draining []*bpPooledSession
}

var (
	bpPoolMu sync.Mutex
	bpPool   = make(map[string]*bpPoolEntry)
)

func bpPoolKey(label string, peer ServerPeer, tc TunnelConfig) string {
	return strings.Join([]string{label, peer.ID, strings.TrimSpace(peer.IP), strconv.Itoa(tc.ListenPort),
		strings.TrimSpace(tc.SNI), strings.TrimSpace(tc.KCPFEC), strings.TrimSpace(tc.ChameleonCovers),
		strings.TrimSpace(tc.PCKFlags)}, "|")
}

func bpGetPoolEntry(key string) *bpPoolEntry {
	bpPoolMu.Lock()
	defer bpPoolMu.Unlock()
	e, ok := bpPool[key]
	if !ok {
		e = &bpPoolEntry{}
		bpPool[key] = e
	}
	return e
}

// stopBPPeerSessions closes every pooled client session of label for peerID.
func stopBPPeerSessions(label, peerID string) {
	prefix := label + "|" + peerID + "|"
	var victims []*bpPoolEntry
	bpPoolMu.Lock()
	for k, e := range bpPool {
		if strings.HasPrefix(k, prefix) {
			victims = append(victims, e)
			delete(bpPool, k)
		}
	}
	bpPoolMu.Unlock()
	for _, e := range victims {
		e.mu.Lock()
		if e.cur != nil {
			_ = e.cur.sess.Close()
			e.cur = nil
		}
		for _, d := range e.draining {
			_ = d.sess.Close()
		}
		e.draining = nil
		e.mu.Unlock()
	}
}

// reapDrainingLocked closes draining sessions with no streams left.
func (e *bpPoolEntry) reapDrainingLocked() {
	keep := e.draining[:0]
	for _, d := range e.draining {
		if d.sess.IsClosed() {
			continue
		}
		if d.sess.NumStreams() == 0 {
			_ = d.sess.Close()
			continue
		}
		keep = append(keep, d)
	}
	for i := len(keep); i < len(e.draining); i++ {
		e.draining[i] = nil
	}
	e.draining = keep
}

// bpSession returns the pool's current session: it dials a new one when there
// is none, the current one died, fresh is set, or the current one reached its
// rotation age (that one keeps serving its open streams until they end).
func bpSession(label string, dial bpDialFunc, peer ServerPeer, tc TunnelConfig, timeout time.Duration, fresh bool) (*smux.Session, error) {
	e := bpGetPoolEntry(bpPoolKey(label, peer, tc))
	e.mu.Lock()
	defer e.mu.Unlock()
	e.reapDrainingLocked()
	if c := e.cur; c != nil {
		switch {
		case c.sess.IsClosed() || fresh:
			_ = c.sess.Close()
			e.cur = nil
		case !c.expires.IsZero() && time.Now().After(c.expires):
			e.draining = append(e.draining, c)
			e.cur = nil
			bpScheduleDrainCheck(e)
		}
	}
	if e.cur != nil {
		return e.cur.sess, nil
	}
	conn, maxAge, err := dial(peer, tc, timeout)
	if err != nil {
		return nil, err
	}
	sess, err := newMuxSessionWithConfig(conn, bpSmuxConfig(), true)
	if err != nil {
		return nil, err
	}
	ps := &bpPooledSession{sess: sess}
	if maxAge > 0 {
		ps.expires = time.Now().Add(maxAge)
	}
	e.cur = ps
	return sess, nil
}

// bpScheduleDrainCheck polls the draining sessions until all are closed.
func bpScheduleDrainCheck(e *bpPoolEntry) {
	go func() {
		t := time.NewTicker(500 * time.Millisecond)
		defer t.Stop()
		for range t.C {
			e.mu.Lock()
			e.reapDrainingLocked()
			n := len(e.draining)
			e.mu.Unlock()
			if n == 0 {
				return
			}
		}
	}()
}

// bpOpenStream opens one authorised stream and waits for the status byte.
func bpOpenStream(sess *smux.Session, peer ServerPeer, tc TunnelConfig, label, purpose string, payload []byte) (*smux.Stream, error) {
	if sess.NumStreams() >= bpStreamLimit(tc) {
		return nil, errors.New("stream limit reached")
	}
	key, err := carrierPeerAuthKey(peer)
	if err != nil {
		return nil, err
	}
	tok, err := carrierSignToken(key, label, purpose)
	if err != nil {
		return nil, err
	}
	req := purpose + " " + tok
	if len(req) > bpMaxRequestLen {
		return nil, errors.New("request too long")
	}
	st, err := sess.OpenStream()
	if err != nil {
		return nil, err
	}
	_ = st.SetDeadline(time.Now().Add(bpHeaderTimeout))
	var b bytes.Buffer
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(req)))
	b.Write(lb[:])
	b.WriteString(req)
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
	if status[0] != bpStatusOK {
		_ = st.Close()
		return nil, bpStatusError(status[0])
	}
	return st, nil
}

func bpIsRejection(err error) bool {
	return err != nil && (strings.HasPrefix(err.Error(), errBPRejected.Error()) || strings.Contains(err.Error(), "stream limit"))
}

// bpDialForward opens a forward stream, retrying once on a fresh session when
// the pooled one turned out to be dead.
func bpDialForward(label string, dial bpDialFunc, peer ServerPeer, tc TunnelConfig, targetPort string, timeout time.Duration) (*smux.Stream, error) {
	p, err := strconv.Atoi(strings.TrimSpace(targetPort))
	if err != nil || p <= 0 || p > 65535 {
		return nil, errors.New("invalid target port")
	}
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		sess, err := bpSession(label, dial, peer, tc, timeout, attempt > 0)
		if err != nil {
			return nil, err
		}
		st, err := bpOpenStream(sess, peer, tc, label, "forward:"+strconv.Itoa(p), nil)
		if err == nil {
			_ = st.SetDeadline(time.Time{})
			return st, nil
		}
		lastErr = err
		if bpIsRejection(err) {
			return nil, err
		}
	}
	return nil, lastErr
}

func bpForwardTraffic(label string, dial bpDialFunc, client net.Conn, peer ServerPeer, tc TunnelConfig, targetPort string) {
	defer client.Close()
	st, err := bpDialForward(label, dial, peer, tc, targetPort, 8*time.Second)
	if err != nil {
		return
	}
	carrierPipe(st, client, tc.SpeedLimitMBps)
}

func bpProbe(label string, dial bpDialFunc, peer ServerPeer, tc TunnelConfig) MethodResult {
	var start time.Time
	err := func() error {
		var lastErr error
		for attempt := 0; attempt < 2; attempt++ {
			sess, err := bpSession(label, dial, peer, tc, 6*time.Second, attempt > 0)
			if err != nil {
				return err
			}
			ping := make([]byte, bpProbeLen)
			if _, err := rand.Read(ping); err != nil {
				return err
			}
			start = time.Now()
			st, err := bpOpenStream(sess, peer, tc, label, "probe", ping)
			if err != nil {
				lastErr = err
				if bpIsRejection(err) {
					return err
				}
				continue
			}
			pong := make([]byte, bpProbeLen)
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

func bpPushParitySync(label string, dial bpDialFunc, peer ServerPeer, tc TunnelConfig, latencyMS int64) bool {
	raw, err := json.Marshal(carrierBuildSyncPacket(peer, tc, latencyMS))
	if err != nil {
		return false
	}
	frame := make([]byte, 4+len(raw))
	binary.BigEndian.PutUint32(frame, uint32(len(raw)))
	copy(frame[4:], raw)
	for attempt := 0; attempt < 2; attempt++ {
		sess, err := bpSession(label, dial, peer, tc, 6*time.Second, attempt > 0)
		if err != nil {
			return false
		}
		st, err := bpOpenStream(sess, peer, tc, label, "sync", frame)
		if err != nil {
			if bpIsRejection(err) {
				return false
			}
			continue
		}
		_ = st.SetDeadline(time.Now().Add(15 * time.Second))
		out, err := muxReadFrame(st, bpMaxSyncBytes)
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

// bpBindEntries binds the method's Forwarding Ports on the Master (entry
// side); each accepted client goes through handleTrafficEntryClient.
func bpBindEntries(peer ServerPeer, tc TunnelConfig, bindEntries bool) []net.Listener {
	var out []net.Listener
	if !tc.Enabled || peer.IP == "" || !bindEntries {
		return out
	}
	for _, fp := range parsePortList(tc.ForwardPorts) {
		targetPort := fp
		if ln, err := net.Listen("tcp", "0.0.0.0:"+targetPort); err == nil {
			out = append(out, ln)
			go acceptTrafficEntryLoop(ln, peer, tc, targetPort)
		}
	}
	return out
}

// validateBPFields checks (and canonicalises) the panel fields of methods
// 31–33 on save; fields of other methods are cleared.
func validateBPFields(tc *TunnelConfig) error {
	switch tc.ID {
	case kcpfecMethodID, pckMethodID:
		d, p, err := parseKCPFEC(tc.KCPFEC)
		if err != nil {
			return err
		}
		tc.KCPFEC = strconv.Itoa(d) + ":" + strconv.Itoa(p)
	default:
		tc.KCPFEC = ""
	}
	if tc.ID == chameleonMethodID {
		c, err := parseChameleonCovers(tc.ChameleonCovers)
		if err != nil {
			return err
		}
		tc.ChameleonCovers = strings.Join(c, ",")
	} else {
		tc.ChameleonCovers = ""
	}
	if tc.ID == pckMethodID {
		if _, err := parsePCKFlags(tc.PCKFlags); err != nil {
			return err
		}
		tc.PCKFlags = strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(tc.PCKFlags), " ", ""))
		if tc.PCKFlags == "" {
			tc.PCKFlags = pckDefaultFlags
		}
	} else {
		tc.PCKFlags = ""
	}
	return nil
}
