package main

// Method 18 — HTTP Long Polling ("packet-up" style, CDN / reverse-proxy safe).
//
// Every exchange is an ordinary, complete HTTP request/response (HTTP/1.1 or
// h2 over TLS), so it survives CDNs and reverse proxies that buffer bodies:
//
//   POST   {base}/{sid}          open: body = "<route>\n<payload>", bearer token
//                                 (HMAC of pairing key, timestamp, nonce, single-use)
//                                 route: "probe" (echo), "sync" (JSON), "tcp:<port>"
//   POST   {base}/{sid}/{seq}    upstream bytes, Content-Length body, seq 1..N;
//                                 out-of-order arrivals are reassembled, duplicates
//                                 dropped; an empty body is the upstream FIN
//   GET    {base}/{sid}/{n}      downstream poll n = 1..; held until data is ready
//                                 or the poll timeout passes (204). 200 + body = data,
//                                 410 = downstream finished. A retried poll n gets the
//                                 same bytes again (reliable delivery).
//   DELETE {base}/{sid}          abort
//
// Requests after the open carry "Authorization: Bearer <mac>", a MAC under a
// per-session key derived from the pairing key and the open token. Sessions
// idle for lpSessionIdle are torn down by a reaper. The server only dials ports
// listed in ForwardPorts.

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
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
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
)

const (
	lpAuthLabel        = "http-poll"
	lpRouteProbe       = "probe"
	lpRouteSync        = "sync"
	lpRouteTCP         = "tcp:"
	lpMaxOpenBody      = 256 * 1024
	lpMaxUpPacket      = 256 * 1024 // client chunks are <= lpUpChunk
	lpUpChunk          = 64 * 1024
	lpMaxDownResponse  = 512 * 1024
	lpDownBufferCap    = 4 * 1024 * 1024
	lpMaxPendingBytes  = 8 * 1024 * 1024
	lpMaxSessions      = 1024
	lpUpConcurrency    = 4
	lpRequestRetries   = 5
	lpPollHold         = 20 * time.Second
	lpSessionIdle      = 60 * time.Second
	lpReaperInterval   = 10 * time.Second
	lpClientReqTimeout = lpPollHold + 15*time.Second
)

var errLPGone = errors.New("http long polling session gone")

func normalizePollPath(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "/ws"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return strings.TrimRight(p, "/")
}

func lpSessionKey(authKey []byte, sid, openToken string) []byte {
	mac := hmac.New(sha256.New, authKey)
	_, _ = mac.Write([]byte("sahand-http-poll-session-v1|" + sid + "|" + openToken))
	return mac.Sum(nil)
}

func lpRequestMAC(sessKey []byte, verb, sid string, n uint64) string {
	mac := hmac.New(sha256.New, sessKey)
	_, _ = mac.Write([]byte(verb + "|" + sid + "|" + strconv.FormatUint(n, 10)))
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

func lpValidSID(sid string) bool {
	if len(sid) != 32 {
		return false
	}
	_, err := hex.DecodeString(sid)
	return err == nil
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

type lpSession struct {
	sid     string
	sessKey []byte
	target  net.Conn
	limit   float64

	lastSeen atomic.Int64 // unix nanos

	// upstream reassembly
	mu           sync.Mutex
	nextSeq      uint64
	pending      map[uint64][]byte
	pendingBytes int
	upFin        bool
	wmu          sync.Mutex // serialises in-order writes to target

	// downstream buffer
	dmu      sync.Mutex
	dcond    *sync.Cond
	dbuf     []byte
	dEOF     bool
	dErr     bool
	closed   bool
	pollMu   sync.Mutex // one poll served at a time
	lastPoll uint64
	lastResp []byte
	lastGone bool

	closeOnce sync.Once
	onClose   func()
}

func (s *lpSession) touch() { s.lastSeen.Store(time.Now().UnixNano()) }

func (s *lpSession) close() {
	s.closeOnce.Do(func() {
		_ = s.target.Close()
		s.dmu.Lock()
		s.closed = true
		s.dcond.Broadcast()
		s.dmu.Unlock()
		if s.onClose != nil {
			s.onClose()
		}
	})
}

// readTarget moves target -> downstream buffer, blocking while the buffer is full.
func (s *lpSession) readTarget() {
	rx := newThrottledWriter(io.Discard, &appTxBytes, s.limit)
	buf := make([]byte, 32*1024)
	for {
		n, err := s.target.Read(buf)
		if n > 0 {
			_, _ = rx.Write(buf[:n])
			s.dmu.Lock()
			for len(s.dbuf) >= lpDownBufferCap && !s.closed {
				s.dcond.Wait()
			}
			if s.closed {
				s.dmu.Unlock()
				return
			}
			s.dbuf = append(s.dbuf, buf[:n]...)
			s.dcond.Broadcast()
			s.dmu.Unlock()
		}
		if err != nil {
			s.dmu.Lock()
			s.dEOF = true
			s.dErr = !errors.Is(err, io.EOF)
			s.dcond.Broadcast()
			s.dmu.Unlock()
			return
		}
	}
}

type lpServer struct {
	peer ServerPeer
	tc   TunnelConfig
	base string

	mu       sync.Mutex
	sessions map[string]*lpSession
	stop     chan struct{}
}

func startHTTPLongPollingServerListener(peer ServerPeer, tc TunnelConfig) (net.Listener, error) {
	ln, err := net.Listen("tcp", carrierListenAddr(tc))
	if err != nil {
		return nil, err
	}
	h := newLPServer(peer, tc)
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		TLSConfig:         carrierServerTLSConfig([]string{"h2", "http/1.1"}),
	}
	if err := http2.ConfigureServer(srv, &http2.Server{IdleTimeout: 120 * time.Second}); err != nil {
		_ = ln.Close()
		return nil, err
	}
	go func() { _ = srv.Serve(tls.NewListener(ln, srv.TLSConfig)) }()
	return &carrierListener{Listener: ln, onClose: func() {
		_ = srv.Close()
		h.shutdown()
	}}, nil
}

func newLPServer(peer ServerPeer, tc TunnelConfig) *lpServer {
	h := &lpServer{
		peer:     peer,
		tc:       tc,
		base:     normalizePollPath(tc.WSPath),
		sessions: make(map[string]*lpSession),
		stop:     make(chan struct{}),
	}
	go h.reaper()
	return h
}

func (h *lpServer) shutdown() {
	h.mu.Lock()
	select {
	case <-h.stop:
	default:
		close(h.stop)
	}
	all := make([]*lpSession, 0, len(h.sessions))
	for _, s := range h.sessions {
		all = append(all, s)
	}
	h.mu.Unlock()
	for _, s := range all {
		s.close()
	}
}

func (h *lpServer) reaper() {
	t := time.NewTicker(lpReaperInterval)
	defer t.Stop()
	for {
		select {
		case <-h.stop:
			return
		case <-t.C:
		}
		cutoff := time.Now().Add(-lpSessionIdle).UnixNano()
		var dead []*lpSession
		h.mu.Lock()
		for _, s := range h.sessions {
			if s.lastSeen.Load() < cutoff {
				dead = append(dead, s)
			}
		}
		h.mu.Unlock()
		for _, s := range dead {
			s.close()
		}
	}
}

func (h *lpServer) get(sid string) *lpSession {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.sessions[sid]
}

func (h *lpServer) sessionCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.sessions)
}

func lpNotFound(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html")
	w.WriteHeader(http.StatusNotFound)
	_, _ = io.WriteString(w, "<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center></body></html>\n")
}

func (h *lpServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Server", "nginx")
	w.Header().Set("Cache-Control", "no-store, no-transform")
	if !strings.HasPrefix(r.URL.Path, h.base+"/") {
		lpNotFound(w)
		return
	}
	rest := strings.Split(strings.TrimPrefix(r.URL.Path, h.base+"/"), "/")
	if len(rest) < 1 || len(rest) > 2 || !lpValidSID(rest[0]) {
		lpNotFound(w)
		return
	}
	sid := rest[0]
	if len(rest) == 1 {
		switch r.Method {
		case http.MethodPost:
			h.handleOpen(w, r, sid)
		case http.MethodDelete:
			h.handleDelete(w, r, sid)
		default:
			lpNotFound(w)
		}
		return
	}
	n, err := strconv.ParseUint(rest[1], 10, 64)
	if err != nil || n == 0 {
		lpNotFound(w)
		return
	}
	switch r.Method {
	case http.MethodPost:
		h.handleUp(w, r, sid, n)
	case http.MethodGet:
		h.handleDown(w, r, sid, n)
	default:
		lpNotFound(w)
	}
}

func lpBearer(r *http.Request) string {
	a := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(a, "Bearer ") {
		return ""
	}
	return strings.TrimSpace(strings.TrimPrefix(a, "Bearer "))
}

func (h *lpServer) authSession(r *http.Request, sid, verb string, n uint64) *lpSession {
	s := h.get(sid)
	if s == nil {
		return nil
	}
	got := lpBearer(r)
	want := lpRequestMAC(s.sessKey, verb, sid, n)
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		return nil
	}
	s.touch()
	return s
}

func (h *lpServer) handleOpen(w http.ResponseWriter, r *http.Request, sid string) {
	token := lpBearer(r)
	if token == "" {
		lpNotFound(w)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, lpMaxOpenBody+1))
	if err != nil || len(body) > lpMaxOpenBody {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	route, payload, _ := bytes.Cut(body, []byte{'\n'})
	routeStr := string(route)
	key, err := carrierPeerAuthKey(h.peer)
	if err != nil || carrierVerifyToken(key, lpAuthLabel, "open|"+sid+"|"+routeStr, token) != nil {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	remoteHost, _, _ := net.SplitHostPort(r.RemoteAddr)

	switch {
	case routeStr == lpRouteProbe:
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		_, _ = w.Write(payload)
		markPeerConnectedInbound(h.peer.ID, remoteHost, h.tc.ID, h.tc.ListenPort, 1)

	case routeStr == lpRouteSync:
		var pkt SyncPacket
		if json.Unmarshal(payload, &pkt) != nil {
			http.Error(w, "Bad Request", http.StatusBadRequest)
			return
		}
		resp, err := carrierHandleSync(h.peer, remoteHost, pkt)
		if err != nil {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		out, _ := json.Marshal(resp)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", strconv.Itoa(len(out)))
		_, _ = w.Write(out)

	case strings.HasPrefix(routeStr, lpRouteTCP):
		if !h.tc.Enabled {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		port, err := carrierAuthorizeTarget(h.tc, strings.TrimPrefix(routeStr, lpRouteTCP))
		if err != nil {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		h.mu.Lock()
		_, exists := h.sessions[sid]
		full := len(h.sessions) >= lpMaxSessions
		h.mu.Unlock()
		if exists {
			http.Error(w, "Conflict", http.StatusConflict)
			return
		}
		if full {
			http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
			return
		}
		target, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), 5*time.Second)
		if err != nil {
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
			return
		}
		enableKeepAlive(target)
		s := &lpSession{
			sid:     sid,
			sessKey: lpSessionKey(key, sid, token),
			target:  target,
			limit:   parseSpeedLimit(h.tc.SpeedLimitMBps),
			nextSeq: 1,
			pending: make(map[uint64][]byte),
		}
		s.dcond = sync.NewCond(&s.dmu)
		s.touch()
		s.onClose = func() {
			h.mu.Lock()
			if h.sessions[sid] == s {
				delete(h.sessions, sid)
			}
			h.mu.Unlock()
		}
		h.mu.Lock()
		if _, dup := h.sessions[sid]; dup {
			h.mu.Unlock()
			_ = target.Close()
			http.Error(w, "Conflict", http.StatusConflict)
			return
		}
		h.sessions[sid] = s
		h.mu.Unlock()
		go s.readTarget()
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusOK)

	default:
		http.Error(w, "Bad Request", http.StatusBadRequest)
	}
}

func (h *lpServer) handleDelete(w http.ResponseWriter, r *http.Request, sid string) {
	s := h.authSession(r, sid, "close", 0)
	if s == nil {
		lpNotFound(w)
		return
	}
	s.close()
	w.WriteHeader(http.StatusNoContent)
}

func (h *lpServer) handleUp(w http.ResponseWriter, r *http.Request, sid string, seq uint64) {
	s := h.authSession(r, sid, "up", seq)
	if s == nil {
		lpNotFound(w)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, lpMaxUpPacket+1))
	if err != nil {
		return
	}
	if len(body) > lpMaxUpPacket {
		http.Error(w, "Payload Too Large", http.StatusRequestEntityTooLarge)
		return
	}

	s.mu.Lock()
	if s.upFin && seq >= s.nextSeq {
		s.mu.Unlock()
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	if _, dup := s.pending[seq]; dup || seq < s.nextSeq {
		s.mu.Unlock()
		w.WriteHeader(http.StatusNoContent) // retransmission, already have it
		return
	}
	if s.pendingBytes+len(body) > lpMaxPendingBytes || seq > s.nextSeq+1024 {
		s.mu.Unlock()
		http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
		return
	}
	s.pending[seq] = body
	s.pendingBytes += len(body)
	s.mu.Unlock()

	// Drain whatever is now contiguous, in order.
	s.wmu.Lock()
	var out [][]byte
	fin := false
	s.mu.Lock()
	for {
		b, ok := s.pending[s.nextSeq]
		if !ok {
			break
		}
		delete(s.pending, s.nextSeq)
		s.pendingBytes -= len(b)
		s.nextSeq++
		if len(b) == 0 {
			s.upFin = true
			fin = true
			break
		}
		out = append(out, b)
	}
	s.mu.Unlock()
	tw := newThrottledWriter(s.target, &appRxBytes, s.limit)
	var werr error
	for _, b := range out {
		if _, werr = tw.Write(b); werr != nil {
			break
		}
	}
	if werr == nil && fin {
		carrierCloseWrite(s.target)
	}
	s.wmu.Unlock()
	if werr != nil {
		s.close()
		http.Error(w, "Gone", http.StatusGone)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *lpServer) handleDown(w http.ResponseWriter, r *http.Request, sid string, n uint64) {
	s := h.authSession(r, sid, "down", n)
	if s == nil {
		lpNotFound(w)
		return
	}
	s.pollMu.Lock()
	defer s.pollMu.Unlock()

	writeData := func(b []byte, gone bool) {
		if gone {
			w.Header().Set("Content-Length", "0")
			w.WriteHeader(http.StatusGone)
			return
		}
		if len(b) == 0 {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(len(b)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(b)
	}

	if n == s.lastPoll && n != 0 {
		writeData(s.lastResp, s.lastGone) // retransmit
		return
	}
	if n != s.lastPoll+1 {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}

	// Wait for data, EOF, close, timeout or client disconnect.
	ctx, cancel := context.WithTimeout(r.Context(), lpPollHold)
	defer cancel()
	stopWake := context.AfterFunc(ctx, func() {
		s.dmu.Lock()
		s.dcond.Broadcast()
		s.dmu.Unlock()
	})
	defer stopWake()

	s.dmu.Lock()
	for len(s.dbuf) == 0 && !s.dEOF && !s.closed && ctx.Err() == nil {
		s.dcond.Wait()
	}
	if r.Context().Err() != nil {
		s.dmu.Unlock()
		return // client went away; nothing consumed, poll n can be retried
	}
	var data []byte
	gone := false
	if len(s.dbuf) > 0 {
		take := len(s.dbuf)
		if take > lpMaxDownResponse {
			take = lpMaxDownResponse
		}
		data = make([]byte, take)
		copy(data, s.dbuf)
		s.dbuf = s.dbuf[take:]
		if len(s.dbuf) == 0 {
			s.dbuf = nil
		}
		s.dcond.Broadcast()
	} else if s.dEOF || s.closed {
		gone = true
	}
	finished := gone && s.dEOF
	s.dmu.Unlock()

	if len(data) > 0 || gone {
		s.lastPoll, s.lastResp, s.lastGone = n, data, gone
	}
	// A 204 (timeout) does not advance the poll counter.
	writeData(data, gone)

	if finished {
		s.mu.Lock()
		upDone := s.upFin
		s.mu.Unlock()
		if upDone {
			// Both directions done; keep the session briefly so a retried
			// final poll still gets its 410, then let it go.
			time.AfterFunc(5*time.Second, s.close)
		}
	}
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

type lpClient struct {
	hc   *http.Client
	base string // https://host:port/base
	host string
	peer ServerPeer
	tc   TunnelConfig
}

var (
	lpClientsMu sync.Mutex
	lpClients   = make(map[string]*http.Client)
)

func lpNewHTTPClient(p ServerPeer, tc TunnelConfig) *http.Client {
	remote := net.JoinHostPort(strings.TrimSpace(p.IP), strconv.Itoa(tc.ListenPort))
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 20 * time.Second}
			c, err := d.DialContext(ctx, network, remote)
			if err == nil {
				enableKeepAlive(c)
			}
			return c, err
		},
		TLSClientConfig:       carrierClientTLSConfig(p, tc, []string{"h2", "http/1.1"}),
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   8 * time.Second,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: lpClientReqTimeout,
	}
	return &http.Client{Transport: tr, Timeout: lpClientReqTimeout}
}

func lpSharedHTTPClient(p ServerPeer, tc TunnelConfig) *http.Client {
	key := strings.Join([]string{p.ID, strings.TrimSpace(p.IP), strconv.Itoa(tc.ListenPort), carrierSNI(tc), peerPin(p, tc)}, "|")
	lpClientsMu.Lock()
	defer lpClientsMu.Unlock()
	if c, ok := lpClients[key]; ok {
		return c
	}
	c := lpNewHTTPClient(p, tc)
	lpClients[key] = c
	return c
}

func newLPClient(hc *http.Client, p ServerPeer, tc TunnelConfig) *lpClient {
	host := carrierSNI(tc)
	return &lpClient{
		hc:   hc,
		base: "https://" + net.JoinHostPort(host, strconv.Itoa(tc.ListenPort)) + normalizePollPath(tc.WSPath),
		host: host,
		peer: p,
		tc:   tc,
	}
}

func (c *lpClient) newReq(ctx context.Context, method, url string, body []byte, bearer string) (*http.Request, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rd)
	if err != nil {
		return nil, err
	}
	req.Host = c.host
	if body != nil {
		req.ContentLength = int64(len(body))
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	return req, nil
}

// open performs the authenticated open request and returns status, body and session key.
func (c *lpClient) open(ctx context.Context, sid, route string, payload []byte) (int, []byte, []byte, error) {
	key, err := carrierPeerAuthKey(c.peer)
	if err != nil {
		return 0, nil, nil, err
	}
	tok, err := carrierSignToken(key, lpAuthLabel, "open|"+sid+"|"+route)
	if err != nil {
		return 0, nil, nil, err
	}
	body := append([]byte(route+"\n"), payload...)
	req, err := c.newReq(ctx, http.MethodPost, c.base+"/"+sid, body, tok)
	if err != nil {
		return 0, nil, nil, err
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	rb, err := io.ReadAll(io.LimitReader(resp.Body, lpMaxOpenBody))
	if err != nil {
		return 0, nil, nil, err
	}
	return resp.StatusCode, rb, lpSessionKey(key, sid, tok), nil
}

func lpStatusErr(code int) error {
	if code == http.StatusUnauthorized || code == http.StatusForbidden {
		return fmt.Errorf("http long polling rejected (%d)", code)
	}
	return fmt.Errorf("http long polling unexpected status %d", code)
}

func probeHTTPLongPolling(p ServerPeer, tc TunnelConfig, _ string) MethodResult {
	start := time.Now()
	err := func() error {
		hc := lpNewHTTPClient(p, tc)
		defer hc.CloseIdleConnections()
		c := newLPClient(hc, p, tc)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		sid, _ := randomHex(16)
		ping := []byte(strconv.FormatInt(time.Now().UnixNano(), 10))
		code, body, _, err := c.open(ctx, sid, lpRouteProbe, ping)
		if err != nil {
			return err
		}
		if code != http.StatusOK {
			return lpStatusErr(code)
		}
		if !bytes.Equal(body, ping) {
			return errors.New("probe echo mismatch")
		}
		return nil
	}()
	return carrierProbeResult(tc, start, err)
}

func pushHTTPLongPollingParitySync(p ServerPeer, tc TunnelConfig, latencyMS int64) bool {
	raw, err := json.Marshal(carrierBuildSyncPacket(p, tc, latencyMS))
	if err != nil {
		return false
	}
	hc := lpNewHTTPClient(p, tc)
	defer hc.CloseIdleConnections()
	c := newLPClient(hc, p, tc)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	sid, _ := randomHex(16)
	code, body, _, err := c.open(ctx, sid, lpRouteSync, raw)
	if err != nil || code != http.StatusOK {
		return false
	}
	var resp SyncResponse
	if json.Unmarshal(body, &resp) != nil || !resp.OK {
		return false
	}
	applySyncResponseToPeer(p.ID, resp)
	return true
}

// lpClientSession runs one forwarded TCP connection over polling requests.
type lpClientSession struct {
	c       *lpClient
	sid     string
	sessKey []byte
	ctx     context.Context
	cancel  context.CancelFunc
}

func (s *lpClientSession) url(n uint64) string {
	if n == 0 {
		return s.c.base + "/" + s.sid
	}
	return s.c.base + "/" + s.sid + "/" + strconv.FormatUint(n, 10)
}

func lpBackoff(attempt int) time.Duration {
	return time.Duration(100*(1<<attempt)) * time.Millisecond
}

// sendUp delivers one upstream packet, retrying transport errors (idempotent by seq).
func (s *lpClientSession) sendUp(seq uint64, data []byte) error {
	var lastErr error
	for attempt := 0; attempt < lpRequestRetries; attempt++ {
		if s.ctx.Err() != nil {
			return s.ctx.Err()
		}
		req, err := s.c.newReq(s.ctx, http.MethodPost, s.url(seq), data, lpRequestMAC(s.sessKey, "up", s.sid, seq))
		if err != nil {
			return err
		}
		resp, err := s.c.hc.Do(req)
		if err != nil {
			lastErr = err
			time.Sleep(lpBackoff(attempt))
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		switch resp.StatusCode {
		case http.StatusOK, http.StatusNoContent:
			return nil
		case http.StatusTooManyRequests, http.StatusServiceUnavailable, http.StatusBadGateway, http.StatusGatewayTimeout:
			lastErr = lpStatusErr(resp.StatusCode)
			time.Sleep(lpBackoff(attempt))
			continue
		default:
			return errLPGone
		}
	}
	return lastErr
}

// poll fetches downstream poll n. Returns data, finished flag.
func (s *lpClientSession) poll(n uint64) ([]byte, bool, error) {
	var lastErr error
	for attempt := 0; attempt < lpRequestRetries; attempt++ {
		if s.ctx.Err() != nil {
			return nil, false, s.ctx.Err()
		}
		req, err := s.c.newReq(s.ctx, http.MethodGet, s.url(n), nil, lpRequestMAC(s.sessKey, "down", s.sid, n))
		if err != nil {
			return nil, false, err
		}
		resp, err := s.c.hc.Do(req)
		if err != nil {
			lastErr = err
			time.Sleep(lpBackoff(attempt))
			continue
		}
		switch resp.StatusCode {
		case http.StatusOK:
			data, err := io.ReadAll(io.LimitReader(resp.Body, lpMaxDownResponse+1))
			resp.Body.Close()
			if err != nil || (resp.ContentLength >= 0 && int64(len(data)) != resp.ContentLength) {
				lastErr = errors.New("truncated poll response")
				time.Sleep(lpBackoff(attempt))
				continue // server keeps poll n for retransmission
			}
			return data, false, nil
		case http.StatusNoContent:
			resp.Body.Close()
			return nil, false, nil
		case http.StatusGone:
			resp.Body.Close()
			return nil, true, nil
		case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			resp.Body.Close()
			lastErr = lpStatusErr(resp.StatusCode)
			time.Sleep(lpBackoff(attempt))
			continue
		default:
			resp.Body.Close()
			return nil, false, errLPGone
		}
	}
	return nil, false, lastErr
}

func (s *lpClientSession) abort() {
	s.cancel()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := s.c.newReq(ctx, http.MethodDelete, s.url(0), nil, lpRequestMAC(s.sessKey, "close", s.sid, 0))
	if err != nil {
		return
	}
	if resp, err := s.c.hc.Do(req); err == nil {
		resp.Body.Close()
	}
}

func dialHTTPLongPollingStream(c *lpClient, targetPort string) (*lpClientSession, error) {
	sid, err := randomHex(16)
	if err != nil {
		return nil, err
	}
	octx, ocancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer ocancel()
	code, _, sessKey, err := c.open(octx, sid, lpRouteTCP+targetPort, nil)
	if err != nil {
		return nil, err
	}
	if code != http.StatusOK {
		return nil, lpStatusErr(code)
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &lpClientSession{c: c, sid: sid, sessKey: sessKey, ctx: ctx, cancel: cancel}, nil
}

// run pumps local <-> session until both directions finish or one fails.
func (s *lpClientSession) run(local net.Conn, speedLimitMBps string) {
	limit := parseSpeedLimit(speedLimitMBps)
	toLocal := newThrottledWriter(local, &appRxBytes, limit)
	txCount := newThrottledWriter(io.Discard, &appTxBytes, limit)

	var failed atomic.Bool
	fail := func() {
		if failed.CompareAndSwap(false, true) {
			s.abort()
			_ = local.Close()
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)

	// Upstream: local -> POSTs (bounded concurrency, reassembled by seq on the server).
	go func() {
		defer wg.Done()
		sem := make(chan struct{}, lpUpConcurrency)
		var inflight sync.WaitGroup
		var seq uint64
		buf := make([]byte, lpUpChunk)
		send := func(sq uint64, data []byte) {
			sem <- struct{}{}
			inflight.Add(1)
			go func() {
				defer inflight.Done()
				defer func() { <-sem }()
				if err := s.sendUp(sq, data); err != nil {
					fail()
				}
			}()
		}
		for {
			n, err := local.Read(buf)
			if n > 0 {
				_, _ = txCount.Write(buf[:n])
				seq++
				send(seq, append([]byte(nil), buf[:n]...))
			}
			if err != nil {
				break
			}
			if failed.Load() {
				break
			}
		}
		if !failed.Load() {
			seq++
			send(seq, []byte{}) // FIN
		}
		inflight.Wait()
	}()

	// Downstream: sequential long polls -> local.
	go func() {
		defer wg.Done()
		var n uint64 = 1
		for !failed.Load() {
			data, finished, err := s.poll(n)
			if err != nil {
				fail()
				return
			}
			if finished {
				carrierCloseWrite(local)
				return
			}
			if len(data) == 0 {
				continue // hold timed out; same n again
			}
			if _, err := toLocal.Write(data); err != nil {
				fail()
				return
			}
			n++
		}
	}()

	wg.Wait()
	s.cancel()
	_ = local.Close()
}

func forwardHTTPLongPollingTraffic(client net.Conn, p ServerPeer, tc TunnelConfig, targetPort string) {
	defer client.Close()
	c := newLPClient(lpSharedHTTPClient(p, tc), p, tc)
	s, err := dialHTTPLongPollingStream(c, targetPort)
	if err != nil {
		return
	}
	s.run(client, tc.SpeedLimitMBps)
}
