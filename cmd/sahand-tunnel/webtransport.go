package main

// Method 19 — WebTransport over HTTP/3.
//
// Real WebTransport (draft-ietf-webtrans-http3) via quic-go/http3 +
// quic-go/webtransport-go on the method's own UDP port: QUIC + TLS 1.3 with
// ALPN h3, HTTP/3 SETTINGS (Extended CONNECT, H3 datagrams, WT enabled + WT
// flow control) and sessions opened with an Extended CONNECT request
// (:method CONNECT, :protocol webtransport-h3) to one ordinary-looking path.
//
// Authentication happens BEFORE the upgrade: the CONNECT carries
// "Authorization: Bearer <ts>.<nonce>.<hmac>" (carrierSignToken, key from
// derivePeerAuthKey) bound to the route in X-Target — "probe", "sync",
// "forward:<port>" or "udp:<port>" — with the shared nonce replay cache.
// Missing credential / other paths / other methods get a plain 404 page, a bad
// credential 401, a port outside ForwardPorts 403. Only then is the session
// upgraded:
//
//	probe          one bidi stream, echo
//	sync           one bidi stream: SyncPacket JSON in, SyncResponse JSON out,
//	               handled by carrierHandleSync (strict: payload must name the
//	               authenticated peer)
//	forward:<port> session cached per peer+endpoint+port on one shared QUIC
//	               connection; one bidi stream per forwarded TCP connection,
//	               FIN propagated as half-close
//	udp:<port>     WebTransport datagrams [flowID u32][payload]
//
// UDP-blocked fallback: the same port number also serves HTTP/2 over TLS
// (ALPN h2) on TCP with the same handler, path and credentials (POST,
// full-duplex body, as method 03); the h2 responses advertise Alt-Svc h3.
// When QUIC cannot be established the client marks the endpoint UDP-blocked
// for 60 s and uses the TCP fallback. UDP forwarding has no TCP fallback.

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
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

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/webtransport-go"
	"golang.org/x/net/http2"
)

const (
	wtDefaultPath     = "/wt"
	wtAuthLabel       = "wt-h3"
	wtRouteHeader     = "X-Target"
	wtTimeHeader      = "X-Client-Time"
	wtRouteProbe      = "probe"
	wtRouteSync       = "sync"
	wtRouteForward    = "forward:"
	wtRouteUDP        = "udp:"
	wtMaxSyncBody     = 256 * 1024
	wtMaxProbeBody    = 256
	wtSessionMaxData  = 64 * 1024 * 1024
	wtUDPBlockedSec   = 60
	wtUDPIdleTTL      = 60 * time.Second
	wtUDPFlowHeader   = 4
	wtUDPMaxPayload   = 1150
	wtUDPMaxFlows     = 4096
	wtUserAgent       = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	wtSessionErrForbd = webtransport.SessionErrorCode(0x403)

	wtStreamErrUnreachable = webtransport.StreamErrorCode(0x1)
)

func wtPath(tc TunnelConfig) string {
	p := strings.TrimSpace(tc.WSPath)
	if p == "" || !strings.HasPrefix(p, "/") {
		return wtDefaultPath
	}
	return p
}

func wtEndpoint(peer ServerPeer, tc TunnelConfig) string {
	return net.JoinHostPort(strings.TrimSpace(peer.IP), strconv.Itoa(tc.ListenPort))
}

// wtQUICConfig is the method's QUIC config plus what WebTransport requires.
func wtQUICConfig(tc TunnelConfig) *quic.Config {
	c := buildQUICConfig(tc)
	c.EnableDatagrams = true
	c.EnableStreamResetPartialDelivery = true
	return c
}

// wtSessionConfig enables WebTransport flow control, which webtransport-go
// requires for more than one session on a QUIC connection.
func wtSessionConfig(tc TunnelConfig) *webtransport.Config {
	return &webtransport.Config{
		MaxIncomingStreams: buildQUICConfig(tc).MaxIncomingStreams,
		MaxIncomingData:    wtSessionMaxData,
	}
}

// wtRejectedError is an HTTP-level refusal (401/403/404…) of a session or
// request: the peer is reachable, so it never triggers the TCP fallback.
type wtRejectedError struct{ Status int }

func (e *wtRejectedError) Error() string {
	return "webtransport session rejected: " + strconv.Itoa(e.Status)
}

func wtIsRejected(err error) bool {
	var rej *wtRejectedError
	return errors.As(err, &rej)
}

// ---------------------------------------------------------------------------
// UDP-blocked bookkeeping
// ---------------------------------------------------------------------------

var (
	wtMu            sync.Mutex
	wtClientsByPeer = make(map[string]*wtPeerClient)
	wtEntryUDPMuxes = make(map[string]*wtUDPEntryManager)
	wtUDPBlockedMap = make(map[string]int64)
	wtH2Transports  = make(map[string]*http2.Transport)
)

func markWTUDPBlocked(endpoint string) {
	wtMu.Lock()
	wtUDPBlockedMap[endpoint] = time.Now().Unix() + wtUDPBlockedSec
	wtMu.Unlock()
}

func clearWTUDPBlocked(endpoint string) {
	wtMu.Lock()
	delete(wtUDPBlockedMap, endpoint)
	wtMu.Unlock()
}

func isWTUDPBlocked(endpoint string) bool {
	wtMu.Lock()
	until, ok := wtUDPBlockedMap[endpoint]
	wtMu.Unlock()
	return ok && time.Now().Unix() < until
}

func stopWebTransportPeerResources(peerID string) {
	wtMu.Lock()
	pc := wtClientsByPeer[peerID]
	delete(wtClientsByPeer, peerID)
	var muxes []*wtUDPEntryManager
	for k, m := range wtEntryUDPMuxes {
		if strings.HasPrefix(k, peerID+"|") {
			muxes = append(muxes, m)
			delete(wtEntryUDPMuxes, k)
		}
	}
	for k, tr := range wtH2Transports {
		if strings.HasPrefix(k, peerID+"|") {
			tr.CloseIdleConnections()
			delete(wtH2Transports, k)
		}
	}
	wtMu.Unlock()
	if pc != nil {
		pc.close()
	}
	for _, m := range muxes {
		m.closeAll()
	}
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

type wtServerHandler struct {
	peer ServerPeer
	tc   TunnelConfig
	path string
	wt   *webtransport.Server
}

// wtPacketConn is what the engine holds for the UDP side; closing it shuts
// the WebTransport/HTTP3 server down first so CONNECTION_CLOSE goes out.
//
// We run our own QUIC accept loop and hand each connection to
// ServeQUICConn instead of calling webtransport.Server.Serve: Serve does
// refCount.Add in its own goroutine, which races with refCount.Wait in Close
// when the listener is closed right after start (seen under -race).
type wtPacketConn struct {
	*net.UDPConn
	srv  *webtransport.Server
	ln   *quic.EarlyListener
	done chan struct{} // closed when the accept loop has returned
	once sync.Once
}

func (c *wtPacketConn) Close() error {
	c.once.Do(func() {
		_ = c.srv.Close() // CONNECTION_CLOSE to live sessions while the socket is open
		_ = c.ln.Close()
		<-c.done
	})
	return c.UDPConn.Close()
}

func wtServeQUIC(srv *webtransport.Server, ln *quic.EarlyListener, done chan struct{}) {
	defer close(done)
	for {
		qconn, err := ln.Accept(context.Background())
		if err != nil {
			return
		}
		go func() { _ = srv.ServeQUICConn(qconn) }()
	}
}

func startWebTransportServer(peer ServerPeer, tc TunnelConfig) (net.PacketConn, net.Listener) {
	h := &wtServerHandler{peer: peer, tc: tc, path: wtPath(tc)}
	listenAddr := carrierListenAddr(tc)

	var boundUDP net.PacketConn
	if uAddr, err := net.ResolveUDPAddr("udp", listenAddr); err == nil {
		if uConn, err := net.ListenUDP("udp", uAddr); err == nil {
			configureUDPSocketBuffers(uConn)
			h3 := &http3.Server{
				Handler:     h,
				TLSConfig:   carrierServerTLSConfig([]string{http3.NextProtoH3}),
				QUICConfig:  wtQUICConfig(tc),
				IdleTimeout: 120 * time.Second,
			}
			h.wt = &webtransport.Server{H3: h3, Config: wtSessionConfig(tc)}
			qconf := h3.QUICConfig.Clone()
			qconf.EnableDatagrams = true
			qconf.EnableStreamResetPartialDelivery = true
			if ln, err := quic.ListenEarly(uConn, h3.TLSConfig, qconf); err == nil {
				done := make(chan struct{})
				go wtServeQUIC(h.wt, ln, done)
				boundUDP = &wtPacketConn{UDPConn: uConn, srv: h.wt, ln: ln, done: done}
			} else {
				_ = uConn.Close()
			}
		}
	}

	// TCP fallback on the same port number: HTTP/2 over TLS, same handler.
	var boundTCP net.Listener
	if ln, err := net.Listen("tcp", listenAddr); err == nil {
		srv := &http.Server{
			Handler:           h,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       120 * time.Second,
			TLSConfig:         carrierServerTLSConfig([]string{"h2", "http/1.1"}),
		}
		if err := http2.ConfigureServer(srv, &http2.Server{
			MaxConcurrentStreams: h2MaxStreams,
			IdleTimeout:          120 * time.Second,
			ReadIdleTimeout:      h2Heartbeat(tc),
			PingTimeout:          15 * time.Second,
		}); err != nil {
			_ = ln.Close()
		} else {
			go func() { _ = srv.Serve(tls.NewListener(ln, srv.TLSConfig)) }()
			boundTCP = &carrierListener{Listener: ln, onClose: func() { _ = srv.Close() }}
		}
	}
	return boundUDP, boundTCP
}

func (h *wtServerHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Server", "nginx")
	if r.ProtoMajor < 3 && h.wt != nil {
		w.Header().Set("Alt-Svc", `h3=":`+strconv.Itoa(h.tc.ListenPort)+`"; ma=86400`)
	}
	isWT := r.ProtoMajor == 3 && r.Method == http.MethodConnect &&
		(r.Proto == "webtransport-h3" || r.Proto == "webtransport")
	isH2 := r.ProtoMajor == 2 && r.Method == http.MethodPost
	if r.URL.Path != h.path || (!isWT && !isH2) {
		h2NotFound(w)
		return
	}
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(authz, "Bearer ") {
		h2NotFound(w)
		return
	}
	route := strings.TrimSpace(r.Header.Get(wtRouteHeader))
	key, err := carrierPeerAuthKey(h.peer)
	if err != nil || route == "" || carrierVerifyToken(key, wtAuthLabel, route, strings.TrimPrefix(authz, "Bearer ")) != nil {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	if th := r.Header.Get(wtTimeHeader); th != "" {
		applyMasterTimeHeader(th)
	}
	remoteHost, _, _ := net.SplitHostPort(r.RemoteAddr)

	// Authorize the target before any upgrade / dial.
	var port string
	switch {
	case route == wtRouteProbe || route == wtRouteSync:
	case strings.HasPrefix(route, wtRouteForward), strings.HasPrefix(route, wtRouteUDP) && isWT:
		if !h.tc.Enabled {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		req := strings.TrimPrefix(strings.TrimPrefix(route, wtRouteForward), wtRouteUDP)
		if port, err = carrierAuthorizeTarget(h.tc, req); err != nil {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
	default:
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}

	if isH2 {
		h.serveH2(w, r, route, port, remoteHost)
		return
	}
	sess, err := h.wt.Upgrade(w, r)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	h.serveSession(sess, route, port, remoteHost)
}

// serveSession runs an upgraded, already-authorized session until it ends.
func (h *wtServerHandler) serveSession(sess *webtransport.Session, route, port, remoteHost string) {
	defer func() { _ = sess.CloseWithError(0, "") }()
	switch {
	case route == wtRouteProbe:
		ctx, cancel := context.WithTimeout(sess.Context(), 10*time.Second)
		defer cancel()
		str, err := sess.AcceptStream(ctx)
		if err != nil {
			return
		}
		_ = str.SetDeadline(time.Now().Add(10 * time.Second))
		ping, err := io.ReadAll(io.LimitReader(str, wtMaxProbeBody))
		if err != nil {
			str.CancelWrite(0)
			return
		}
		// Record before replying so nothing is persisted after the peer
		// already has its answer.
		markPeerConnectedInbound(h.peer.ID, remoteHost, h.tc.ID, h.tc.ListenPort, 1)
		_, _ = str.Write(ping)
		_ = str.Close()
		wtWaitPeerClose(sess, 5*time.Second)

	case route == wtRouteSync:
		ctx, cancel := context.WithTimeout(sess.Context(), 10*time.Second)
		defer cancel()
		str, err := sess.AcceptStream(ctx)
		if err != nil {
			return
		}
		_ = str.SetDeadline(time.Now().Add(10 * time.Second))
		raw, err := io.ReadAll(io.LimitReader(str, wtMaxSyncBody+1))
		var pkt SyncPacket
		if err != nil || len(raw) > wtMaxSyncBody || json.Unmarshal(raw, &pkt) != nil {
			_ = sess.CloseWithError(wtSessionErrForbd, "bad request")
			return
		}
		resp, err := carrierHandleSync(h.peer, remoteHost, pkt)
		if err != nil {
			_ = sess.CloseWithError(wtSessionErrForbd, "forbidden")
			return
		}
		out, _ := json.Marshal(resp)
		_, _ = str.Write(out)
		_ = str.Close()
		wtWaitPeerClose(sess, 5*time.Second)

	case strings.HasPrefix(route, wtRouteForward):
		for {
			str, err := sess.AcceptStream(sess.Context())
			if err != nil {
				return
			}
			go h.serveForwardStream(str, port)
		}

	case strings.HasPrefix(route, wtRouteUDP):
		newWTUDPExit(sess, port, h.tc.SpeedLimitMBps).run()
	}
}

func wtWaitPeerClose(sess *webtransport.Session, max time.Duration) {
	t := time.NewTimer(max)
	defer t.Stop()
	select {
	case <-sess.Context().Done():
	case <-t.C:
	}
}

func (h *wtServerHandler) serveForwardStream(str *webtransport.Stream, port string) {
	target, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), 5*time.Second)
	if err != nil {
		str.CancelRead(wtStreamErrUnreachable)
		str.CancelWrite(wtStreamErrUnreachable)
		return
	}
	enableKeepAlive(target)
	carrierPipe(&wtCarrierStream{s: str}, target, h.tc.SpeedLimitMBps)
}

// serveH2 is the TCP fallback (UDP blocked): same routes as method 03.
func (h *wtServerHandler) serveH2(w http.ResponseWriter, r *http.Request, route, port, remoteHost string) {
	w.Header().Set("Cache-Control", "no-store")
	switch {
	case route == wtRouteProbe:
		ping, err := io.ReadAll(io.LimitReader(r.Body, wtMaxProbeBody))
		if err != nil {
			return
		}
		markPeerConnectedInbound(h.peer.ID, remoteHost, h.tc.ID, h.tc.ListenPort, 1)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(ping)

	case route == wtRouteSync:
		raw, err := io.ReadAll(io.LimitReader(r.Body, wtMaxSyncBody))
		if err != nil {
			return
		}
		var pkt SyncPacket
		if json.Unmarshal(raw, &pkt) != nil {
			http.Error(w, "Bad Request", http.StatusBadRequest)
			return
		}
		resp, err := carrierHandleSync(h.peer, remoteHost, pkt)
		if err != nil {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)

	case strings.HasPrefix(route, wtRouteForward):
		target, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), 5*time.Second)
		if err != nil {
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
			return
		}
		enableKeepAlive(target)
		(&h2TunHandler{peer: h.peer, tc: h.tc}).serveStream(w, r, target)
	}
}

// wtCarrierStream adapts a WebTransport bidi stream to carrierStream.
type wtCarrierStream struct {
	s    *webtransport.Stream
	once sync.Once
}

func (c *wtCarrierStream) Read(p []byte) (int, error)  { return c.s.Read(p) }
func (c *wtCarrierStream) Write(p []byte) (int, error) { return c.s.Write(p) }
func (c *wtCarrierStream) CloseWrite() error           { return c.s.Close() }

// Close ends both directions: FIN on the send side (never a reset, so data
// already written is still delivered) and STOP_SENDING on the receive side.
func (c *wtCarrierStream) Close() error {
	c.once.Do(func() {
		_ = c.s.Close()
		c.s.CancelRead(0)
	})
	return nil
}

// ---------------------------------------------------------------------------
// Client: one QUIC connection per peer+endpoint, sessions cached per route
// ---------------------------------------------------------------------------

type wtPeerClient struct {
	mu       sync.Mutex
	key      string
	qconn    *quic.Conn
	cc       *webtransport.ClientConn
	sessions map[string]*webtransport.Session
}

func wtClientKey(peer ServerPeer, tc TunnelConfig) string {
	return strings.Join([]string{wtEndpoint(peer, tc), carrierSNI(tc), peerPin(peer, tc), wtPath(tc)}, "|")
}

func wtGetPeerClient(peer ServerPeer, tc TunnelConfig) *wtPeerClient {
	key := wtClientKey(peer, tc)
	wtMu.Lock()
	pc := wtClientsByPeer[peer.ID]
	var stale *wtPeerClient
	if pc == nil || pc.key != key {
		stale = pc
		pc = &wtPeerClient{key: key, sessions: make(map[string]*webtransport.Session)}
		wtClientsByPeer[peer.ID] = pc
	}
	wtMu.Unlock()
	if stale != nil {
		stale.close()
	}
	return pc
}

func (pc *wtPeerClient) close() {
	pc.mu.Lock()
	pc.resetLocked()
	pc.mu.Unlock()
}

func (pc *wtPeerClient) resetLocked() {
	for k, s := range pc.sessions {
		_ = s.CloseWithError(0, "")
		delete(pc.sessions, k)
	}
	if pc.qconn != nil {
		_ = pc.qconn.CloseWithError(0, "")
	}
	pc.qconn, pc.cc = nil, nil
}

func (pc *wtPeerClient) clientConnLocked(ctx context.Context, peer ServerPeer, tc TunnelConfig) (*webtransport.ClientConn, error) {
	if pc.cc != nil && pc.qconn.Context().Err() == nil {
		return pc.cc, nil
	}
	pc.resetLocked()
	qconn, err := quic.DialAddr(ctx, wtEndpoint(peer, tc),
		carrierClientTLSConfig(peer, tc, []string{http3.NextProtoH3}), wtQUICConfig(tc))
	if err != nil {
		return nil, err
	}
	tr := &webtransport.Transport{Config: wtSessionConfig(tc)}
	cc, err := tr.NewClientConn(qconn)
	if err != nil {
		_ = qconn.CloseWithError(0, "")
		return nil, err
	}
	pc.qconn, pc.cc = qconn, cc
	return cc, nil
}

// wtSessionHeaders builds the Extended CONNECT / POST headers for route.
func wtSessionHeaders(token, route string) http.Header {
	hdr := make(http.Header)
	hdr.Set("Authorization", "Bearer "+token)
	hdr.Set(wtRouteHeader, route)
	hdr.Set("User-Agent", wtUserAgent)
	if th := buildMasterTimeHeader(); th != "" {
		hdr.Set(wtTimeHeader, th)
	}
	return hdr
}

func wtURL(tc TunnelConfig) string {
	return "https://" + net.JoinHostPort(carrierSNI(tc), strconv.Itoa(tc.ListenPort)) + wtPath(tc)
}

func wtSignRoute(peer ServerPeer, route string) (string, error) {
	key, err := carrierPeerAuthKey(peer)
	if err != nil {
		return "", err
	}
	return carrierSignToken(key, wtAuthLabel, route)
}

// wtDialSessionWithToken opens a session on the peer's shared QUIC connection
// with an explicit token (tests use it to present bad/replayed credentials).
func wtDialSessionWithToken(ctx context.Context, peer ServerPeer, tc TunnelConfig, route, token string) (*webtransport.Session, error) {
	pc := wtGetPeerClient(peer, tc)
	pc.mu.Lock()
	defer pc.mu.Unlock()
	return pc.dialLocked(ctx, peer, tc, route, token)
}

func (pc *wtPeerClient) dialLocked(ctx context.Context, peer ServerPeer, tc TunnelConfig, route, token string) (*webtransport.Session, error) {
	cc, err := pc.clientConnLocked(ctx, peer, tc)
	if err != nil {
		return nil, err
	}
	rsp, sess, err := cc.Dial(ctx, wtURL(tc), wtSessionHeaders(token, route))
	if err != nil {
		if rsp != nil && (rsp.StatusCode < 200 || rsp.StatusCode > 299) {
			return nil, &wtRejectedError{Status: rsp.StatusCode}
		}
		pc.resetLocked() // transport-level failure: start over next time
		return nil, err
	}
	return sess, nil
}

// wtSession returns a session for route; cached ones are reused while alive.
func wtSession(ctx context.Context, peer ServerPeer, tc TunnelConfig, route string, cache bool) (*webtransport.Session, error) {
	pc := wtGetPeerClient(peer, tc)
	pc.mu.Lock()
	defer pc.mu.Unlock()
	if cache {
		if s, ok := pc.sessions[route]; ok {
			if s.Context().Err() == nil {
				return s, nil
			}
			delete(pc.sessions, route)
		}
	}
	token, err := wtSignRoute(peer, route)
	if err != nil {
		return nil, &wtRejectedError{Status: http.StatusUnauthorized}
	}
	sess, err := pc.dialLocked(ctx, peer, tc, route, token)
	if err != nil {
		return nil, err
	}
	if cache {
		pc.sessions[route] = sess
	}
	return sess, nil
}

func wtEvictSession(peer ServerPeer, tc TunnelConfig, route string, sess *webtransport.Session) {
	pc := wtGetPeerClient(peer, tc)
	pc.mu.Lock()
	if cur, ok := pc.sessions[route]; ok && cur == sess {
		delete(pc.sessions, route)
	}
	pc.mu.Unlock()
	_ = sess.CloseWithError(0, "")
}

// ---------------------------------------------------------------------------
// Client: TCP fallback (HTTP/2 over TLS, same port number)
// ---------------------------------------------------------------------------

func wtH2SharedTransport(peer ServerPeer, tc TunnelConfig) *http2.Transport {
	key := peer.ID + "|" + wtClientKey(peer, tc)
	wtMu.Lock()
	defer wtMu.Unlock()
	if tr, ok := wtH2Transports[key]; ok {
		return tr
	}
	tr := h2NewTransport(peer, tc)
	wtH2Transports[key] = tr
	return tr
}

func wtH2Request(ctx context.Context, peer ServerPeer, tc TunnelConfig, route, token string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, wtURL(tc), body)
	if err != nil {
		return nil, err
	}
	req.Host = carrierSNI(tc)
	req.Header = wtSessionHeaders(token, route)
	req.Header.Set("Content-Type", "application/octet-stream")
	return req, nil
}

// wtH2RoundTrip posts body on route over the TCP fallback and returns the body.
func wtH2RoundTrip(tr *http2.Transport, peer ServerPeer, tc TunnelConfig, route string, body []byte, limit int64) ([]byte, error) {
	token, err := wtSignRoute(peer, route)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	req, err := wtH2Request(ctx, peer, tc, route, token, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, &wtRejectedError{Status: resp.StatusCode}
	}
	return io.ReadAll(io.LimitReader(resp.Body, limit))
}

// ---------------------------------------------------------------------------
// Probe, parity sync, TCP forwarding
// ---------------------------------------------------------------------------

func wtProbeH3(peer ServerPeer, tc TunnelConfig) error {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	sess, err := wtSession(ctx, peer, tc, wtRouteProbe, false)
	if err != nil {
		return err
	}
	defer func() { _ = sess.CloseWithError(0, "") }()
	str, err := sess.OpenStreamSync(ctx)
	if err != nil {
		return err
	}
	_ = str.SetDeadline(time.Now().Add(4 * time.Second))
	ping := []byte(strconv.FormatInt(time.Now().UnixNano(), 10))
	if _, err := str.Write(ping); err != nil {
		return err
	}
	_ = str.Close()
	pong, err := io.ReadAll(io.LimitReader(str, wtMaxProbeBody))
	if err != nil {
		return err
	}
	if !bytes.Equal(ping, pong) {
		return errors.New("probe echo mismatch")
	}
	return nil
}

func probeWebTransport(peer ServerPeer, tc TunnelConfig, _ string) MethodResult {
	endpoint := wtEndpoint(peer, tc)
	start := time.Now()
	err := wtProbeH3(peer, tc)
	if err == nil {
		clearWTUDPBlocked(endpoint)
		return carrierProbeResult(tc, start, nil)
	}
	if wtIsRejected(err) {
		return carrierProbeResult(tc, start, err)
	}
	// QUIC unreachable: try the TCP fallback on the same port.
	markWTUDPBlocked(endpoint)
	start = time.Now()
	ferr := func() error {
		tr := h2NewTransport(peer, tc)
		defer tr.CloseIdleConnections()
		ping := []byte(strconv.FormatInt(time.Now().UnixNano(), 10))
		pong, err := wtH2RoundTrip(tr, peer, tc, wtRouteProbe, ping, wtMaxProbeBody)
		if err != nil {
			return err
		}
		if !bytes.Equal(ping, pong) {
			return errors.New("probe echo mismatch")
		}
		return nil
	}()
	return carrierProbeResult(tc, start, ferr)
}

// wtSyncH3 runs one parity sync exchange over a fresh session.
func wtSyncH3(peer ServerPeer, tc TunnelConfig, token string, raw []byte) (SyncResponse, error) {
	var sr SyncResponse
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	sess, err := wtDialSessionWithToken(ctx, peer, tc, wtRouteSync, token)
	if err != nil {
		return sr, err
	}
	defer func() { _ = sess.CloseWithError(0, "") }()
	str, err := sess.OpenStreamSync(ctx)
	if err != nil {
		return sr, err
	}
	_ = str.SetDeadline(time.Now().Add(6 * time.Second))
	if _, err := str.Write(raw); err != nil {
		return sr, err
	}
	_ = str.Close()
	out, err := io.ReadAll(io.LimitReader(str, wtMaxSyncBody))
	if err != nil {
		return sr, err
	}
	if err := json.Unmarshal(out, &sr); err != nil {
		return sr, err
	}
	return sr, nil
}

func pushWebTransportParitySync(peer ServerPeer, tc TunnelConfig, latencyMS int64) bool {
	raw, err := json.Marshal(carrierBuildSyncPacket(peer, tc, latencyMS))
	if err != nil {
		return false
	}
	endpoint := wtEndpoint(peer, tc)
	var sr SyncResponse
	if !isWTUDPBlocked(endpoint) {
		token, err := wtSignRoute(peer, wtRouteSync)
		if err != nil {
			return false
		}
		sr, err = wtSyncH3(peer, tc, token, raw)
		if err == nil {
			if !sr.OK {
				return false
			}
			applySyncResponseToPeer(peer.ID, sr)
			return true
		}
		if wtIsRejected(err) {
			return false
		}
		var serr *webtransport.SessionError
		if errors.As(err, &serr) && serr.Remote && serr.ErrorCode == wtSessionErrForbd {
			return false // reachable, payload refused
		}
		markWTUDPBlocked(endpoint)
	}
	tr := h2NewTransport(peer, tc)
	defer tr.CloseIdleConnections()
	out, err := wtH2RoundTrip(tr, peer, tc, wtRouteSync, raw, wtMaxSyncBody)
	if err != nil || json.Unmarshal(out, &sr) != nil || !sr.OK {
		return false
	}
	applySyncResponseToPeer(peer.ID, sr)
	return true
}

// wtOpenForwardStream opens one bidi stream on the cached forward session for
// targetPort, re-dialing the session once if the cached one went stale.
func wtOpenForwardStream(peer ServerPeer, tc TunnelConfig, targetPort string) (*webtransport.Stream, error) {
	route := wtRouteForward + strings.TrimSpace(targetPort)
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		sess, err := wtSession(ctx, peer, tc, route, true)
		cancel()
		if err != nil {
			return nil, err
		}
		sctx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
		str, err := sess.OpenStreamSync(sctx)
		scancel()
		if err == nil {
			return str, nil
		}
		lastErr = err
		wtEvictSession(peer, tc, route, sess)
	}
	return nil, lastErr
}

func forwardWebTransportTraffic(client net.Conn, peer ServerPeer, tc TunnelConfig, targetPort string) {
	defer client.Close()
	endpoint := wtEndpoint(peer, tc)
	if !isWTUDPBlocked(endpoint) {
		str, err := wtOpenForwardStream(peer, tc, targetPort)
		if err == nil {
			carrierPipe(&wtCarrierStream{s: str}, client, tc.SpeedLimitMBps)
			return
		}
		if wtIsRejected(err) {
			return // reachable but refused (auth / port not allowed)
		}
		markWTUDPBlocked(endpoint)
	}
	route := wtRouteForward + strings.TrimSpace(targetPort)
	s, err := h2OpenStream(wtH2SharedTransport(peer, tc), func(ctx context.Context, body io.Reader) (*http.Request, error) {
		token, err := wtSignRoute(peer, route)
		if err != nil {
			return nil, err
		}
		return wtH2Request(ctx, peer, tc, route, token, body)
	})
	if err != nil {
		return
	}
	carrierPipe(s, client, tc.SpeedLimitMBps)
}

// ---------------------------------------------------------------------------
// UDP over WebTransport datagrams: [flowID u32][payload], port fixed by route
// ---------------------------------------------------------------------------

type wtUDPExitFlow struct {
	id   uint32
	conn *net.UDPConn
}

type wtUDPExit struct {
	sess    *webtransport.Session
	port    string
	limiter io.Writer
	mu      sync.Mutex
	flows   map[uint32]*wtUDPExitFlow
}

func newWTUDPExit(sess *webtransport.Session, port, speedLimit string) *wtUDPExit {
	return &wtUDPExit{
		sess:    sess,
		port:    port,
		limiter: newThrottledWriter(io.Discard, &appTxBytes, parseSpeedLimit(speedLimit)),
		flows:   make(map[uint32]*wtUDPExitFlow),
	}
}

func (x *wtUDPExit) run() {
	defer func() {
		x.mu.Lock()
		for id, f := range x.flows {
			_ = f.conn.Close()
			delete(x.flows, id)
		}
		x.mu.Unlock()
	}()
	for {
		d, err := x.sess.ReceiveDatagram(x.sess.Context())
		if err != nil {
			return
		}
		if len(d) <= wtUDPFlowHeader {
			continue
		}
		id := binary.BigEndian.Uint32(d[:wtUDPFlowHeader])
		f := x.flow(id)
		if f == nil {
			continue
		}
		atomic.AddUint64(&appRxBytes, uint64(len(d)-wtUDPFlowHeader))
		_, _ = f.conn.Write(d[wtUDPFlowHeader:])
	}
}

func (x *wtUDPExit) flow(id uint32) *wtUDPExitFlow {
	x.mu.Lock()
	defer x.mu.Unlock()
	if f, ok := x.flows[id]; ok {
		return f
	}
	if len(x.flows) >= wtUDPMaxFlows {
		return nil
	}
	conn, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: mustAtoi(x.port)})
	if err != nil {
		return nil
	}
	f := &wtUDPExitFlow{id: id, conn: conn}
	x.flows[id] = f
	go func() {
		defer func() {
			_ = conn.Close()
			x.mu.Lock()
			if cur, ok := x.flows[id]; ok && cur == f {
				delete(x.flows, id)
			}
			x.mu.Unlock()
		}()
		buf := make([]byte, wtUDPFlowHeader+2048)
		binary.BigEndian.PutUint32(buf[:wtUDPFlowHeader], id)
		for {
			_ = conn.SetReadDeadline(time.Now().Add(wtUDPIdleTTL))
			n, err := conn.Read(buf[wtUDPFlowHeader:])
			if err != nil {
				return
			}
			_, _ = x.limiter.Write(buf[wtUDPFlowHeader : wtUDPFlowHeader+n])
			if x.sess.SendDatagram(buf[:wtUDPFlowHeader+n]) != nil && x.sess.Context().Err() != nil {
				return
			}
		}
	}()
	return f
}

func mustAtoi(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}

type wtUDPEntryFlow struct {
	id           uint32
	clientAddr   *net.UDPAddr
	lastActivity atomic.Int64
}

type wtUDPEntryManager struct {
	peer      ServerPeer
	tc        TunnelConfig
	route     string
	entryConn *net.UDPConn
	limiter   io.Writer

	mu     sync.Mutex
	byAddr map[string]*wtUDPEntryFlow
	byID   map[uint32]*wtUDPEntryFlow
	nextID uint32

	sessMu     sync.Mutex
	sess       *webtransport.Session
	lastDialKO time.Time

	stopCh chan struct{}
	closed atomic.Bool
}

func newWTUDPEntryManager(peer ServerPeer, tc TunnelConfig, port string, entryConn *net.UDPConn) *wtUDPEntryManager {
	m := &wtUDPEntryManager{
		peer:      peer,
		tc:        tc,
		route:     wtRouteUDP + port,
		entryConn: entryConn,
		limiter:   newThrottledWriter(io.Discard, &appTxBytes, parseSpeedLimit(tc.SpeedLimitMBps)),
		byAddr:    make(map[string]*wtUDPEntryFlow),
		byID:      make(map[uint32]*wtUDPEntryFlow),
		stopCh:    make(chan struct{}),
	}
	go m.janitorLoop()
	return m
}

func (m *wtUDPEntryManager) janitorLoop() {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case <-t.C:
			cutoff := time.Now().Add(-wtUDPIdleTTL).Unix()
			m.mu.Lock()
			for k, f := range m.byAddr {
				if f.lastActivity.Load() < cutoff {
					delete(m.byAddr, k)
					delete(m.byID, f.id)
				}
			}
			m.mu.Unlock()
		}
	}
}

func (m *wtUDPEntryManager) closeAll() {
	if m.closed.Swap(true) {
		return
	}
	close(m.stopCh)
	m.sessMu.Lock()
	if m.sess != nil {
		_ = m.sess.CloseWithError(0, "")
		m.sess = nil
	}
	m.sessMu.Unlock()
}

func (m *wtUDPEntryManager) flowFor(addr *net.UDPAddr) *wtUDPEntryFlow {
	key := addr.String()
	m.mu.Lock()
	defer m.mu.Unlock()
	if f, ok := m.byAddr[key]; ok {
		f.lastActivity.Store(time.Now().Unix())
		return f
	}
	m.nextID++
	if m.nextID == 0 {
		m.nextID++
	}
	f := &wtUDPEntryFlow{id: m.nextID, clientAddr: &net.UDPAddr{IP: append(net.IP(nil), addr.IP...), Port: addr.Port, Zone: addr.Zone}}
	f.lastActivity.Store(time.Now().Unix())
	m.byAddr[key] = f
	m.byID[f.id] = f
	return f
}

func (m *wtUDPEntryManager) session() *webtransport.Session {
	m.sessMu.Lock()
	defer m.sessMu.Unlock()
	if m.closed.Load() {
		return nil
	}
	if m.sess != nil && m.sess.Context().Err() == nil {
		return m.sess
	}
	m.sess = nil
	if time.Since(m.lastDialKO) < 2*time.Second {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	sess, err := wtSession(ctx, m.peer, m.tc, m.route, false)
	cancel()
	if err != nil {
		m.lastDialKO = time.Now()
		return nil
	}
	m.sess = sess
	go m.readReplies(sess)
	return sess
}

func (m *wtUDPEntryManager) readReplies(sess *webtransport.Session) {
	for {
		d, err := sess.ReceiveDatagram(sess.Context())
		if err != nil {
			return
		}
		if len(d) <= wtUDPFlowHeader {
			continue
		}
		id := binary.BigEndian.Uint32(d[:wtUDPFlowHeader])
		m.mu.Lock()
		f, ok := m.byID[id]
		m.mu.Unlock()
		if !ok {
			continue
		}
		f.lastActivity.Store(time.Now().Unix())
		atomic.AddUint64(&appRxBytes, uint64(len(d)-wtUDPFlowHeader))
		_, _ = m.entryConn.WriteToUDP(d[wtUDPFlowHeader:], f.clientAddr)
	}
}

func (m *wtUDPEntryManager) handleClientPacket(addr *net.UDPAddr, payload []byte) {
	if len(payload) == 0 || len(payload) > wtUDPMaxPayload {
		return
	}
	f := m.flowFor(addr)
	sess := m.session()
	if sess == nil {
		return
	}
	frame := make([]byte, wtUDPFlowHeader+len(payload))
	binary.BigEndian.PutUint32(frame[:wtUDPFlowHeader], f.id)
	copy(frame[wtUDPFlowHeader:], payload)
	_, _ = m.limiter.Write(payload)
	_ = sess.SendDatagram(frame)
}

func startWebTransportUDPEntryForwarder(peer ServerPeer, tc TunnelConfig, targetPort string) net.PacketConn {
	portNum, err := strconv.Atoi(strings.TrimSpace(targetPort))
	if err != nil || portNum < 1 || portNum > 65535 {
		return nil
	}
	entryConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: portNum})
	if err != nil {
		return nil
	}
	configureUDPSocketBuffers(entryConn)

	muxKey := fmt.Sprintf("%s|%d", peer.ID, portNum)
	mgr := newWTUDPEntryManager(peer, tc, strconv.Itoa(portNum), entryConn)
	wtMu.Lock()
	old := wtEntryUDPMuxes[muxKey]
	wtEntryUDPMuxes[muxKey] = mgr
	wtMu.Unlock()
	if old != nil {
		old.closeAll()
	}

	go func() {
		defer mgr.closeAll()
		buf := make([]byte, 2048)
		for {
			n, addr, err := entryConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n > 0 {
				pkt := make([]byte, n)
				copy(pkt, buf[:n])
				mgr.handleClientPacket(addr, pkt)
			}
		}
	}()
	return entryConn
}
