package main

// Method 03 — HTTP/2.
//
// Real HTTP/2 via golang.org/x/net/http2 (HPACK, SETTINGS, WINDOW_UPDATE flow
// control, PING keepalive) over TLS on the method's own port. One forwarded TCP
// connection = one full-duplex POST stream: the request body (client io.Pipe)
// carries upstream bytes, the streamed response body carries downstream bytes.
// Peers authenticate per request with an HMAC bearer token derived from the
// pairing secret; the server only dials ports in ForwardPorts.

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"
)

const (
	h2StreamPath      = "/api/v1/stream"
	h2AuthLabel       = "h2-tun"
	h2RouteHeader     = "X-Target"
	h2RouteProbe      = "probe"
	h2RouteSync       = "sync"
	h2RouteTCP        = "tcp:"
	h2MaxSyncBody     = 256 * 1024
	h2MaxProbeBody    = 256
	h2MaxStreams      = 250
	h2DefaultHearbeat = 30 * time.Second
)

func h2Heartbeat(tc TunnelConfig) time.Duration {
	if tc.HeartbeatSec >= 5 {
		return time.Duration(tc.HeartbeatSec) * time.Second
	}
	return h2DefaultHearbeat
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

type h2TunHandler struct {
	peer ServerPeer
	tc   TunnelConfig
}

func startHTTP2ServerListener(boundPeer ServerPeer, tc TunnelConfig) (net.Listener, error) {
	ln, err := net.Listen("tcp", carrierListenAddr(tc))
	if err != nil {
		return nil, err
	}
	srv := &http.Server{
		Handler:           &h2TunHandler{peer: boundPeer, tc: tc},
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
		return nil, err
	}
	go func() { _ = srv.Serve(tls.NewListener(ln, srv.TLSConfig)) }()
	return &carrierListener{Listener: ln, onClose: func() { _ = srv.Close() }}, nil
}

func h2NotFound(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html")
	w.WriteHeader(http.StatusNotFound)
	_, _ = io.WriteString(w, "<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center></body></html>\n")
}

func (h *h2TunHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Server", "nginx")
	if r.ProtoMajor != 2 || r.Method != http.MethodPost || r.URL.Path != h2StreamPath {
		h2NotFound(w)
		return
	}
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(authz, "Bearer ") {
		h2NotFound(w)
		return
	}
	route := strings.TrimSpace(r.Header.Get(h2RouteHeader))
	key, err := carrierPeerAuthKey(h.peer)
	if err != nil || route == "" || carrierVerifyToken(key, h2AuthLabel, route, strings.TrimPrefix(authz, "Bearer ")) != nil {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	remoteHost, _, _ := net.SplitHostPort(r.RemoteAddr)
	w.Header().Set("Cache-Control", "no-store")

	switch {
	case route == h2RouteProbe:
		ping, err := io.ReadAll(io.LimitReader(r.Body, h2MaxProbeBody))
		if err != nil {
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(ping)
		markPeerConnectedInbound(h.peer.ID, remoteHost, h.tc.ID, h.tc.ListenPort, 1)

	case route == h2RouteSync:
		raw, err := io.ReadAll(io.LimitReader(r.Body, h2MaxSyncBody))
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

	case strings.HasPrefix(route, h2RouteTCP):
		if !h.tc.Enabled {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		port, err := carrierAuthorizeTarget(h.tc, strings.TrimPrefix(route, h2RouteTCP))
		if err != nil {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		target, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), 5*time.Second)
		if err != nil {
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
			return
		}
		enableKeepAlive(target)
		h.serveStream(w, r, target)

	default:
		http.Error(w, "Bad Request", http.StatusBadRequest)
	}
}

// h2ServerStream adapts a full-duplex handler (request body in, response body
// out) to carrierStream. HTTP/2 can only end the response by returning from the
// handler, so a downstream half-close ends the whole exchange.
type h2ServerStream struct {
	body     io.ReadCloser
	w        http.ResponseWriter
	rc       *http.ResponseController
	mu       sync.Mutex
	fin      bool
	finCh    chan struct{}
	finOnce  sync.Once
	closeOne sync.Once
}

func (s *h2ServerStream) Read(p []byte) (int, error) { return s.body.Read(p) }

func (s *h2ServerStream) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fin {
		return 0, io.ErrClosedPipe
	}
	n, err := s.w.Write(p)
	if err == nil {
		err = s.rc.Flush()
	}
	return n, err
}

func (s *h2ServerStream) signalFin() {
	s.mu.Lock()
	s.fin = true
	s.mu.Unlock()
	s.finOnce.Do(func() { close(s.finCh) })
}

func (s *h2ServerStream) CloseWrite() error {
	s.signalFin()
	return nil
}

func (s *h2ServerStream) Close() error {
	s.closeOne.Do(func() {
		_ = s.rc.SetWriteDeadline(time.Now()) // unblock a Write stuck on flow control
		_ = s.body.Close()
	})
	s.signalFin()
	return nil
}

func (h *h2TunHandler) serveStream(w http.ResponseWriter, r *http.Request, target net.Conn) {
	rc := http.NewResponseController(w)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	if err := rc.Flush(); err != nil {
		_ = target.Close()
		return
	}
	s := &h2ServerStream{body: r.Body, w: w, rc: rc, finCh: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		carrierPipe(s, target, h.tc.SpeedLimitMBps)
		close(done)
	}()
	select {
	case <-done:
	case <-s.finCh:
		// Downstream finished (or aborted): stop reading the body so the pipe
		// can wind down, and only return once nothing touches w/r any more.
		_ = s.body.Close()
		<-done
	}
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

var (
	h2ClientTransportsMu sync.Mutex
	h2ClientTransports   = make(map[string]*http2.Transport)
)

func h2NewTransport(p ServerPeer, tc TunnelConfig) *http2.Transport {
	remote := net.JoinHostPort(strings.TrimSpace(p.IP), strconv.Itoa(tc.ListenPort))
	tlsCfg := carrierClientTLSConfig(p, tc, []string{"h2"})
	return &http2.Transport{
		TLSClientConfig: tlsCfg,
		DialTLSContext: func(ctx context.Context, network, _ string, cfg *tls.Config) (net.Conn, error) {
			d := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 20 * time.Second}
			raw, err := d.DialContext(ctx, network, remote)
			if err != nil {
				return nil, err
			}
			enableKeepAlive(raw)
			tc := tls.Client(raw, cfg)
			if err := tc.HandshakeContext(ctx); err != nil {
				_ = raw.Close()
				return nil, err
			}
			if tc.ConnectionState().NegotiatedProtocol != http2.NextProtoTLS {
				_ = tc.Close()
				return nil, errors.New("tls: peer did not negotiate h2")
			}
			return tc, nil
		},
		ReadIdleTimeout: h2Heartbeat(tc),
		PingTimeout:     15 * time.Second,
		IdleConnTimeout: 120 * time.Second,
	}
}

func h2SharedTransport(p ServerPeer, tc TunnelConfig) *http2.Transport {
	key := strings.Join([]string{p.ID, strings.TrimSpace(p.IP), strconv.Itoa(tc.ListenPort), carrierSNI(tc), peerPin(p, tc)}, "|")
	h2ClientTransportsMu.Lock()
	defer h2ClientTransportsMu.Unlock()
	if tr, ok := h2ClientTransports[key]; ok {
		return tr
	}
	tr := h2NewTransport(p, tc)
	h2ClientTransports[key] = tr
	return tr
}

func h2NewRequest(ctx context.Context, p ServerPeer, tc TunnelConfig, route string, body io.Reader) (*http.Request, error) {
	key, err := carrierPeerAuthKey(p)
	if err != nil {
		return nil, err
	}
	tok, err := carrierSignToken(key, h2AuthLabel, route)
	if err != nil {
		return nil, err
	}
	url := "https://" + net.JoinHostPort(carrierSNI(tc), strconv.Itoa(tc.ListenPort)) + h2StreamPath
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, body)
	if err != nil {
		return nil, err
	}
	req.Host = carrierSNI(tc)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set(h2RouteHeader, route)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	return req, nil
}

func h2StatusError(resp *http.Response) error {
	return errors.New("http2 stream rejected: " + resp.Status)
}

func probeHTTP2(p ServerPeer, tc TunnelConfig, _ string) MethodResult {
	start := time.Now()
	err := func() error {
		tr := h2NewTransport(p, tc)
		defer tr.CloseIdleConnections()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		ping := []byte(strconv.FormatInt(time.Now().UnixNano(), 10))
		req, err := h2NewRequest(ctx, p, tc, h2RouteProbe, bytes.NewReader(ping))
		if err != nil {
			return err
		}
		resp, err := tr.RoundTrip(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return h2StatusError(resp)
		}
		pong, err := io.ReadAll(io.LimitReader(resp.Body, h2MaxProbeBody))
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

func pushHTTP2ParitySync(p ServerPeer, tc TunnelConfig, latencyMS int64) bool {
	raw, err := json.Marshal(carrierBuildSyncPacket(p, tc, latencyMS))
	if err != nil {
		return false
	}
	tr := h2NewTransport(p, tc)
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	req, err := h2NewRequest(ctx, p, tc, h2RouteSync, bytes.NewReader(raw))
	if err != nil {
		return false
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	var sr SyncResponse
	if json.NewDecoder(io.LimitReader(resp.Body, h2MaxSyncBody)).Decode(&sr) != nil || !sr.OK {
		return false
	}
	applySyncResponseToPeer(p.ID, sr)
	return true
}

type h2ClientStream struct {
	pw     *io.PipeWriter
	body   io.ReadCloser
	cancel context.CancelFunc
	once   sync.Once
}

func (s *h2ClientStream) Read(p []byte) (int, error)  { return s.body.Read(p) }
func (s *h2ClientStream) Write(p []byte) (int, error) { return s.pw.Write(p) }
func (s *h2ClientStream) CloseWrite() error           { return s.pw.Close() }
func (s *h2ClientStream) Close() error {
	s.once.Do(func() {
		s.cancel()
		_ = s.pw.CloseWithError(net.ErrClosed)
		_ = s.body.Close()
	})
	return nil
}

// dialHTTP2Stream opens an authenticated full-duplex stream to targetPort.
func dialHTTP2Stream(tr *http2.Transport, p ServerPeer, tc TunnelConfig, targetPort string) (*h2ClientStream, error) {
	return h2OpenStream(tr, func(ctx context.Context, body io.Reader) (*http.Request, error) {
		return h2NewRequest(ctx, p, tc, h2RouteTCP+targetPort, body)
	})
}

// h2OpenStream runs one full-duplex POST built by newReq (also used by the
// method 19 TCP fallback, which has its own path and auth label).
func h2OpenStream(tr *http2.Transport, newReq func(ctx context.Context, body io.Reader) (*http.Request, error)) (*h2ClientStream, error) {
	ctx, cancel := context.WithCancel(context.Background())
	pr, pw := io.Pipe()
	req, err := newReq(ctx, pr)
	if err != nil {
		cancel()
		return nil, err
	}
	req.ContentLength = -1

	type rtResult struct {
		resp *http.Response
		err  error
	}
	ch := make(chan rtResult, 1)
	go func() {
		resp, err := tr.RoundTrip(req)
		ch <- rtResult{resp, err}
	}()
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	var res rtResult
	select {
	case res = <-ch:
	case <-timer.C:
		cancel()
		_ = pw.CloseWithError(net.ErrClosed)
		res = <-ch
		if res.err == nil {
			res.resp.Body.Close()
			res.err = errors.New("http2 stream open timeout")
		}
	}
	if res.err != nil {
		cancel()
		_ = pw.CloseWithError(net.ErrClosed)
		return nil, res.err
	}
	if res.resp.StatusCode != http.StatusOK {
		res.resp.Body.Close()
		cancel()
		_ = pw.CloseWithError(net.ErrClosed)
		return nil, h2StatusError(res.resp)
	}
	return &h2ClientStream{pw: pw, body: res.resp.Body, cancel: cancel}, nil
}

func forwardHTTP2Traffic(client net.Conn, p ServerPeer, tc TunnelConfig, targetPort string) {
	defer client.Close()
	s, err := dialHTTP2Stream(h2SharedTransport(p, tc), p, tc, targetPort)
	if err != nil {
		return
	}
	carrierPipe(s, client, tc.SpeedLimitMBps)
}
