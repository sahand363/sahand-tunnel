package main

// Method 07 — Trojan (TLS + fallback). EXPERIMENTAL.
//
// Wire format (trojan-gfw protocol, https://trojan-gfw.github.io/trojan/protocol):
//
//	TLS 1.3 (client: uTLS Chrome ClientHello, ALPN h2,http/1.1 offered;
//	         server: carrier cert, SHA-256 pinned by the client, selects http/1.1)
//	+-----------------------+---------+----------------+---------+----------+
//	| hex(SHA224(password)) |  CRLF   | Trojan Request |  CRLF   | Payload  |
//	|          56           | X'0D0A' |    Variable    | X'0D0A' | Variable |
//	+-----------------------+---------+----------------+---------+----------+
//	Trojan Request = CMD(1) ATYP(1) DST.ADDR(var) DST.PORT(2, BE)
//	CMD 0x01 CONNECT; ATYP 0x01 IPv4 | 0x03 domain (len-prefixed) | 0x04 IPv6
//
// The password is derived with HKDF from the pairing root key
// (derivePeerAuthKey via carrierPeerAuthKey), so nothing extra is exchanged.
//
// Trojan's hash is static and therefore replayable, so the first payload bytes
// of every connection carry a Sahand credential:
//
//	uint16 len (BE) | "<purpose> <token>"
//
// token = carrierSignToken(rootKey, "trojan", purpose) (timestamp window +
// single-use nonce), purpose = "probe" | "sync" | "forward:<port>". The
// Trojan request port must equal the authorised forward port; the server
// always dials 127.0.0.1 (DST.ADDR is parsed but not used as a target).
// One TLS connection carries one forwarded TCP connection (like Trojan); the
// server never sends anything before the target does, exactly as Trojan.
//
// Fallback: a connection whose first bytes are not a valid Trojan header (wrong
// hash, browser request, scanner garbage) is handed to `trojan_fallback`
// (host:port, plaintext HTTP, like trojan-gfw's remote_addr) when set, else to
// a built-in nginx-style web server (welcome page on "/", 404/405/400 pages).
// The decision is never taken on a partial hash: the server waits for the full
// 56 + 2 bytes (or a complete HTTP request head shorter than that, which can
// never be a Trojan prefix because a Trojan prefix of < 58 bytes is pure hex),
// or for the handshake timeout. A header with a valid hash but a bad, replayed
// or mis-scoped credential is closed silently.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
)

const (
	trojanMethodID  = 7
	trojanAuthLabel = "trojan"

	trojanHashLen       = 56 // hex(SHA224)
	trojanCmdConnect    = 0x01
	trojanATYPIPv4      = 0x01
	trojanATYPDomain    = 0x03
	trojanATYPIPv6      = 0x04
	trojanMaxAuthLen    = 1024
	trojanMaxProbeBody  = 256
	trojanMaxSyncBody   = 256 * 1024
	trojanHandshakeTO   = 10 * time.Second
	trojanCoalesceWait  = 50 * time.Millisecond // forward: wait this long for first client bytes to ride with the header
	trojanCoalesceMax   = 8 * 1024
	trojanFallbackReqTO = 15 * time.Second
	trojanFallbackMaxIn = 1 << 20 // total bytes the built-in web server reads per connection
	trojanFallbackMaxRq = 100
)

// ---------------------------------------------------------------------------
// Credentials and header
// ---------------------------------------------------------------------------

// trojanPasswordHashHex returns hex(SHA224(password)) as sent on the wire.
func trojanPasswordHashHex(peer ServerPeer) ([]byte, error) {
	key, err := carrierPeerAuthKey(peer)
	if err != nil {
		return nil, err
	}
	pw, err := hkdf.Key(sha256.New, key, nil, "sahand-trojan-password-v1", 32)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum224([]byte(hex.EncodeToString(pw)))
	out := make([]byte, trojanHashLen)
	hex.Encode(out, sum[:])
	return out, nil
}

// trojanBuildHeader builds hash CRLF request CRLF + the Sahand credential.
func trojanBuildHeader(hashHex []byte, port uint16, purpose, token string) []byte {
	auth := purpose + " " + token
	b := make([]byte, 0, trojanHashLen+2+10+2+2+len(auth))
	b = append(b, hashHex...)
	b = append(b, '\r', '\n')
	b = append(b, trojanCmdConnect, trojanATYPIPv4, 127, 0, 0, 1)
	b = binary.BigEndian.AppendUint16(b, port)
	b = append(b, '\r', '\n')
	b = binary.BigEndian.AppendUint16(b, uint16(len(auth)))
	b = append(b, auth...)
	return b
}

type trojanRequest struct {
	cmd     byte
	host    string
	port    uint16
	purpose string
	token   string
	hdrLen  int // bytes of buf consumed by hash..credential
}

const (
	trojanNeedMore  = iota
	trojanOK        // complete header, valid hash
	trojanNotTrojan // not a Trojan header for our password → fallback
	trojanBadAuth   // valid hash, unusable credential → close
)

// trojanParse inspects the bytes received so far. It never returns
// trojanNotTrojan on a prefix of the hash: with fewer than 58 bytes the only
// early verdict is a complete HTTP request head (it contains CR LF CR LF,
// which a Trojan prefix — pure hex — cannot).
func trojanParse(buf, wantHash []byte) (trojanRequest, int) {
	var req trojanRequest
	if len(buf) < trojanHashLen+2 {
		if bytes.Contains(buf, []byte("\r\n\r\n")) {
			return req, trojanNotTrojan
		}
		return req, trojanNeedMore
	}
	hashOK := subtle.ConstantTimeCompare(buf[:trojanHashLen], wantHash) == 1
	if !hashOK || buf[trojanHashLen] != '\r' || buf[trojanHashLen+1] != '\n' {
		return req, trojanNotTrojan
	}
	p := trojanHashLen + 2
	if len(buf) < p+2 {
		return req, trojanNeedMore
	}
	req.cmd = buf[p]
	atyp := buf[p+1]
	p += 2
	switch atyp {
	case trojanATYPIPv4:
		if len(buf) < p+4 {
			return req, trojanNeedMore
		}
		req.host = net.IP(buf[p : p+4]).String()
		p += 4
	case trojanATYPIPv6:
		if len(buf) < p+16 {
			return req, trojanNeedMore
		}
		req.host = net.IP(buf[p : p+16]).String()
		p += 16
	case trojanATYPDomain:
		if len(buf) < p+1 {
			return req, trojanNeedMore
		}
		n := int(buf[p])
		if n == 0 {
			return req, trojanNotTrojan
		}
		if len(buf) < p+1+n {
			return req, trojanNeedMore
		}
		req.host = string(buf[p+1 : p+1+n])
		p += 1 + n
	default:
		return req, trojanNotTrojan
	}
	if len(buf) < p+4 {
		return req, trojanNeedMore
	}
	req.port = binary.BigEndian.Uint16(buf[p : p+2])
	if buf[p+2] != '\r' || buf[p+3] != '\n' {
		return req, trojanNotTrojan
	}
	p += 4
	if req.cmd != trojanCmdConnect { // UDP ASSOCIATE (0x03) is not supported
		return req, trojanBadAuth
	}
	// Sahand credential (first payload bytes).
	if len(buf) < p+2 {
		return req, trojanNeedMore
	}
	n := int(binary.BigEndian.Uint16(buf[p : p+2]))
	if n == 0 || n > trojanMaxAuthLen {
		return req, trojanBadAuth
	}
	if len(buf) < p+2+n {
		return req, trojanNeedMore
	}
	purpose, token, ok := strings.Cut(string(buf[p+2:p+2+n]), " ")
	if !ok || purpose == "" || token == "" {
		return req, trojanBadAuth
	}
	req.purpose, req.token = purpose, token
	req.hdrLen = p + 2 + n
	return req, trojanOK
}

// trojanFallbackAddr returns the configured fallback host:port, or "".
func trojanFallbackAddr(tc TunnelConfig) string {
	a := strings.TrimSpace(tc.TrojanFallback)
	if a == "" {
		return ""
	}
	host, port, err := net.SplitHostPort(a)
	if err != nil || host == "" {
		return ""
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return ""
	}
	return a
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

type trojanServer struct {
	peer   ServerPeer
	tc     TunnelConfig
	tlsCfg *tls.Config

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
}

// trojanConn replays already-read bytes before the TLS stream and keeps
// CloseWrite (TLS close_notify) for carrierPipe's half-close.
type trojanConn struct {
	*tls.Conn
	r io.Reader
}

func (c *trojanConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func startTrojanServerListener(boundPeer ServerPeer, tc TunnelConfig) (net.Listener, error) {
	ln, err := net.Listen("tcp", carrierListenAddr(tc))
	if err != nil {
		return nil, err
	}
	srv := &trojanServer{
		peer: boundPeer,
		tc:   tc,
		// trojan-gfw server default: ALPN http/1.1 only, so browsers that offer
		// h2 still speak HTTP/1.1 to the fallback.
		tlsCfg: carrierServerTLSConfig([]string{"http/1.1"}),
		conns:  make(map[net.Conn]struct{}),
	}
	go srv.serve(ln)
	return &carrierListener{Listener: ln, onClose: srv.closeAll}, nil
}

// startTrojanPeerListeners is the engine hook: the Trojan listener plus the
// entry ports (master side, Traffic Tunnel on).
func startTrojanPeerListeners(peer ServerPeer, tc TunnelConfig, bindEntries bool) []net.Listener {
	var out []net.Listener
	if ln, err := startTrojanServerListener(peer, tc); err == nil {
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

func (srv *trojanServer) serve(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go srv.handleConn(c)
	}
}

func (srv *trojanServer) closeAll() {
	srv.mu.Lock()
	srv.closed = true
	conns := srv.conns
	srv.conns = map[net.Conn]struct{}{}
	srv.mu.Unlock()
	for c := range conns {
		_ = c.Close()
	}
}

func (srv *trojanServer) track(c net.Conn) bool {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.closed {
		return false
	}
	srv.conns[c] = struct{}{}
	return true
}

func (srv *trojanServer) untrack(c net.Conn) {
	srv.mu.Lock()
	delete(srv.conns, c)
	srv.mu.Unlock()
}

func (srv *trojanServer) handleConn(raw net.Conn) {
	if !srv.track(raw) {
		_ = raw.Close()
		return
	}
	defer func() {
		srv.untrack(raw)
		_ = raw.Close()
	}()
	enableKeepAlive(raw)
	_ = raw.SetDeadline(time.Now().Add(trojanHandshakeTO))
	tconn := tls.Server(raw, srv.tlsCfg)
	if err := tconn.Handshake(); err != nil {
		return
	}
	defer tconn.Close()

	want, err := trojanPasswordHashHex(srv.peer)
	if err != nil {
		want = nil // no credentials: everything goes to the fallback
	}

	buf := make([]byte, 0, 2048)
	tmp := make([]byte, 2048)
	var req trojanRequest
	state := trojanNeedMore
	for state == trojanNeedMore {
		n, rerr := tconn.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if want == nil {
			if len(buf) >= trojanHashLen+2 || bytes.Contains(buf, []byte("\r\n\r\n")) {
				state = trojanNotTrojan
				break
			}
		} else {
			req, state = trojanParse(buf, want)
		}
		if state != trojanNeedMore {
			break
		}
		if rerr != nil {
			var ne net.Error
			if len(buf) > 0 && errors.As(rerr, &ne) && ne.Timeout() && trojanFallbackAddr(srv.tc) != "" {
				// Undecided at the timeout: let the real web server answer.
				srv.proxyFallback(tconn, raw, buf)
			}
			return
		}
	}

	switch state {
	case trojanNotTrojan:
		srv.serveFallback(tconn, raw, buf)
		return
	case trojanBadAuth:
		return
	}

	key, kerr := carrierPeerAuthKey(srv.peer)
	if kerr != nil || carrierVerifyToken(key, trojanAuthLabel, req.purpose, req.token) != nil {
		return
	}
	rest := append([]byte{}, buf[req.hdrLen:]...)
	conn := &trojanConn{Conn: tconn, r: io.MultiReader(bytes.NewReader(rest), tconn)}
	remoteHost, _, _ := net.SplitHostPort(raw.RemoteAddr().String())

	switch {
	case req.purpose == "probe":
		_ = raw.SetDeadline(time.Now().Add(trojanHandshakeTO))
		ping, err := io.ReadAll(io.LimitReader(conn, trojanMaxProbeBody))
		if err != nil {
			return
		}
		if _, err := conn.Write(ping); err != nil {
			return
		}
		_ = conn.CloseWrite()
		markPeerConnectedInbound(srv.peer.ID, remoteHost, srv.tc.ID, srv.tc.ListenPort, 1)

	case req.purpose == "sync":
		_ = raw.SetDeadline(time.Now().Add(trojanHandshakeTO))
		body, err := io.ReadAll(io.LimitReader(conn, trojanMaxSyncBody))
		if err != nil {
			return
		}
		var pkt SyncPacket
		if json.Unmarshal(body, &pkt) != nil {
			return
		}
		resp, err := carrierHandleSync(srv.peer, remoteHost, pkt)
		if err != nil {
			return // forged peer identity: closed without a response
		}
		out, err := json.Marshal(resp)
		if err != nil {
			return
		}
		if _, err := conn.Write(out); err != nil {
			return
		}
		_ = conn.CloseWrite()

	case strings.HasPrefix(req.purpose, "forward:"):
		if !srv.tc.Enabled {
			return
		}
		port, err := carrierAuthorizeTarget(srv.tc, strings.TrimPrefix(req.purpose, "forward:"))
		if err != nil || port != strconv.Itoa(int(req.port)) {
			return
		}
		target, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), 5*time.Second)
		if err != nil {
			return
		}
		enableKeepAlive(target)
		_ = raw.SetDeadline(time.Time{})
		carrierPipe(conn, target, srv.tc.SpeedLimitMBps)
	}
}

// serveFallback hands a non-Trojan connection to trojan_fallback when it is
// set and reachable, else to the built-in nginx-style web server.
func (srv *trojanServer) serveFallback(tconn *tls.Conn, raw net.Conn, buf []byte) {
	if srv.proxyFallback(tconn, raw, buf) {
		return
	}
	trojanServeBuiltinWeb(tconn, raw, buf)
}

// proxyFallback relays the decrypted stream (including the bytes already read)
// to trojan_fallback, like trojan-gfw's remote_addr. Returns false when no
// fallback is configured or it cannot be dialled.
func (srv *trojanServer) proxyFallback(tconn *tls.Conn, raw net.Conn, buf []byte) bool {
	addr := trojanFallbackAddr(srv.tc)
	if addr == "" {
		return false
	}
	up, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return false
	}
	defer up.Close()
	_ = raw.SetDeadline(time.Time{})
	if len(buf) > 0 {
		if _, err := up.Write(buf); err != nil {
			return true
		}
	}
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(up, tconn)
		carrierCloseWrite(up)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(tconn, up)
		_ = tconn.CloseWrite()
		done <- struct{}{}
	}()
	<-done
	<-done
	return true
}

const trojanNginxWelcome = `<!DOCTYPE html>
<html>
<head>
<title>Welcome to nginx!</title>
<style>
html { color-scheme: light dark; }
body { width: 35em; margin: 0 auto;
font-family: Tahoma, Verdana, Arial, sans-serif; }
</style>
</head>
<body>
<h1>Welcome to nginx!</h1>
<p>If you see this page, the nginx web server is successfully installed and
working. Further configuration is required.</p>

<p>For online documentation and support please refer to
<a href="http://nginx.org/">nginx.org</a>.<br/>
Commercial support is available at
<a href="http://nginx.com/">nginx.com</a>.</p>

<p><em>Thank you for using nginx.</em></p>
</body>
</html>
`

// Fixed per process so repeated requests see a stable static file.
var trojanWelcomeModified = time.Now().UTC().Add(-37 * 24 * time.Hour).Truncate(time.Second)

func trojanNginxErrorPage(status string) string {
	return "<html>\r\n<head><title>" + status + "</title></head>\r\n<body>\r\n<center><h1>" + status +
		"</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"
}

func trojanWriteResponse(w io.Writer, status string, extra []string, body string, head, keepAlive bool) error {
	var sb strings.Builder
	sb.WriteString("HTTP/1.1 " + status + "\r\n")
	sb.WriteString("Server: nginx\r\n")
	sb.WriteString("Date: " + time.Now().UTC().Format(http.TimeFormat) + "\r\n")
	sb.WriteString("Content-Type: text/html\r\n")
	sb.WriteString("Content-Length: " + strconv.Itoa(len(body)) + "\r\n")
	for _, h := range extra {
		sb.WriteString(h + "\r\n")
	}
	if keepAlive {
		sb.WriteString("Connection: keep-alive\r\n")
	} else {
		sb.WriteString("Connection: close\r\n")
	}
	sb.WriteString("\r\n")
	if !head {
		sb.WriteString(body)
	}
	_, err := io.WriteString(w, sb.String())
	return err
}

// trojanServeBuiltinWeb answers like a stock nginx: the welcome page on "/"
// (GET/HEAD), 404 elsewhere, 405 for other methods, 400 for non-HTTP input.
// HTTP/1.1 keep-alive is honoured; a read timeout closes silently (nginx's
// client_header_timeout behaviour).
func trojanServeBuiltinWeb(tconn *tls.Conn, raw net.Conn, buf []byte) {
	in := &io.LimitedReader{R: io.MultiReader(bytes.NewReader(buf), tconn), N: trojanFallbackMaxIn}
	br := bufio.NewReaderSize(in, 8*1024)
	etag := `"` + strconv.FormatInt(trojanWelcomeModified.Unix(), 16) + "-" + strconv.FormatInt(int64(len(trojanNginxWelcome)), 16) + `"`
	for i := 0; i < trojanFallbackMaxRq; i++ {
		_ = raw.SetDeadline(time.Now().Add(trojanFallbackReqTO))
		req, err := http.ReadRequest(br)
		if err != nil {
			var ne net.Error
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || (errors.As(err, &ne) && ne.Timeout()) {
				return
			}
			_ = trojanWriteResponse(tconn, "400 Bad Request", nil, trojanNginxErrorPage("400 Bad Request"), false, false)
			return
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(req.Body, trojanFallbackMaxIn))
		_ = req.Body.Close()
		keep := req.ProtoAtLeast(1, 1) && !req.Close
		head := req.Method == http.MethodHead
		switch {
		case req.Method != http.MethodGet && req.Method != http.MethodHead:
			err = trojanWriteResponse(tconn, "405 Not Allowed", nil, trojanNginxErrorPage("405 Not Allowed"), false, keep)
		case req.URL.Path == "/" || req.URL.Path == "/index.html":
			err = trojanWriteResponse(tconn, "200 OK", []string{
				"Last-Modified: " + trojanWelcomeModified.Format(http.TimeFormat),
				"ETag: " + etag,
				"Accept-Ranges: bytes",
			}, trojanNginxWelcome, head, keep)
		default:
			err = trojanWriteResponse(tconn, "404 Not Found", nil, trojanNginxErrorPage("404 Not Found"), head, keep)
		}
		if err != nil || !keep {
			return
		}
	}
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

func trojanClientTLSConfig(p ServerPeer, tc TunnelConfig) *utls.Config {
	pin := peerPin(p, tc)
	return &utls.Config{
		ServerName:         carrierSNI(tc),
		InsecureSkipVerify: true, // self-signed carrier cert; pin enforced below
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return verifyCertPin(rawCerts, pin)
		},
	}
}

// trojanDialTLS opens the pinned uTLS (Chrome) connection and requires TLS 1.3.
func trojanDialTLS(ctx context.Context, p ServerPeer, tc TunnelConfig) (*utls.UConn, error) {
	remote := net.JoinHostPort(strings.TrimSpace(p.IP), strconv.Itoa(tc.ListenPort))
	d := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 20 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", remote)
	if err != nil {
		return nil, err
	}
	enableKeepAlive(raw)
	deadline := time.Now().Add(trojanHandshakeTO)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = raw.SetDeadline(deadline)
	u := utls.UClient(raw, trojanClientTLSConfig(p, tc), utls.HelloChrome_Auto)
	if err := u.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	if u.ConnectionState().Version != utls.VersionTLS13 {
		_ = u.Close()
		return nil, errors.New("tls: trojan requires TLS 1.3")
	}
	return u, nil
}

// trojanOpen dials, and writes the Trojan header + credential (+ first data)
// in one TLS write. The deadline set during the handshake is cleared.
func trojanOpen(ctx context.Context, p ServerPeer, tc TunnelConfig, purpose string, port uint16, first []byte) (*utls.UConn, error) {
	hash, err := trojanPasswordHashHex(p)
	if err != nil {
		return nil, err
	}
	key, err := carrierPeerAuthKey(p)
	if err != nil {
		return nil, err
	}
	token, err := carrierSignToken(key, trojanAuthLabel, purpose)
	if err != nil {
		return nil, err
	}
	u, err := trojanDialTLS(ctx, p, tc)
	if err != nil {
		return nil, err
	}
	hdr := append(trojanBuildHeader(hash, port, purpose, token), first...)
	if _, err := u.Write(hdr); err != nil {
		_ = u.Close()
		return nil, err
	}
	_ = u.NetConn().SetDeadline(time.Time{})
	return u, nil
}

// trojanOneShot runs one probe/sync request: header+body, half-close, read reply.
func trojanOneShot(p ServerPeer, tc TunnelConfig, purpose string, body []byte, limit int64, timeout time.Duration) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	u, err := trojanOpen(ctx, p, tc, purpose, uint16(tc.ListenPort), body)
	if err != nil {
		return nil, err
	}
	defer u.Close()
	_ = u.NetConn().SetDeadline(time.Now().Add(timeout))
	if err := u.CloseWrite(); err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(u, limit))
}

func probeTrojan(p ServerPeer, tc TunnelConfig, _ string) MethodResult {
	start := time.Now()
	err := func() error {
		ping := []byte(strconv.FormatInt(time.Now().UnixNano(), 10))
		pong, err := trojanOneShot(p, tc, "probe", ping, trojanMaxProbeBody, 5*time.Second)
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

func pushTrojanParitySync(p ServerPeer, tc TunnelConfig, latencyMS int64) bool {
	raw, err := json.Marshal(carrierBuildSyncPacket(p, tc, latencyMS))
	if err != nil {
		return false
	}
	out, err := trojanOneShot(p, tc, "sync", raw, trojanMaxSyncBody, 6*time.Second)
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

// forwardTrojanTraffic opens one Trojan connection per forwarded TCP
// connection. The first client bytes (if any arrive within
// trojanCoalesceWait) ride in the same TLS record as the header, as Trojan
// clients do, so the first record is not a fixed-size header.
func forwardTrojanTraffic(client net.Conn, p ServerPeer, tc TunnelConfig, targetPort string) {
	defer client.Close()
	targetPort = strings.TrimSpace(targetPort)
	portNum, err := strconv.Atoi(targetPort)
	if err != nil || portNum < 1 || portNum > 65535 {
		return
	}
	var first []byte
	_ = client.SetReadDeadline(time.Now().Add(trojanCoalesceWait))
	tmp := make([]byte, trojanCoalesceMax)
	n, rerr := client.Read(tmp)
	_ = client.SetReadDeadline(time.Time{})
	first = tmp[:n]
	if rerr != nil {
		var ne net.Error
		if !(errors.As(rerr, &ne) && ne.Timeout()) && !errors.Is(rerr, io.EOF) {
			return
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), trojanHandshakeTO)
	u, err := trojanOpen(ctx, p, tc, "forward:"+targetPort, uint16(portNum), first)
	cancel()
	if err != nil {
		return
	}
	carrierPipe(u, client, tc.SpeedLimitMBps)
}
