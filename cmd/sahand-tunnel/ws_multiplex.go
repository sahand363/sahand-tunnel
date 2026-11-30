package main

// Method 22 — WebSocket Multiplex.
//
// Carrier: TLS (pinned self-signed carrier cert) + an RFC 6455 WebSocket
// upgrade authenticated with an HMAC of the Sec-WebSocket-Key (pairing key).
// After the upgrade the WebSocket is used as a byte pipe (binary messages,
// client frames masked per RFC 6455 §5.3) carrying an smux v2 session with
// per-stream flow control (see mux_smux.go). Keepalive is smux's own; peer
// WebSocket pings are answered with pongs and a close frame ends the session.

import (
	"bufio"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// RFC 6455 Opcodes
	wsOpcodeContinuation byte = 0x00
	wsOpcodeBinary       byte = 0x02
	wsOpcodeClose        byte = 0x08
	wsOpcodePing         byte = 0x09
	wsOpcodePong         byte = 0x0A

	wsMuxLabel        = "ws-mux"
	wsMuxMaxFrameSize = 32 * 1024
)

func computeWSAcceptKey(secKey string) string {
	h := sha1.New()
	_, _ = h.Write([]byte(strings.TrimSpace(secKey) + wsGUID))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func computeWSMuxHandshakeAuth(authKey []byte, secKey, peerID string) string {
	mac := hmac.New(sha256.New, authKey)
	_, _ = mac.Write([]byte("sahand-wsmux-v1:" + secKey + "|" + peerID))
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

// ============================================================================
// RFC 6455 BINARY WEBSOCKET FRAME CODEC (WITH SECTION 5.3 CLIENT MASKING)
// ============================================================================

func writeRFC6455Frame(w io.Writer, isClient bool, opcode byte, payload []byte) error {
	length := len(payload)
	if length > 65535 {
		return errors.New("websocket frame exceeds 64KB")
	}

	hdr := make([]byte, 0, 14)
	hdr = append(hdr, 0x80|opcode) // FIN = 1

	maskBit := byte(0x00)
	if isClient {
		maskBit = 0x80
	}

	if length <= 125 {
		hdr = append(hdr, maskBit|byte(length))
	} else {
		hdr = append(hdr, maskBit|126)
		var extLen [2]byte
		binary.BigEndian.PutUint16(extLen[:], uint16(length))
		hdr = append(hdr, extLen[:]...)
	}

	if isClient {
		var maskKey [4]byte
		_, _ = io.ReadFull(rand.Reader, maskKey[:])
		hdr = append(hdr, maskKey[:]...)
		masked := make([]byte, length)
		for i := 0; i < length; i++ {
			masked[i] = payload[i] ^ maskKey[i&3]
		}
		if _, err := w.Write(hdr); err != nil {
			return err
		}
		if length > 0 {
			_, err := w.Write(masked)
			return err
		}
		return nil
	}

	if _, err := w.Write(hdr); err != nil {
		return err
	}
	if length > 0 {
		_, err := w.Write(payload)
		return err
	}
	return nil
}

func readRFC6455Frame(r io.Reader) (byte, []byte, error) {
	var firstTwo [2]byte
	if _, err := io.ReadFull(r, firstTwo[:]); err != nil {
		return 0, nil, err
	}
	opcode := firstTwo[0] & 0x0F
	masked := (firstTwo[1] & 0x80) != 0
	length := int(firstTwo[1] & 0x7F)

	switch length {
	case 126:
		var ext16 [2]byte
		if _, err := io.ReadFull(r, ext16[:]); err != nil {
			return 0, nil, err
		}
		length = int(binary.BigEndian.Uint16(ext16[:]))
	case 127:
		var ext64 [8]byte
		if _, err := io.ReadFull(r, ext64[:]); err != nil {
			return 0, nil, err
		}
		u64 := binary.BigEndian.Uint64(ext64[:])
		if u64 > 256*1024 {
			return 0, nil, errors.New("websocket frame too large")
		}
		length = int(u64)
	}

	var maskKey [4]byte
	if masked {
		if _, err := io.ReadFull(r, maskKey[:]); err != nil {
			return 0, nil, err
		}
	}

	var payload []byte
	if length > 0 {
		payload = make([]byte, length)
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, nil, err
		}
		if masked {
			for i := 0; i < length; i++ {
				payload[i] ^= maskKey[i&3]
			}
		}
	}
	return opcode, payload, nil
}

// ============================================================================
// WEBSOCKET BYTE-PIPE ADAPTER (carries the smux session)
// ============================================================================

// wsMuxConn turns an upgraded WebSocket into an io.ReadWriteCloser: writes go
// out as binary messages, reads return binary/continuation payloads, pings are
// answered, a close frame (or carrier error) ends the stream with io.EOF.
type wsMuxConn struct {
	conn     net.Conn
	br       *bufio.Reader
	isClient bool

	wmu    sync.Mutex
	rmu    sync.Mutex
	rbuf   []byte
	closed sync.Once
}

func newWSMuxConn(conn net.Conn, br *bufio.Reader, isClient bool) *wsMuxConn {
	if br == nil {
		br = bufio.NewReader(conn)
	}
	return &wsMuxConn{conn: conn, br: br, isClient: isClient}
}

func (c *wsMuxConn) writeFrame(opcode byte, payload []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return writeRFC6455Frame(c.conn, c.isClient, opcode, payload)
}

func (c *wsMuxConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	for len(c.rbuf) == 0 {
		opcode, payload, err := readRFC6455Frame(c.br)
		if err != nil {
			return 0, err
		}
		switch opcode {
		case wsOpcodeBinary, wsOpcodeContinuation:
			c.rbuf = payload
		case wsOpcodePing:
			if len(payload) > 125 {
				payload = payload[:125]
			}
			_ = c.writeFrame(wsOpcodePong, payload)
		case wsOpcodePong:
		case wsOpcodeClose:
			_ = c.writeFrame(wsOpcodeClose, nil)
			return 0, io.EOF
		default:
			return 0, errors.New("websocket multiplex: unexpected opcode")
		}
	}
	n := copy(p, c.rbuf)
	c.rbuf = c.rbuf[n:]
	return n, nil
}

func (c *wsMuxConn) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > wsMuxMaxFrameSize {
			chunk = p[:wsMuxMaxFrameSize]
		}
		if err := c.writeFrame(wsOpcodeBinary, chunk); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (c *wsMuxConn) Close() error {
	var err error
	c.closed.Do(func() {
		_ = c.conn.SetWriteDeadline(time.Now().Add(time.Second))
		_ = c.writeFrame(wsOpcodeClose, nil)
		err = c.conn.Close()
	})
	return err
}

func (c *wsMuxConn) LocalAddr() net.Addr  { return c.conn.LocalAddr() }
func (c *wsMuxConn) RemoteAddr() net.Addr { return c.conn.RemoteAddr() }

// ============================================================================
// CLIENT CARRIER DIAL & SERVER LISTENER (:28022)
// ============================================================================

func stopWSMultiplexPeerResources(peerID string) {
	stopMuxPeerSessions(wsMuxLabel, peerID)
}

// dialWSMuxCarrier dials TLS, performs the authenticated WebSocket upgrade and
// returns the WebSocket as a byte pipe for smux.
func dialWSMuxCarrier(peer ServerPeer, tc TunnelConfig, timeout time.Duration) (io.ReadWriteCloser, error) {
	authKey, err := carrierPeerAuthKey(peer)
	if err != nil {
		return nil, err
	}

	targetAddr := net.JoinHostPort(strings.TrimSpace(peer.IP), strconv.Itoa(tc.ListenPort))
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 20 * time.Second}
	rawConn, err := dialer.Dial("tcp", targetAddr)
	if err != nil {
		return nil, err
	}
	enableKeepAlive(rawConn)
	_ = rawConn.SetDeadline(time.Now().Add(timeout + 2*time.Second))

	sni := strings.TrimSpace(tc.SNI)
	if sni == "" {
		sni = "www.speedtest.net"
	}
	pin := strings.TrimSpace(tc.CertPin)
	if pin == "" {
		pin = peer.RemoteCertPin
	}

	tlsCfg := &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
		NextProtos:         []string{"http/1.1"},
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return verifyCertPin(rawCerts, pin)
		},
	}

	tlsConn := tls.Client(rawConn, tlsCfg)
	if err := tlsConn.Handshake(); err != nil {
		_ = rawConn.Close()
		return nil, err
	}

	var keyBytes [16]byte
	_, _ = io.ReadFull(rand.Reader, keyBytes[:])
	secKey := base64.StdEncoding.EncodeToString(keyBytes[:])
	authSig := computeWSMuxHandshakeAuth(authKey, secKey, peer.ID)
	wsPath := normalizePollPath(tc.WSPath)

	req := fmt.Sprintf(
		"GET %s HTTP/1.1\r\n"+
			"Host: %s\r\n"+
			"Upgrade: websocket\r\n"+
			"Connection: Upgrade\r\n"+
			"Sec-WebSocket-Key: %s\r\n"+
			"Sec-WebSocket-Version: 13\r\n"+
			"X-WSMux-Peer: %s\r\n"+
			"X-WSMux-Auth: %s\r\n"+
			"X-Sahand-Time: %s\r\n\r\n",
		wsPath, sni, secKey, peer.ID, authSig, buildMasterTimeHeader(),
	)

	if _, err := tlsConn.Write([]byte(req)); err != nil {
		_ = tlsConn.Close()
		return nil, err
	}

	br := bufio.NewReader(tlsConn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "101") {
		_ = tlsConn.Close()
		return nil, errors.New("websocket multiplex upgrade rejected")
	}

	var acceptHdr string
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			_ = tlsConn.Close()
			return nil, err
		}
		if line == "\r\n" || line == "\n" {
			break
		}
		if strings.HasPrefix(strings.ToLower(line), "sec-websocket-accept:") {
			acceptHdr = strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
		}
	}
	if acceptHdr != computeWSAcceptKey(secKey) {
		_ = tlsConn.Close()
		return nil, errors.New("invalid sec-websocket-accept header")
	}
	_ = tlsConn.SetDeadline(time.Time{})

	return newWSMuxConn(tlsConn, br, true), nil
}

func startWSMultiplexServerListener(peer ServerPeer, tc TunnelConfig) (net.Listener, error) {
	listenAddr := net.JoinHostPort("0.0.0.0", strconv.Itoa(tc.ListenPort))
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{localCert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	}
	ln, err := tls.Listen("tcp", listenAddr, tlsCfg)
	if err != nil {
		return nil, err
	}
	srv := newMuxServer(peer, tc)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleIncomingWSMultiplexConn(conn, srv)
		}
	}()
	return &carrierListener{Listener: ln, onClose: srv.shutdown}, nil
}

func handleIncomingWSMultiplexConn(conn net.Conn, srv *muxServer) {
	_ = conn.SetDeadline(time.Now().Add(12 * time.Second))

	authKey, err := carrierPeerAuthKey(srv.peer)
	if err != nil {
		_ = conn.Close()
		return
	}

	br := bufio.NewReader(conn)
	firstLine, err := br.ReadString('\n')
	if err != nil || !strings.HasPrefix(firstLine, "GET ") {
		_ = conn.Close()
		return
	}

	var secKey, peerHdr, authHdr, timeHdr string
	for {
		line, err := br.ReadString('\n')
		if err != nil || line == "\r\n" || line == "\n" {
			break
		}
		low := strings.ToLower(line)
		switch {
		case strings.HasPrefix(low, "sec-websocket-key:"):
			secKey = strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
		case strings.HasPrefix(low, "x-wsmux-peer:"):
			peerHdr = strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
		case strings.HasPrefix(low, "x-wsmux-auth:"):
			authHdr = strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
		case strings.HasPrefix(low, "x-sahand-time:"):
			timeHdr = strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
		}
	}

	expectedAuth := computeWSMuxHandshakeAuth(authKey, secKey, srv.peer.ID)
	if secKey == "" || authHdr == "" || subtle.ConstantTimeCompare([]byte(peerHdr), []byte(srv.peer.ID)) != 1 ||
		subtle.ConstantTimeCompare([]byte(authHdr), []byte(expectedAuth)) != 1 {
		_, _ = conn.Write([]byte("HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n"))
		_ = conn.Close()
		return
	}
	if timeHdr != "" {
		applyMasterTimeHeader(timeHdr)
	}

	acceptKey := computeWSAcceptKey(secKey)
	resp := fmt.Sprintf(
		"HTTP/1.1 101 Switching Protocols\r\n"+
			"Upgrade: websocket\r\n"+
			"Connection: Upgrade\r\n"+
			"Sec-WebSocket-Accept: %s\r\n\r\n",
		acceptKey,
	)
	if _, err := conn.Write([]byte(resp)); err != nil {
		_ = conn.Close()
		return
	}
	_ = conn.SetDeadline(time.Time{})

	remoteHost, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
	srv.serve(newWSMuxConn(conn, br, false), remoteHost)
}

// ============================================================================
// ENGINE 1 & ENGINE 2 ENTRY POINTS FOR WEBSOCKET MULTIPLEX
// ============================================================================

func probeWSMultiplex(peer ServerPeer, tc TunnelConfig, _ string) MethodResult {
	return muxProbe(wsMuxLabel, dialWSMuxCarrier, peer, tc)
}

func pushWSMultiplexParitySync(peer ServerPeer, tc TunnelConfig, latencyMS int64) bool {
	return muxPushParitySync(wsMuxLabel, dialWSMuxCarrier, peer, tc, latencyMS)
}

func forwardWSMultiplexTraffic(client net.Conn, peer ServerPeer, tc TunnelConfig, targetPort string) {
	muxForwardTraffic(wsMuxLabel, dialWSMuxCarrier, client, peer, tc, targetPort)
}
