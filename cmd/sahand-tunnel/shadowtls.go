package main

// Method 05 — ShadowTLS v3 (EXPERIMENTAL).
//
// Wire protocol: ShadowTLS v3 as specified by ihciah/shadow-tls
// (docs/protocol-v3-en.md, MIT), implemented in-tree from the spec. The
// record-level parameters (session-id HMAC position, HMAC-SHA1 truncated to
// 4 bytes, XOR key SHA256(password||ServerRandom), the "C"/"S" data-stream
// HMACs with the 4-byte tag chained back in, and the ignore-HMAC for residual
// handshake records) were cross-checked against the wire behaviour of the
// existing implementations; no third-party code is included. The Go library
// github.com/sagernet/sing-shadowtls was not used: it is GPL-3.0 (this
// project is MIT) and pulls in the sagernet/sing framework and a uTLS fork.
//
// Server (the method's listen port):
//  1. reads the ClientHello record. Its 32-byte session_id must end in
//     HMAC-SHA1(password, ClientHello-without-record-header with those 4
//     bytes zeroed)[:4]. If not (probe, scanner, plain browser, wrong key),
//     the connection is relayed byte for byte to the handshake server
//     (`shadowtls_handshake`, default www.apple.com:443) — the client sees
//     the real site and its real certificate.
//  2. for an authenticated ClientHello the TLS handshake is still relayed to
//     the handshake server, but every ApplicationData record coming back is
//     XORed with SHA256(password||ServerRandom) and prefixed with a 4-byte
//     running HMAC (ServerRandom), proving to the client that this is our
//     server (a hijacker cannot produce these). The handshake server must
//     negotiate TLS 1.3 (strict mode); otherwise the connection stays a
//     plain relay.
//  3. the first client ApplicationData record whose 4-byte prefix matches
//     HMAC(ServerRandom||"C") switches the connection: the handshake server
//     is dropped and from then on both directions are TLS ApplicationData
//     records "hdr | HMAC4 | data" chained with HMAC(ServerRandom||"C") and
//     HMAC(ServerRandom||"S"). Any mismatch answers a TLS alert and closes.
//
// Client: uTLS (refraction-networking/utls) with the Chrome fingerprint; the
// session_id is signed after BuildHandshakeState. A read wrapper extracts
// ServerRandom, verifies/un-XORs the server's ApplicationData records and
// fails the handshake if they are not authenticated (wrong server, MITM).
// The certificate is not checked: the server proves itself with the HMAC.
//
// ShadowTLS v3 only authenticates the data stream; it does not encrypt it
// (upstream expects Shadowsocks inside). Sahand therefore runs a
// ChaCha20-Poly1305 framed stream on top (keys = HKDF(password,
// ServerRandom||ClientRandom), one key per direction, counter nonces, length
// and payload both sealed), then one smux session per connection. Every smux
// stream starts with the carrier header used by REALITY (reality.go):
//
//	uint16 len | purpose "\n" carrierSignToken(rootKey, "shadowtls-tun", purpose)
//
// purpose = "probe" | "sync" | "forward:<port>", answered by one status byte;
// forward targets are checked against ForwardPorts and sync packets must name
// the bound peer (carrierHandleSync).
//
// Password: HKDF-SHA256 of derivePeerAuthKey (the pairing-secret root key),
// so nothing extra is exchanged.

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
	"github.com/xtaci/smux"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/cryptobyte"
)

const (
	shadowtlsAuthLabel        = "shadowtls-tun"
	shadowtlsDefaultHandshake = "www.apple.com:443"
	shadowtlsDefaultSNI       = "www.apple.com"
	shadowtlsLegacySNI        = "www.speedtest.net" // default "sni" of the old 05 slot
	shadowtlsHandshakeTO      = 15 * time.Second
	shadowtlsDialTO           = 8 * time.Second

	stRecordHeader    = 5
	stRandomSize      = 32
	stSessionIDSize   = 32
	stHMACSize        = 4
	stRecordHMACHdr   = stRecordHeader + stHMACSize
	stMaxPlaintext    = 16384
	stMaxRecordBody   = stMaxPlaintext + 2048                     // TLS 1.3 ciphertext may exceed 16384
	stSessionIDLenIdx = stRecordHeader + 1 + 3 + 2 + stRandomSize // 43
	stHMACIndex       = stSessionIDLenIdx + 1 + stSessionIDSize - stHMACSize

	stTypeCCS       = 20
	stTypeAlert     = 21
	stTypeHandshake = 22
	stTypeAppData   = 23
	stClientHello   = 1
	stServerHello   = 2
	stExtSupVers    = 43

	// Inner AEAD framing: sealed uint16 length, then sealed payload. One frame
	// fits in one ShadowTLS record.
	stAEADMaxPayload = stMaxPlaintext - 64
)

// ---------------------------------------------------------------------------
// Configuration / keys
// ---------------------------------------------------------------------------

func shadowtlsHandshakeAddr(tc TunnelConfig) string {
	d := strings.TrimSpace(tc.ShadowTLSHandshake)
	if d == "" {
		return shadowtlsDefaultHandshake
	}
	if _, _, err := net.SplitHostPort(d); err != nil {
		return net.JoinHostPort(strings.Trim(d, "[]"), "443")
	}
	return d
}

// shadowtlsClientSNI is the SNI the client puts in its ClientHello: the
// tunnel's "sni" field, else the host of the handshake server.
func shadowtlsClientSNI(tc TunnelConfig) string {
	if s := strings.ToLower(strings.TrimSpace(tc.SNI)); s != "" {
		return s
	}
	host, _, err := net.SplitHostPort(shadowtlsHandshakeAddr(tc))
	if err != nil || host == "" || net.ParseIP(host) != nil {
		return shadowtlsDefaultSNI
	}
	return strings.ToLower(host)
}

// shadowtlsDerivePassword derives the ShadowTLS password from the peer root key.
func shadowtlsDerivePassword(rootKey []byte) ([]byte, error) {
	if len(rootKey) == 0 {
		return nil, errors.New("shadowtls: empty root key")
	}
	return hkdf.Key(sha256.New, rootKey, []byte("sahand-shadowtls-v3"), "password", 32)
}

func shadowtlsPeerPassword(peer ServerPeer) ([]byte, error) {
	root, err := carrierPeerAuthKey(peer)
	if err != nil {
		return nil, err
	}
	return shadowtlsDerivePassword(root)
}

// ---------------------------------------------------------------------------
// ShadowTLS v3 record helpers
// ---------------------------------------------------------------------------

func stReadRecord(r io.Reader) ([]byte, error) {
	var hdr [stRecordHeader]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[3:]))
	rec := make([]byte, stRecordHeader+n)
	copy(rec, hdr[:])
	if _, err := io.ReadFull(r, rec[stRecordHeader:]); err != nil {
		return nil, err
	}
	return rec, nil
}

// stReadClientHelloRecord reads the first record if its header looks like a
// TLS handshake record; otherwise it returns the bytes read so far and false.
func stReadClientHelloRecord(r io.Reader) ([]byte, bool) {
	hdr := make([]byte, stRecordHeader)
	n, err := io.ReadFull(r, hdr)
	if err != nil {
		return hdr[:n], false
	}
	length := int(binary.BigEndian.Uint16(hdr[3:]))
	if hdr[0] != stTypeHandshake || hdr[1] != 3 || length == 0 || length > stMaxPlaintext {
		return hdr, false
	}
	rec := make([]byte, stRecordHeader+length)
	copy(rec, hdr)
	m, err := io.ReadFull(r, rec[stRecordHeader:])
	if err != nil {
		return rec[:stRecordHeader+m], false
	}
	return rec, true
}

func stHMAC(password []byte, parts ...[]byte) hash.Hash {
	h := hmac.New(sha1.New, password)
	for _, p := range parts {
		h.Write(p)
	}
	return h
}

func stXORKey(password, serverRandom []byte) []byte {
	h := sha256.New()
	h.Write(password)
	h.Write(serverRandom)
	return h.Sum(nil)
}

func stXOR(data, key []byte) {
	for i := range data {
		data[i] ^= key[i%len(key)]
	}
}

// stSignClientHello fills the last 4 bytes of the 32-byte session id inside a
// raw ClientHello handshake message (no record header).
func stSignClientHello(password, hello []byte) error {
	const sidStart = 1 + 3 + 2 + stRandomSize + 1 // 39
	if len(hello) < sidStart+stSessionIDSize || hello[sidStart-1] != stSessionIDSize {
		return errors.New("shadowtls: unexpected ClientHello layout")
	}
	sid := hello[sidStart : sidStart+stSessionIDSize]
	if _, err := rand.Read(sid[:stSessionIDSize-stHMACSize]); err != nil {
		return err
	}
	clear(sid[stSessionIDSize-stHMACSize:])
	mac := stHMAC(password, hello).Sum(nil)
	copy(sid[stSessionIDSize-stHMACSize:], mac[:stHMACSize])
	return nil
}

// stVerifyClientHello checks the session-id HMAC of a ClientHello record.
func stVerifyClientHello(password, frame []byte) bool {
	const minLen = stRecordHeader + 1 + 3 + 2 + stRandomSize + 1 + stSessionIDSize
	if len(password) == 0 || len(frame) < minLen || frame[0] != stTypeHandshake ||
		frame[stRecordHeader] != stClientHello || frame[stSessionIDLenIdx] != stSessionIDSize {
		return false
	}
	h := stHMAC(password, frame[stRecordHeader:stHMACIndex], []byte{0, 0, 0, 0}, frame[stHMACIndex+stHMACSize:])
	return hmac.Equal(frame[stHMACIndex:stHMACIndex+stHMACSize], h.Sum(nil)[:stHMACSize])
}

// stClientRandom returns the 32-byte random of a ClientHello record.
func stClientRandom(frame []byte) []byte {
	const off = stRecordHeader + 4 + 2
	if len(frame) < off+stRandomSize {
		return nil
	}
	return append([]byte(nil), frame[off:off+stRandomSize]...)
}

// stParseServerHello extracts ServerRandom and whether TLS 1.3 was selected.
func stParseServerHello(frame []byte) (serverRandom []byte, tls13 bool) {
	var (
		input   = cryptobyte.String(frame)
		recType uint8
		record  cryptobyte.String
		msgType uint8
		msgLen  uint32
		sid     cryptobyte.String
		exts    cryptobyte.String
	)
	if !input.ReadUint8(&recType) || recType != stTypeHandshake || !input.Skip(2) ||
		!input.ReadUint16LengthPrefixed(&record) || !record.ReadUint8(&msgType) ||
		msgType != stServerHello || !record.ReadUint24(&msgLen) {
		return nil, false
	}
	msg := record[:min(len(record), int(msgLen))]
	serverRandom = make([]byte, stRandomSize)
	if !msg.Skip(2) || !msg.CopyBytes(serverRandom) {
		return nil, false
	}
	if !msg.ReadUint8LengthPrefixed(&sid) || !msg.Skip(3) || !msg.ReadUint16LengthPrefixed(&exts) {
		return serverRandom, false
	}
	for !exts.Empty() {
		var typ uint16
		var data cryptobyte.String
		if !exts.ReadUint16(&typ) || !exts.ReadUint16LengthPrefixed(&data) {
			return serverRandom, false
		}
		if typ == stExtSupVers {
			var v uint16
			return serverRandom, data.ReadUint16(&v) && data.Empty() && v == 0x0304
		}
	}
	return serverRandom, false
}

// stVerifyAppData checks "hdr | HMAC4 | data" against h; with update the data
// and the HMAC are chained into h (data-stream mode).
func stVerifyAppData(frame []byte, h hash.Hash, update bool) bool {
	if len(frame) < stRecordHMACHdr || frame[1] != 3 || frame[2] != 3 {
		return false
	}
	h.Write(frame[stRecordHMACHdr:])
	sum := h.Sum(nil)[:stHMACSize]
	if update {
		h.Write(sum)
	}
	return bytes.Equal(frame[stRecordHeader:stRecordHMACHdr], sum)
}

func stSendAlert(w io.Writer) {
	rec := make([]byte, 31)
	rec[0], rec[1], rec[2], rec[4] = stTypeAlert, 3, 3, byte(len(rec)-stRecordHeader)
	_, _ = rand.Read(rec[stRecordHeader:])
	_, _ = w.Write(rec)
}

// ---------------------------------------------------------------------------
// Data stream after the switch (both sides)
// ---------------------------------------------------------------------------

// stVerifiedConn frames writes as "hdr | HMAC4 | data" ApplicationData records
// and verifies incoming ones. ignore (client only) filters residual handshake
// server records (e.g. NewSessionTicket) until the first server data record.
type stVerifiedConn struct {
	net.Conn
	wmu    sync.Mutex
	add    hash.Hash
	verify hash.Hash
	ignore hash.Hash
	rbuf   []byte
}

func (c *stVerifiedConn) Read(p []byte) (int, error) {
	for len(c.rbuf) == 0 {
		rec, err := stReadRecord(c.Conn)
		if err != nil {
			return 0, err
		}
		if len(rec)-stRecordHeader > stMaxRecordBody {
			stSendAlert(c.Conn)
			return 0, errors.New("shadowtls: record too large")
		}
		switch rec[0] {
		case stTypeAlert:
			return 0, io.EOF
		case stTypeAppData:
			if c.ignore != nil {
				if stVerifyAppData(rec, c.ignore, false) {
					continue
				}
				c.ignore = nil
			}
			if !stVerifyAppData(rec, c.verify, true) {
				stSendAlert(c.Conn)
				return 0, errors.New("shadowtls: application data verification failed")
			}
			c.rbuf = rec[stRecordHMACHdr:]
		default:
			stSendAlert(c.Conn)
			return 0, errors.New("shadowtls: unexpected record type")
		}
	}
	n := copy(p, c.rbuf)
	c.rbuf = c.rbuf[n:]
	return n, nil
}

func (c *stVerifiedConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	written := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > stMaxPlaintext {
			chunk = chunk[:stMaxPlaintext]
		}
		rec := make([]byte, stRecordHMACHdr+len(chunk))
		rec[0], rec[1], rec[2] = stTypeAppData, 3, 3
		binary.BigEndian.PutUint16(rec[3:], uint16(stHMACSize+len(chunk)))
		c.add.Write(chunk)
		sum := c.add.Sum(nil)[:stHMACSize]
		c.add.Write(sum)
		copy(rec[stRecordHeader:], sum)
		copy(rec[stRecordHMACHdr:], chunk)
		if _, err := c.Conn.Write(rec); err != nil {
			return written, err
		}
		written += len(chunk)
		p = p[len(chunk):]
	}
	return written, nil
}

// stAEADConn is the confidentiality layer on top of stVerifiedConn.
type stAEADConn struct {
	net.Conn // *stVerifiedConn
	wmu      sync.Mutex
	wAEAD    cipher.AEAD
	rAEAD    cipher.AEAD
	wCtr     uint64
	rCtr     uint64
	rbuf     []byte
}

func stDeriveAEAD(password, serverRandom, clientRandom []byte, isClient bool) (w, r cipher.AEAD, err error) {
	salt := append(append([]byte(nil), serverRandom...), clientRandom...)
	c2s, err := hkdf.Key(sha256.New, password, salt, "sahand-shadowtls-v3 c2s", chacha20poly1305.KeySize)
	if err != nil {
		return nil, nil, err
	}
	s2c, err := hkdf.Key(sha256.New, password, salt, "sahand-shadowtls-v3 s2c", chacha20poly1305.KeySize)
	if err != nil {
		return nil, nil, err
	}
	a, err := chacha20poly1305.New(c2s)
	if err != nil {
		return nil, nil, err
	}
	b, err := chacha20poly1305.New(s2c)
	if err != nil {
		return nil, nil, err
	}
	if isClient {
		return a, b, nil
	}
	return b, a, nil
}

func stNonce(ctr uint64) []byte {
	n := make([]byte, chacha20poly1305.NonceSize)
	binary.LittleEndian.PutUint64(n, ctr)
	return n
}

func (c *stAEADConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	written := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > stAEADMaxPayload {
			chunk = chunk[:stAEADMaxPayload]
		}
		var lb [2]byte
		binary.BigEndian.PutUint16(lb[:], uint16(len(chunk)))
		out := make([]byte, 0, 2+16+len(chunk)+16)
		out = c.wAEAD.Seal(out, stNonce(c.wCtr), lb[:], nil)
		c.wCtr++
		out = c.wAEAD.Seal(out, stNonce(c.wCtr), chunk, nil)
		c.wCtr++
		if _, err := c.Conn.Write(out); err != nil {
			return written, err
		}
		written += len(chunk)
		p = p[len(chunk):]
	}
	return written, nil
}

func (c *stAEADConn) Read(p []byte) (int, error) {
	if len(c.rbuf) == 0 {
		hdr := make([]byte, 2+16)
		if _, err := io.ReadFull(c.Conn, hdr); err != nil {
			return 0, err
		}
		lb, err := c.rAEAD.Open(hdr[:0], stNonce(c.rCtr), hdr, nil)
		if err != nil {
			return 0, errors.New("shadowtls: inner frame authentication failed")
		}
		c.rCtr++
		n := int(binary.BigEndian.Uint16(lb))
		if n == 0 || n > stAEADMaxPayload {
			return 0, errors.New("shadowtls: bad inner frame length")
		}
		body := make([]byte, n+16)
		if _, err := io.ReadFull(c.Conn, body); err != nil {
			return 0, err
		}
		pt, err := c.rAEAD.Open(body[:0], stNonce(c.rCtr), body, nil)
		if err != nil {
			return 0, errors.New("shadowtls: inner frame authentication failed")
		}
		c.rCtr++
		c.rbuf = pt
	}
	n := copy(p, c.rbuf)
	c.rbuf = c.rbuf[n:]
	return n, nil
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

type shadowtlsServer struct {
	peer ServerPeer
	tc   TunnelConfig
	ln   net.Listener

	mu     sync.Mutex
	closed bool
	conns  map[net.Conn]struct{}
}

func startShadowTLSServerListener(boundPeer ServerPeer, tc TunnelConfig) (net.Listener, error) {
	ln, err := net.Listen("tcp", carrierListenAddr(tc))
	if err != nil {
		return nil, err
	}
	s := &shadowtlsServer{peer: boundPeer, tc: tc, ln: ln, conns: make(map[net.Conn]struct{})}
	go s.acceptLoop()
	return &carrierListener{Listener: ln, onClose: s.shutdown}, nil
}

func (s *shadowtlsServer) track(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.conns[c] = struct{}{}
	return true
}

func (s *shadowtlsServer) untrack(c net.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

func (s *shadowtlsServer) shutdown() {
	s.mu.Lock()
	s.closed = true
	conns := s.conns
	s.conns = make(map[net.Conn]struct{})
	s.mu.Unlock()
	for c := range conns {
		_ = c.Close()
	}
}

func (s *shadowtlsServer) acceptLoop() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handleConn(c)
	}
}

func (s *shadowtlsServer) dialHandshake() (net.Conn, error) {
	hs, err := (&net.Dialer{Timeout: shadowtlsDialTO, KeepAlive: 30 * time.Second}).Dial("tcp", shadowtlsHandshakeAddr(s.tc))
	if err != nil {
		return nil, err
	}
	enableKeepAlive(hs)
	return hs, nil
}

// stRelay copies c<->hs (prefix already sent to hs) until both sides finish.
func stRelay(c, hs net.Conn) {
	_ = c.SetDeadline(time.Time{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(hs, c)
		carrierCloseWrite(hs)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(c, hs)
		carrierCloseWrite(c)
	}()
	wg.Wait()
	_ = hs.Close()
	_ = c.Close()
}

// relayTo relays the connection (with the already-read first record) to the
// handshake server: what every unauthenticated client gets.
func (s *shadowtlsServer) relayTo(c net.Conn, first []byte) {
	hs, err := s.dialHandshake()
	if err != nil {
		_ = c.Close()
		return
	}
	if len(first) > 0 {
		if _, err := hs.Write(first); err != nil {
			_ = hs.Close()
			_ = c.Close()
			return
		}
	}
	stRelay(c, hs)
}

func (s *shadowtlsServer) handleConn(c net.Conn) {
	if !s.track(c) {
		_ = c.Close()
		return
	}
	defer s.untrack(c)
	defer c.Close()
	enableKeepAlive(c)
	remoteHost, _, _ := net.SplitHostPort(c.RemoteAddr().String())
	_ = c.SetDeadline(time.Now().Add(shadowtlsHandshakeTO))

	hello, isHello := stReadClientHelloRecord(c)
	if !isHello {
		// Not a TLS handshake record (HTTP probe, garbage, truncated): hand
		// whatever arrived to the handshake server, like a plain TCP proxy.
		if len(hello) > 0 {
			s.relayTo(c, hello)
		}
		return
	}
	password, perr := shadowtlsPeerPassword(s.peer)
	if perr != nil || !stVerifyClientHello(password, hello) {
		s.relayTo(c, hello)
		return
	}

	hs, err := s.dialHandshake()
	if err != nil {
		return
	}
	defer hs.Close()
	_ = hs.SetDeadline(time.Now().Add(shadowtlsHandshakeTO))
	if _, err := hs.Write(hello); err != nil {
		return
	}
	serverHello, err := stReadRecord(hs)
	if err != nil {
		return
	}
	if _, err := c.Write(serverHello); err != nil {
		return
	}
	serverRandom, tls13 := stParseServerHello(serverHello)
	if serverRandom == nil || !tls13 {
		_ = hs.SetDeadline(time.Time{})
		stRelay(c, hs) // strict mode: v3 needs a TLS 1.3 handshake server
		return
	}

	// Handshake server -> client: XOR + running HMAC on ApplicationData.
	var finished atomic.Bool
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		key := stXORKey(password, serverRandom)
		hmacWrite := stHMAC(password, serverRandom)
		for {
			rec, err := stReadRecord(hs)
			if err != nil {
				if !finished.Load() {
					_ = c.Close() // handshake server gone before the switch
				}
				return
			}
			if rec[0] == stTypeAppData {
				body := rec[stRecordHeader:]
				stXOR(body, key)
				hmacWrite.Write(body)
				out := make([]byte, 0, len(rec)+stHMACSize)
				out = append(out, rec[0], rec[1], rec[2], 0, 0)
				binary.BigEndian.PutUint16(out[3:], uint16(len(body)+stHMACSize))
				out = append(out, hmacWrite.Sum(nil)[:stHMACSize]...)
				out = append(out, body...)
				rec = out
			}
			if _, err := c.Write(rec); err != nil {
				_ = hs.Close()
				return
			}
		}
	}()

	// Client -> handshake server until the first data record signed with
	// HMAC(ServerRandom||"C").
	hmacVerify := stHMAC(password, serverRandom, []byte("C"))
	var firstData []byte
	for {
		rec, err := stReadRecord(c)
		if err != nil {
			_ = hs.Close()
			<-srvDone
			return
		}
		if rec[0] == stTypeAppData && len(rec) > stRecordHMACHdr {
			probe := stHMAC(password, serverRandom, []byte("C"))
			probe.Write(rec[stRecordHMACHdr:])
			if bytes.Equal(probe.Sum(nil)[:stHMACSize], rec[stRecordHeader:stRecordHMACHdr]) {
				hmacVerify.Write(rec[stRecordHMACHdr:])
				hmacVerify.Write(rec[stRecordHeader:stRecordHMACHdr])
				firstData = rec[stRecordHMACHdr:]
				break
			}
		}
		if _, err := hs.Write(rec); err != nil {
			_ = hs.Close()
			<-srvDone
			return
		}
	}
	finished.Store(true)
	_ = hs.Close()
	<-srvDone // no more relayed handshake records after this point

	vc := &stVerifiedConn{
		Conn:   c,
		add:    stHMAC(password, serverRandom, []byte("S")),
		verify: hmacVerify,
		rbuf:   firstData,
	}
	w, r, err := stDeriveAEAD(password, serverRandom, stClientRandom(hello), false)
	if err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})
	conn := &stAEADConn{Conn: vc, wAEAD: w, rAEAD: r}

	sess, err := smux.Server(conn, realitySmuxConfig())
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

func (s *shadowtlsServer) handleStream(st *smux.Stream, remoteHost string) {
	_ = st.SetDeadline(time.Now().Add(realityStreamHdrTO))
	purpose, token, err := realityReadHeader(st)
	if err != nil {
		_ = st.Close()
		return
	}
	key, kerr := carrierPeerAuthKey(s.peer)
	if kerr != nil || carrierVerifyToken(key, shadowtlsAuthLabel, purpose, token) != nil {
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
// Client
// ---------------------------------------------------------------------------

// stClientReader sits between uTLS and the TCP socket during the handshake:
// it records ServerRandom and authenticates / un-XORs the server's
// ApplicationData records.
type stClientReader struct {
	net.Conn
	password     []byte
	serverRandom []byte
	xorKey       []byte
	readHMAC     hash.Hash
	tls13        bool
	authorized   bool
	buf          []byte
}

func (w *stClientReader) Read(p []byte) (int, error) {
	if len(w.buf) == 0 {
		rec, err := stReadRecord(w.Conn)
		if err != nil {
			return 0, err
		}
		switch rec[0] {
		case stTypeHandshake:
			if w.readHMAC == nil {
				if sr, t13 := stParseServerHello(rec); sr != nil {
					w.serverRandom, w.tls13 = sr, t13
					w.readHMAC = stHMAC(w.password, sr)
					w.xorKey = stXORKey(w.password, sr)
				}
			}
		case stTypeAppData:
			w.authorized = false
			if w.readHMAC != nil && len(rec) > stRecordHMACHdr {
				w.readHMAC.Write(rec[stRecordHMACHdr:])
				if !hmac.Equal(w.readHMAC.Sum(nil)[:stHMACSize], rec[stRecordHeader:stRecordHMACHdr]) {
					return 0, errors.New("shadowtls: server not authenticated (hmac mismatch)")
				}
				body := rec[stRecordHMACHdr:]
				stXOR(body, w.xorKey)
				out := make([]byte, stRecordHeader+len(body))
				copy(out, rec[:3])
				binary.BigEndian.PutUint16(out[3:], uint16(len(body)))
				copy(out[stRecordHeader:], body)
				rec = out
				w.authorized = true
			}
		}
		w.buf = rec
	}
	n := copy(p, w.buf)
	w.buf = w.buf[n:]
	return n, nil
}

// shadowtlsClientHandshake runs the ShadowTLS v3 client handshake over raw and
// returns the encrypted data connection.
func shadowtlsClientHandshake(raw net.Conn, serverName string, password []byte) (net.Conn, error) {
	rd := &stClientReader{Conn: raw, password: password}
	uc := utls.UClient(rd, &utls.Config{
		ServerName:             serverName,
		InsecureSkipVerify:     true, // the server proves itself with the ShadowTLS HMAC
		SessionTicketsDisabled: true,
	}, utls.HelloChrome_Auto)
	if err := uc.BuildHandshakeState(); err != nil {
		return nil, err
	}
	hello := uc.HandshakeState.Hello
	if err := stSignClientHello(password, hello.Raw); err != nil {
		return nil, err
	}
	const sidStart = 1 + 3 + 2 + stRandomSize + 1
	hello.SessionId = append([]byte(nil), hello.Raw[sidStart:sidStart+stSessionIDSize]...)
	clientRandom := append([]byte(nil), hello.Raw[6:6+stRandomSize]...)

	if err := uc.Handshake(); err != nil {
		return nil, err
	}
	// Never Close uc: that would send a close_notify on the raw socket.
	if !rd.tls13 {
		return nil, errors.New("shadowtls: handshake server did not negotiate TLS 1.3")
	}
	if !rd.authorized {
		return nil, errors.New("shadowtls: handshake rejected (traffic not authenticated by the server)")
	}
	if len(rd.buf) != 0 {
		return nil, errors.New("shadowtls: unexpected residual handshake data")
	}
	vc := &stVerifiedConn{
		Conn:   raw,
		add:    stHMAC(password, rd.serverRandom, []byte("C")),
		verify: stHMAC(password, rd.serverRandom, []byte("S")),
		ignore: rd.readHMAC,
	}
	w, r, err := stDeriveAEAD(password, rd.serverRandom, clientRandom, true)
	if err != nil {
		return nil, err
	}
	return &stAEADConn{Conn: vc, wAEAD: w, rAEAD: r}, nil
}

func shadowtlsDialConn(ctx context.Context, p ServerPeer, tc TunnelConfig) (net.Conn, error) {
	password, err := shadowtlsPeerPassword(p)
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: shadowtlsDialTO, KeepAlive: 20 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", net.JoinHostPort(strings.TrimSpace(p.IP), strconv.Itoa(tc.ListenPort)))
	if err != nil {
		return nil, err
	}
	enableKeepAlive(raw)
	deadline := time.Now().Add(10 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = raw.SetDeadline(deadline)
	conn, err := shadowtlsClientHandshake(raw, shadowtlsClientSNI(tc), password)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	_ = raw.SetDeadline(time.Time{})
	return conn, nil
}

func shadowtlsDialSession(ctx context.Context, p ServerPeer, tc TunnelConfig) (*smux.Session, error) {
	conn, err := shadowtlsDialConn(ctx, p, tc)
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

func shadowtlsStatusError(s byte) error {
	switch s {
	case realityStatusUnauthorized:
		return errors.New("shadowtls stream rejected: unauthenticated")
	case realityStatusForbidden:
		return errors.New("shadowtls stream rejected: forbidden")
	case realityStatusBadGateway:
		return errors.New("shadowtls stream rejected: target refused")
	default:
		return errors.New("shadowtls stream rejected: bad request")
	}
}

// shadowtlsOpenStream opens an authenticated stream and waits for the status byte.
func shadowtlsOpenStream(sess *smux.Session, p ServerPeer, purpose string, payload []byte) (*smux.Stream, error) {
	key, err := carrierPeerAuthKey(p)
	if err != nil {
		return nil, err
	}
	tok, err := carrierSignToken(key, shadowtlsAuthLabel, purpose)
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
		return nil, shadowtlsStatusError(status[0])
	}
	return st, nil
}

type shadowtlsPoolEntry struct {
	mu   sync.Mutex
	sess *smux.Session
}

var (
	shadowtlsPoolMu sync.Mutex
	shadowtlsPool   = make(map[string]*shadowtlsPoolEntry)
)

func shadowtlsPoolKey(p ServerPeer, tc TunnelConfig) string {
	return strings.Join([]string{p.ID, strings.TrimSpace(p.IP), strconv.Itoa(tc.ListenPort), shadowtlsClientSNI(tc)}, "|")
}

func shadowtlsSharedSession(p ServerPeer, tc TunnelConfig, fresh bool) (*smux.Session, error) {
	key := shadowtlsPoolKey(p, tc)
	shadowtlsPoolMu.Lock()
	e, ok := shadowtlsPool[key]
	if !ok {
		e = &shadowtlsPoolEntry{}
		shadowtlsPool[key] = e
	}
	shadowtlsPoolMu.Unlock()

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
	sess, err := shadowtlsDialSession(ctx, p, tc)
	if err != nil {
		return nil, err
	}
	e.sess = sess
	return sess, nil
}

func dialShadowTLSStream(p ServerPeer, tc TunnelConfig, targetPort string) (*smux.Stream, error) {
	purpose := realityPurposeForward + strings.TrimSpace(targetPort)
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		sess, err := shadowtlsSharedSession(p, tc, attempt > 0)
		if err != nil {
			return nil, err
		}
		st, err := shadowtlsOpenStream(sess, p, purpose, nil)
		if err == nil {
			_ = st.SetDeadline(time.Time{})
			return st, nil
		}
		lastErr = err
		if strings.HasPrefix(err.Error(), "shadowtls stream rejected") {
			return nil, err // server answered: do not retry
		}
	}
	return nil, lastErr
}

func forwardShadowTLSTraffic(client net.Conn, p ServerPeer, tc TunnelConfig, targetPort string) {
	defer client.Close()
	st, err := dialShadowTLSStream(p, tc, targetPort)
	if err != nil {
		return
	}
	carrierPipe(st, client, tc.SpeedLimitMBps)
}

// ---------------------------------------------------------------------------
// Probe and parity sync (fresh connection each time)
// ---------------------------------------------------------------------------

func probeShadowTLS(p ServerPeer, tc TunnelConfig, _ string) MethodResult {
	start := time.Now()
	err := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		sess, err := shadowtlsDialSession(ctx, p, tc)
		if err != nil {
			return err
		}
		defer sess.Close()
		ping := make([]byte, realityProbeLen)
		if _, err := rand.Read(ping); err != nil {
			return err
		}
		st, err := shadowtlsOpenStream(sess, p, realityPurposeProbe, ping)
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

func pushShadowTLSParitySync(p ServerPeer, tc TunnelConfig, latencyMS int64) bool {
	raw, err := json.Marshal(carrierBuildSyncPacket(p, tc, latencyMS))
	if err != nil {
		return false
	}
	sr, err := shadowtlsSendSync(p, tc, raw)
	if err != nil || !sr.OK {
		return false
	}
	applySyncResponseToPeer(p.ID, sr)
	return true
}

func shadowtlsSendSync(p ServerPeer, tc TunnelConfig, raw []byte) (SyncResponse, error) {
	var sr SyncResponse
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sess, err := shadowtlsDialSession(ctx, p, tc)
	if err != nil {
		return sr, err
	}
	defer sess.Close()
	frame := make([]byte, 4+len(raw))
	binary.BigEndian.PutUint32(frame, uint32(len(raw)))
	copy(frame[4:], raw)
	st, err := shadowtlsOpenStream(sess, p, realityPurposeSync, frame)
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
