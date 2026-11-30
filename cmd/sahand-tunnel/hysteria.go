package main

// Method 29 — Hysteria2-style QUIC (EXPERIMENTAL).
//
// Wire stack, top to bottom, identical on both ends:
//
//	quic-go (TLS 1.3, ALPN "h3", HTTP/3 via quic-go/http3)
//	  -> hy2ShapedConn     per-remote send-rate shaper ("brutal-lite", see below)
//	  -> hy2SalamanderConn Salamander obfuscation (optional, default on)
//	  -> UDP socket(s)     one socket, or a multi-port listener / hopping client
//
// Handshake (modelled on Hysteria 2):
//   - The client opens an HTTP/3 request "POST /auth" carrying
//     "Hysteria-Auth: <ts.nonce.hmac>" (carrierSignToken over the pairing-derived
//     peer key, single-use nonce), "Hysteria-CC-RX: <client receive Mbps>" and
//     random "Hysteria-Padding". On success the server answers status 233 with its
//     own CC-RX. Any other request — or a bad/replayed token — gets an ordinary
//     nginx-style 404 page, so an active prober only ever sees an HTTP/3 server.
//   - After auth the client opens raw QUIC bidirectional streams starting with the
//     varint frame type 0x401 (Hysteria's TCPRequest), followed by
//     varint-len route | varint-len MAC | varint-len padding, where
//     MAC = HMAC-SHA256(sessionKey, route|streamID) and sessionKey is bound to the
//     auth token of this connection. 0x401 streams on an unauthenticated
//     connection are reset like any unexpected HTTP/3 frame. Routes: "probe",
//     "sync" (strict parity sync bound to the authenticated peer) and
//     "tcp:<port>" (only ports in ForwardPorts are dialled).
//
// Salamander: per packet, 8-byte random salt || payload XOR BLAKE2b-256(key||salt)
// (the hash repeated over the payload), exactly as apernet/hysteria. The key is
// HMAC-SHA256(peerAuthKey, "sahand-hy2-salamander-v1"), i.e. derived from the
// pairing secret; there is no separate obfs password to configure.
//
// Congestion control: upstream quic-go (v0.64) exposes no congestion-control
// hook, and apernet/quic-go (which has SetCongestionControl) declares itself as
// module github.com/quic-go/quic-go, so it can only be used through a go.mod
// "replace" that would swap the QUIC stack under methods 08 and 19 too. Method 29
// therefore keeps quic-go's own congestion controller and adds Hysteria's
// bandwidth negotiation plus a per-connection token-bucket shaper at the UDP
// layer: each side sends at most min(own hy2_up_mbps, peer's announced rx).
// That reproduces Brutal's fixed-rate ceiling, but NOT Brutal's loss-
// compensating aggressiveness (quic-go still backs off on loss). 0 = unshaped.
//
// Port hopping (hy2_port_hop, e.g. "28100-28200" or "28100-28110,28150"): the
// server additionally binds every port in the set (no iptables needed) and
// answers each client from the socket it last heard from; the client keeps one
// local socket and switches its destination port every hy2HopInterval. quic-go
// sees a single stable remote address on both ends, so no migration is needed.
//
// Only TCP forwarding is carried (no UDP relay). UDP must be reachable.

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
	"golang.org/x/crypto/blake2b"
)

const (
	hy2ALPN          = "h3"
	hy2AuthPath      = "/auth"
	hy2AuthLabel     = "hy2-tun"
	hy2AuthPurpose   = "auth"
	hy2StatusAuthOK  = 233
	hy2HdrAuth       = "Hysteria-Auth"
	hy2HdrCCRX       = "Hysteria-CC-RX"
	hy2HdrPadding    = "Hysteria-Padding"
	hy2HdrUDP        = "Hysteria-UDP"
	hy2SalamanderTag = "sahand-hy2-salamander-v1"
	hy2SessionTag    = "sahand-hy2-session-v1|"
	hy2StreamTag     = "sahand-hy2-stream-v1|"

	hy2FrameTCPRequest uint64 = 0x401
	hy2H3FrameUnexpect        = 0x105 // H3_FRAME_UNEXPECTED

	hy2RouteProbe = "probe"
	hy2RouteSync  = "sync"
	hy2RouteTCP   = "tcp:"

	hy2StatusOK           byte = 0x00
	hy2StatusUnauthorized byte = 0x01
	hy2StatusForbidden    byte = 0x02
	hy2StatusUnreachable  byte = 0x03
	hy2StatusBadRequest   byte = 0x04

	hy2MaxRouteLen    = 256
	hy2MaxMsgLen      = 1024
	hy2MaxPaddingLen  = 4096
	hy2MaxSyncBody    = 256 * 1024
	hy2ProbePingBytes = 16
	hy2SaltLen        = 8
	hy2MaxPacket      = 4096
	hy2MaxHopPorts    = 1024
)

// hy2HopInterval is how often a hopping client switches destination port
// (Hysteria's default is 30s). Variable so tests can shorten it.
var hy2HopInterval = 30 * time.Second

var errHy2AuthRejected = errors.New("hysteria2 auth rejected")

// ---------------------------------------------------------------------------
// Config helpers
// ---------------------------------------------------------------------------

// TunnelConfig fields used: Hy2UpMbps, Hy2DownMbps (from the dialing side's
// perspective), Hy2Obfs ("none" | "salamander", default salamander),
// Hy2PortHop (optional port set), SpeedLimitMBps.

func hy2ObfsEnabled(tc TunnelConfig) bool {
	return !strings.EqualFold(strings.TrimSpace(tc.Hy2Obfs), "none")
}

func hy2Mbps(v int) int {
	if v < 0 {
		return 0
	}
	if v > 100000 {
		return 100000
	}
	return v
}

// parseHy2PortHop parses "a-b[,c-d][,e]" into a sorted unique port list.
// Invalid specs yield nil (hopping disabled).
func parseHy2PortHop(spec string) []int {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil
	}
	seen := make(map[int]struct{})
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		lo, hi := part, part
		if i := strings.Index(part, "-"); i >= 0 {
			lo, hi = strings.TrimSpace(part[:i]), strings.TrimSpace(part[i+1:])
		}
		a, err1 := strconv.Atoi(lo)
		b, err2 := strconv.Atoi(hi)
		if err1 != nil || err2 != nil || a < 1 || b > 65535 || a > b {
			return nil
		}
		if b-a+1 > hy2MaxHopPorts {
			return nil
		}
		for p := a; p <= b; p++ {
			seen[p] = struct{}{}
		}
		if len(seen) > hy2MaxHopPorts {
			return nil
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]int, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

func hy2SalamanderKey(peer ServerPeer) ([]byte, error) {
	authKey, err := carrierPeerAuthKey(peer)
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, authKey)
	_, _ = mac.Write([]byte(hy2SalamanderTag))
	return mac.Sum(nil), nil
}

func hy2SessionKey(authKey []byte, token string) []byte {
	mac := hmac.New(sha256.New, authKey)
	_, _ = mac.Write([]byte(hy2SessionTag + token))
	return mac.Sum(nil)
}

func hy2StreamMAC(sessKey []byte, route string, id quic.StreamID) []byte {
	mac := hmac.New(sha256.New, sessKey)
	_, _ = mac.Write([]byte(hy2StreamTag + route + "|" + strconv.FormatInt(int64(id), 10)))
	return mac.Sum(nil)
}

func hy2Padding() string {
	n := 16 + randomIntN(240)
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b)
}

func hy2QUICConfig(tc TunnelConfig) *quic.Config {
	streams := tc.StreamLimit
	if streams <= 0 {
		streams = 256
	}
	if streams > 1024 {
		streams = 1024
	}
	return &quic.Config{
		Versions:                       []quic.Version{quic.Version1},
		HandshakeIdleTimeout:           5 * time.Second,
		MaxIdleTimeout:                 30 * time.Second,
		KeepAlivePeriod:                10 * time.Second,
		InitialPacketSize:              1200,
		MaxIncomingStreams:             int64(streams),
		MaxIncomingUniStreams:          16,
		InitialStreamReceiveWindow:     8 * 1024 * 1024,
		MaxStreamReceiveWindow:         8 * 1024 * 1024,
		InitialConnectionReceiveWindow: 20 * 1024 * 1024,
		MaxConnectionReceiveWindow:     20 * 1024 * 1024,
	}
}

// ---------------------------------------------------------------------------
// Salamander obfuscation (net.PacketConn wrapper)
// ---------------------------------------------------------------------------

type hy2SalamanderConn struct {
	net.PacketConn
	key  []byte
	pool sync.Pool
}

func newHy2SalamanderConn(pc net.PacketConn, key []byte) *hy2SalamanderConn {
	c := &hy2SalamanderConn{PacketConn: pc, key: append([]byte(nil), key...)}
	c.pool.New = func() any { b := make([]byte, hy2MaxPacket+hy2SaltLen); return &b }
	return c
}

func hy2SalamanderHash(key, salt []byte) [32]byte {
	buf := make([]byte, 0, len(key)+len(salt))
	buf = append(buf, key...)
	buf = append(buf, salt...)
	return blake2b.Sum256(buf)
}

// hy2SalamanderEncode writes salt||obfuscated(in) into out and returns its length.
func hy2SalamanderEncode(key, in, out []byte) (int, error) {
	if len(out) < len(in)+hy2SaltLen {
		return 0, io.ErrShortBuffer
	}
	if _, err := rand.Read(out[:hy2SaltLen]); err != nil {
		return 0, err
	}
	h := hy2SalamanderHash(key, out[:hy2SaltLen])
	for i, b := range in {
		out[hy2SaltLen+i] = b ^ h[i%len(h)]
	}
	return len(in) + hy2SaltLen, nil
}

// hy2SalamanderDecode reverses hy2SalamanderEncode; false for runt packets.
func hy2SalamanderDecode(key, in, out []byte) (int, bool) {
	if len(in) <= hy2SaltLen {
		return 0, false
	}
	n := len(in) - hy2SaltLen
	if len(out) < n {
		return 0, false
	}
	h := hy2SalamanderHash(key, in[:hy2SaltLen])
	for i := 0; i < n; i++ {
		out[i] = in[hy2SaltLen+i] ^ h[i%len(h)]
	}
	return n, true
}

func (c *hy2SalamanderConn) ReadFrom(p []byte) (int, net.Addr, error) {
	bp := c.pool.Get().(*[]byte)
	defer c.pool.Put(bp)
	buf := *bp
	for {
		n, addr, err := c.PacketConn.ReadFrom(buf)
		if err != nil {
			return 0, addr, err
		}
		if m, ok := hy2SalamanderDecode(c.key, buf[:n], p); ok {
			return m, addr, nil
		}
		// Not ours (or truncated): drop silently, like Hysteria.
	}
}

func (c *hy2SalamanderConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	bp := c.pool.Get().(*[]byte)
	defer c.pool.Put(bp)
	n, err := hy2SalamanderEncode(c.key, p, *bp)
	if err != nil {
		return 0, err
	}
	if _, err := c.PacketConn.WriteTo((*bp)[:n], addr); err != nil {
		return 0, err
	}
	return len(p), nil
}

// ---------------------------------------------------------------------------
// Send-rate shaper ("brutal-lite": fixed ceiling from negotiated bandwidth)
// ---------------------------------------------------------------------------

type hy2Shaper struct {
	mu     sync.Mutex
	rate   float64 // bytes per second
	burst  float64
	tokens float64
	last   time.Time
}

func newHy2Shaper(mbps int) *hy2Shaper {
	rate := float64(mbps) * 125000
	burst := rate * 0.01 // 10ms worth
	if burst < 64*1024 {
		burst = 64 * 1024
	}
	return &hy2Shaper{rate: rate, burst: burst, tokens: burst, last: time.Now()}
}

func (s *hy2Shaper) wait(n int) {
	s.mu.Lock()
	now := time.Now()
	s.tokens += now.Sub(s.last).Seconds() * s.rate
	s.last = now
	if s.tokens > s.burst {
		s.tokens = s.burst
	}
	s.tokens -= float64(n)
	var sleep time.Duration
	if s.tokens < 0 {
		sleep = time.Duration(-s.tokens / s.rate * float64(time.Second))
	}
	s.mu.Unlock()
	if sleep > 0 {
		time.Sleep(sleep)
	}
}

type hy2ShapedConn struct {
	net.PacketConn
	mu      sync.RWMutex
	shapers map[string]*hy2Shaper
	count   atomic.Int32
}

func newHy2ShapedConn(pc net.PacketConn) *hy2ShapedConn {
	return &hy2ShapedConn{PacketConn: pc, shapers: make(map[string]*hy2Shaper)}
}

// setRate caps the send rate towards addr; mbps <= 0 removes the cap.
func (c *hy2ShapedConn) setRate(addr net.Addr, mbps int) {
	if addr == nil {
		return
	}
	k := addr.String()
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.shapers[k]; ok {
		delete(c.shapers, k)
		c.count.Add(-1)
	}
	if mbps > 0 {
		c.shapers[k] = newHy2Shaper(mbps)
		c.count.Add(1)
	}
}

func (c *hy2ShapedConn) rateLimited(addr net.Addr) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	_, ok := c.shapers[addr.String()]
	return ok
}

// SetReadBuffer/SetWriteBuffer: the UDP sockets underneath were already sized by
// configureUDPSocketBuffers; implementing these keeps quic-go from logging that
// the (wrapped) connection is not a *net.UDPConn.
func (c *hy2ShapedConn) SetReadBuffer(int) error  { return nil }
func (c *hy2ShapedConn) SetWriteBuffer(int) error { return nil }

func (c *hy2ShapedConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.count.Load() > 0 && addr != nil {
		c.mu.RLock()
		s := c.shapers[addr.String()]
		c.mu.RUnlock()
		if s != nil {
			s.wait(len(p))
		}
	}
	return c.PacketConn.WriteTo(p, addr)
}

// ---------------------------------------------------------------------------
// Port hopping: multi-port server socket and hopping client socket
// ---------------------------------------------------------------------------

type hy2Packet struct {
	buf  *[]byte
	n    int
	from netip.AddrPort
	via  *net.UDPConn
}

type hy2MultiPortConn struct {
	conns   []*net.UDPConn
	ports   []int
	hits    []atomic.Int64 // packets received per socket (diagnostics/tests)
	primary *net.UDPConn
	recvCh  chan hy2Packet
	done    chan struct{}
	once    sync.Once
	pool    sync.Pool

	mu    sync.RWMutex
	route map[netip.AddrPort]*net.UDPConn

	deadline  atomic.Int64 // unix nano, 0 = none
	dlChanged chan struct{}
}

func newHy2MultiPortConn(conns []*net.UDPConn, ports []int) *hy2MultiPortConn {
	c := &hy2MultiPortConn{
		conns:     conns,
		ports:     ports,
		hits:      make([]atomic.Int64, len(conns)),
		primary:   conns[0],
		recvCh:    make(chan hy2Packet, 1024),
		done:      make(chan struct{}),
		route:     make(map[netip.AddrPort]*net.UDPConn),
		dlChanged: make(chan struct{}, 1),
	}
	c.pool.New = func() any { b := make([]byte, hy2MaxPacket+hy2SaltLen); return &b }
	for i, uc := range conns {
		go c.readLoop(i, uc)
	}
	return c
}

func (c *hy2MultiPortConn) readLoop(idx int, uc *net.UDPConn) {
	for {
		bp := c.pool.Get().(*[]byte)
		n, from, err := uc.ReadFromUDPAddrPort(*bp)
		if err != nil {
			c.pool.Put(bp)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			select {
			case <-c.done:
				return
			default:
				continue
			}
		}
		c.hits[idx].Add(1)
		select {
		case c.recvCh <- hy2Packet{buf: bp, n: n, from: from, via: uc}:
		case <-c.done:
			c.pool.Put(bp)
			return
		default:
			c.pool.Put(bp) // receive queue full: drop like a kernel buffer would
		}
	}
}

func (c *hy2MultiPortConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		var timerC <-chan time.Time
		var timer *time.Timer
		if dl := c.deadline.Load(); dl != 0 {
			d := time.Until(time.Unix(0, dl))
			if d <= 0 {
				return 0, nil, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(d)
			timerC = timer.C
		}
		select {
		case pkt := <-c.recvCh:
			if timer != nil {
				timer.Stop()
			}
			n := copy(p, (*pkt.buf)[:pkt.n])
			c.pool.Put(pkt.buf)
			c.mu.RLock()
			cur := c.route[pkt.from]
			c.mu.RUnlock()
			if cur != pkt.via {
				c.mu.Lock()
				if len(c.route) > 65536 {
					c.route = make(map[netip.AddrPort]*net.UDPConn)
				}
				c.route[pkt.from] = pkt.via
				c.mu.Unlock()
			}
			return n, net.UDPAddrFromAddrPort(pkt.from), nil
		case <-c.done:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, net.ErrClosed
		case <-timerC:
		case <-c.dlChanged:
			if timer != nil {
				timer.Stop()
			}
		}
	}
}

func (c *hy2MultiPortConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	ua, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, errors.New("hy2: unsupported address type")
	}
	ap := ua.AddrPort()
	c.mu.RLock()
	via := c.route[ap]
	c.mu.RUnlock()
	if via == nil {
		via = c.primary
	}
	return via.WriteToUDPAddrPort(p, ap)
}

func (c *hy2MultiPortConn) Close() error {
	c.once.Do(func() {
		close(c.done)
		for _, uc := range c.conns {
			_ = uc.Close()
		}
	})
	return nil
}

func (c *hy2MultiPortConn) LocalAddr() net.Addr { return c.primary.LocalAddr() }

func (c *hy2MultiPortConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

func (c *hy2MultiPortConn) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		c.deadline.Store(0)
	} else {
		c.deadline.Store(t.UnixNano())
	}
	select {
	case c.dlChanged <- struct{}{}:
	default:
	}
	return nil
}

func (c *hy2MultiPortConn) SetWriteDeadline(t time.Time) error {
	for _, uc := range c.conns {
		_ = uc.SetWriteDeadline(t)
	}
	return nil
}

// hitsByPort reports how many packets arrived on each bound port.
func (c *hy2MultiPortConn) hitsByPort() map[int]int64 {
	out := make(map[int]int64, len(c.ports))
	for i, p := range c.ports {
		out[p] = c.hits[i].Load()
	}
	return out
}

// hy2HopClientConn keeps one local socket and rotates the destination port.
// It always reports the fixed logical server address to quic-go.
type hy2HopClientConn struct {
	*net.UDPConn
	logical *net.UDPAddr
	ip      netip.Addr
	ports   []int
	cur     atomic.Int32
	stop    chan struct{}
	once    sync.Once
	every   time.Duration // hop interval, read once at construction
}

func newHy2HopClientConn(logical *net.UDPAddr, ports []int) (*hy2HopClientConn, error) {
	ip, ok := netip.AddrFromSlice(logical.IP)
	if !ok {
		return nil, errors.New("hy2: invalid server address")
	}
	uc, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, err
	}
	configureUDPSocketBuffers(uc)
	c := &hy2HopClientConn{UDPConn: uc, logical: logical, ip: ip.Unmap(), ports: ports, stop: make(chan struct{}), every: hy2HopInterval}
	c.hop()
	go c.hopLoop()
	return c, nil
}

func (c *hy2HopClientConn) hop() {
	c.cur.Store(int32(c.ports[randomIntN(len(c.ports))]))
}

func (c *hy2HopClientConn) hopLoop() {
	t := time.NewTicker(c.every)
	defer t.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-t.C:
			c.hop()
		}
	}
}

func (c *hy2HopClientConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, from, err := c.UDPConn.ReadFromUDPAddrPort(p)
		if err != nil {
			return 0, nil, err
		}
		if from.Addr().Unmap() != c.ip {
			continue
		}
		return n, c.logical, nil
	}
}

func (c *hy2HopClientConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return c.UDPConn.WriteToUDPAddrPort(p, netip.AddrPortFrom(c.ip, uint16(c.cur.Load())))
}

func (c *hy2HopClientConn) Close() error {
	c.once.Do(func() { close(c.stop) })
	return c.UDPConn.Close()
}

// ---------------------------------------------------------------------------
// Stream framing
// ---------------------------------------------------------------------------

func hy2AppendBytes(b []byte, v []byte) []byte {
	b = quicvarint.Append(b, uint64(len(v)))
	return append(b, v...)
}

func hy2RandPad() []byte {
	p := make([]byte, randomIntN(64))
	_, _ = rand.Read(p)
	return p
}

func hy2EncodeRequest(route string, mac []byte) []byte {
	b := quicvarint.Append(nil, hy2FrameTCPRequest)
	b = hy2AppendBytes(b, []byte(route))
	b = hy2AppendBytes(b, mac)
	return hy2AppendBytes(b, hy2RandPad())
}

func hy2ReadField(r quicvarint.Reader, max int) ([]byte, error) {
	l, err := quicvarint.Read(r)
	if err != nil {
		return nil, err
	}
	if l > uint64(max) {
		return nil, errors.New("hy2: field too long")
	}
	buf := make([]byte, l)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// hy2ReadRequest reads a TCPRequest frame (frame type included).
func hy2ReadRequest(r io.Reader) (string, []byte, error) {
	vr := quicvarint.NewReader(r)
	typ, err := quicvarint.Read(vr)
	if err != nil {
		return "", nil, err
	}
	if typ != hy2FrameTCPRequest {
		return "", nil, errors.New("hy2: unexpected frame type")
	}
	route, err := hy2ReadField(vr, hy2MaxRouteLen)
	if err != nil {
		return "", nil, err
	}
	mac, err := hy2ReadField(vr, 64)
	if err != nil {
		return "", nil, err
	}
	if _, err := hy2ReadField(vr, hy2MaxPaddingLen); err != nil {
		return "", nil, err
	}
	return string(route), mac, nil
}

func hy2WriteResponse(w io.Writer, status byte, msg string) error {
	b := []byte{status}
	b = hy2AppendBytes(b, []byte(msg))
	b = hy2AppendBytes(b, hy2RandPad())
	_, err := w.Write(b)
	return err
}

func hy2ReadResponse(r io.Reader) (byte, string, error) {
	vr := quicvarint.NewReader(r)
	status, err := vr.ReadByte()
	if err != nil {
		return 0, "", err
	}
	msg, err := hy2ReadField(vr, hy2MaxMsgLen)
	if err != nil {
		return 0, "", err
	}
	if _, err := hy2ReadField(vr, hy2MaxPaddingLen); err != nil {
		return 0, "", err
	}
	return status, string(msg), nil
}

// hy2Stream adapts *quic.Stream to carrierStream.
type hy2Stream struct {
	s    *quic.Stream
	once sync.Once
}

func (h *hy2Stream) Read(p []byte) (int, error)  { return h.s.Read(p) }
func (h *hy2Stream) Write(p []byte) (int, error) { return h.s.Write(p) }
func (h *hy2Stream) CloseWrite() error           { return h.s.Close() }
func (h *hy2Stream) Close() error {
	h.once.Do(func() {
		_ = h.s.Close()
		h.s.CancelRead(0)
	})
	return nil
}

func hy2AbortStream(s *quic.Stream) {
	s.CancelRead(quic.StreamErrorCode(hy2H3FrameUnexpect))
	s.CancelWrite(quic.StreamErrorCode(hy2H3FrameUnexpect))
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

type hy2ConnStateKey struct{}

type hy2ServerConnState struct {
	conn    *quic.Conn
	authed  atomic.Bool
	sessKey atomic.Pointer[[]byte]
}

type hy2Server struct {
	peer   ServerPeer
	tc     TunnelConfig
	base   net.PacketConn
	shaped *hy2ShapedConn
	tr     *quic.Transport
	ln     *quic.Listener
	h3     *http3.Server
	states sync.Map // *quic.Conn -> *hy2ServerConnState
	once   sync.Once
}

// hy2ServerHandle is what the engine stores and closes.
type hy2ServerHandle struct {
	net.PacketConn
	srv *hy2Server
}

func (h *hy2ServerHandle) Close() error {
	h.srv.close()
	return nil
}

func hy2ListenServerPacketConn(tc TunnelConfig) (net.PacketConn, error) {
	ports := []int{tc.ListenPort}
	for _, p := range parseHy2PortHop(tc.Hy2PortHop) {
		if p != tc.ListenPort {
			ports = append(ports, p)
		}
	}
	listen := func(p int) (*net.UDPConn, error) {
		uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: p})
		if err != nil {
			return nil, err
		}
		configureUDPSocketBuffers(uc)
		return uc, nil
	}
	primary, err := listen(tc.ListenPort)
	if err != nil {
		return nil, err
	}
	if len(ports) == 1 {
		return primary, nil
	}
	conns := []*net.UDPConn{primary}
	bound := []int{tc.ListenPort}
	for _, p := range ports[1:] {
		uc, err := listen(p)
		if err != nil {
			continue // a busy hop port only shrinks the hop set
		}
		conns = append(conns, uc)
		bound = append(bound, p)
	}
	return newHy2MultiPortConn(conns, bound), nil
}

func startHysteriaServer(peer ServerPeer, tc TunnelConfig) (net.PacketConn, error) {
	base, err := hy2ListenServerPacketConn(tc)
	if err != nil {
		return nil, err
	}
	var pc net.PacketConn = base
	if hy2ObfsEnabled(tc) {
		key, err := hy2SalamanderKey(peer)
		if err != nil {
			_ = base.Close()
			return nil, err
		}
		pc = newHy2SalamanderConn(pc, key)
	}
	srv := &hy2Server{peer: peer, tc: tc, base: base, shaped: newHy2ShapedConn(pc)}
	srv.tr = &quic.Transport{Conn: srv.shaped}
	srv.ln, err = srv.tr.Listen(carrierServerTLSConfig([]string{hy2ALPN}), hy2QUICConfig(tc))
	if err != nil {
		_ = srv.tr.Close()
		_ = base.Close()
		return nil, err
	}
	srv.h3 = &http3.Server{
		Handler: http.HandlerFunc(srv.serveHTTP),
		ConnContext: func(ctx context.Context, c *quic.Conn) context.Context {
			if st, ok := srv.states.Load(c); ok {
				return context.WithValue(ctx, hy2ConnStateKey{}, st)
			}
			return ctx
		},
	}
	go srv.acceptLoop()
	return &hy2ServerHandle{PacketConn: base, srv: srv}, nil
}

func (s *hy2Server) close() {
	s.once.Do(func() {
		_ = s.ln.Close()
		s.states.Range(func(k, _ any) bool {
			_ = k.(*quic.Conn).CloseWithError(0, "")
			return true
		})
		_ = s.tr.Close()
		_ = s.base.Close()
	})
}

func (s *hy2Server) acceptLoop() {
	for {
		conn, err := s.ln.Accept(context.Background())
		if err != nil {
			return
		}
		go s.serveConn(conn)
	}
}

func (s *hy2Server) serveConn(conn *quic.Conn) {
	st := &hy2ServerConnState{conn: conn}
	s.states.Store(conn, st)
	defer func() {
		s.states.Delete(conn)
		s.shaped.setRate(conn.RemoteAddr(), 0)
		_ = conn.CloseWithError(0, "")
	}()

	raw, err := s.h3.NewRawServerConn(conn)
	if err != nil {
		return
	}
	go func() {
		for {
			str, err := conn.AcceptUniStream(conn.Context())
			if err != nil {
				return
			}
			go raw.HandleUnidirectionalStream(str)
		}
	}()
	for {
		str, err := conn.AcceptStream(conn.Context())
		if err != nil {
			return
		}
		go func(str *quic.Stream) {
			typ, err := quicvarint.Peek(str)
			if err != nil {
				hy2AbortStream(str)
				return
			}
			if typ != hy2FrameTCPRequest {
				raw.HandleRequestStream(str)
				return
			}
			if !st.authed.Load() {
				hy2AbortStream(str)
				return
			}
			s.handleTunnelStream(st, str)
		}(str)
	}
}

func hy2Masquerade(w http.ResponseWriter) {
	w.Header().Set("Server", "nginx")
	w.Header().Set("Content-Type", "text/html")
	w.WriteHeader(http.StatusNotFound)
	_, _ = io.WriteString(w, "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n")
}

func (s *hy2Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	st, _ := r.Context().Value(hy2ConnStateKey{}).(*hy2ServerConnState)
	if st == nil || r.Method != http.MethodPost || r.URL.Path != hy2AuthPath {
		hy2Masquerade(w)
		return
	}
	tok := strings.TrimSpace(r.Header.Get(hy2HdrAuth))
	key, err := carrierPeerAuthKey(s.peer)
	if err != nil || tok == "" || carrierVerifyToken(key, hy2AuthLabel, hy2AuthPurpose, tok) != nil {
		hy2Masquerade(w)
		return
	}
	sk := hy2SessionKey(key, tok)
	st.sessKey.Store(&sk)
	st.authed.Store(true)

	// Server tx = client's announced receive rate (falls back to the shared
	// config's hy2_down_mbps); 0 = unshaped.
	tx := hy2Mbps(s.tc.Hy2DownMbps)
	if rx, err := strconv.Atoi(strings.TrimSpace(r.Header.Get(hy2HdrCCRX))); err == nil && rx > 0 {
		tx = hy2Mbps(rx)
	}
	s.shaped.setRate(st.conn.RemoteAddr(), tx)

	w.Header().Set(hy2HdrUDP, "false")
	w.Header().Set(hy2HdrCCRX, strconv.Itoa(hy2Mbps(s.tc.Hy2UpMbps)))
	w.Header().Set(hy2HdrPadding, hy2Padding())
	w.WriteHeader(hy2StatusAuthOK)
}

func (s *hy2Server) handleTunnelStream(st *hy2ServerConnState, str *quic.Stream) {
	_ = str.SetDeadline(time.Now().Add(10 * time.Second))
	route, mac, err := hy2ReadRequest(str)
	if err != nil {
		hy2AbortStream(str)
		return
	}
	skp := st.sessKey.Load()
	if skp == nil || !hmac.Equal(mac, hy2StreamMAC(*skp, route, str.StreamID())) {
		_ = hy2WriteResponse(str, hy2StatusUnauthorized, "unauthorized")
		_ = str.Close()
		str.CancelRead(0)
		return
	}
	remoteHost, _, _ := net.SplitHostPort(st.conn.RemoteAddr().String())
	finish := func(status byte, msg string) {
		_ = hy2WriteResponse(str, status, msg)
		_ = str.Close()
		str.CancelRead(0)
	}

	switch {
	case route == hy2RouteProbe:
		if hy2WriteResponse(str, hy2StatusOK, "") != nil {
			return
		}
		ping := make([]byte, hy2ProbePingBytes)
		if _, err := io.ReadFull(str, ping); err == nil {
			_, _ = str.Write(ping)
		}
		_ = str.Close()
		str.CancelRead(0)
		markPeerConnectedInbound(s.peer.ID, remoteHost, s.tc.ID, s.tc.ListenPort, 1)

	case route == hy2RouteSync:
		var lenBuf [4]byte
		if _, err := io.ReadFull(str, lenBuf[:]); err != nil {
			hy2AbortStream(str)
			return
		}
		n := binary.BigEndian.Uint32(lenBuf[:])
		if n == 0 || n > hy2MaxSyncBody {
			finish(hy2StatusBadRequest, "bad request")
			return
		}
		raw := make([]byte, n)
		if _, err := io.ReadFull(str, raw); err != nil {
			hy2AbortStream(str)
			return
		}
		var pkt SyncPacket
		if json.Unmarshal(raw, &pkt) != nil {
			finish(hy2StatusBadRequest, "bad request")
			return
		}
		resp, err := carrierHandleSync(s.peer, remoteHost, pkt)
		if err != nil {
			finish(hy2StatusForbidden, "forbidden")
			return
		}
		out, err := json.Marshal(resp)
		if err != nil {
			finish(hy2StatusBadRequest, "bad request")
			return
		}
		if hy2WriteResponse(str, hy2StatusOK, "") != nil {
			return
		}
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(out)))
		_, _ = str.Write(append(lenBuf[:], out...))
		_ = str.Close()
		str.CancelRead(0)

	case strings.HasPrefix(route, hy2RouteTCP):
		if !s.tc.Enabled {
			finish(hy2StatusForbidden, "forbidden")
			return
		}
		port, err := carrierAuthorizeTarget(s.tc, strings.TrimPrefix(route, hy2RouteTCP))
		if err != nil {
			finish(hy2StatusForbidden, "forbidden")
			return
		}
		target, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), 5*time.Second)
		if err != nil {
			finish(hy2StatusUnreachable, "unreachable")
			return
		}
		enableKeepAlive(target)
		if hy2WriteResponse(str, hy2StatusOK, "") != nil {
			_ = target.Close()
			hy2AbortStream(str)
			return
		}
		_ = str.SetDeadline(time.Time{})
		carrierPipe(&hy2Stream{s: str}, target, s.tc.SpeedLimitMBps)

	default:
		finish(hy2StatusBadRequest, "bad request")
	}
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

type hy2ClientConn struct {
	peer    ServerPeer
	tc      TunnelConfig
	logical *net.UDPAddr
	udp     net.PacketConn
	shaped  *hy2ShapedConn
	tr      *quic.Transport
	conn    *quic.Conn
	h3      *http3.ClientConn
	sessKey []byte
	once    sync.Once
}

func (c *hy2ClientConn) close() {
	c.once.Do(func() {
		if c.conn != nil {
			_ = c.conn.CloseWithError(0, "")
		}
		if c.tr != nil {
			_ = c.tr.Close()
		}
		if c.udp != nil {
			_ = c.udp.Close()
		}
	})
}

func (c *hy2ClientConn) alive() bool {
	return c.conn != nil && c.conn.Context().Err() == nil && c.sessKey != nil
}

// hy2DialQUIC establishes the obfuscated QUIC + HTTP/3 connection (no auth).
func hy2DialQUIC(ctx context.Context, peer ServerPeer, tc TunnelConfig) (*hy2ClientConn, error) {
	logical, err := net.ResolveUDPAddr("udp", net.JoinHostPort(strings.TrimSpace(peer.IP), strconv.Itoa(tc.ListenPort)))
	if err != nil {
		return nil, err
	}
	c := &hy2ClientConn{peer: peer, tc: tc, logical: logical}
	if hop := parseHy2PortHop(tc.Hy2PortHop); len(hop) > 0 {
		hc, err := newHy2HopClientConn(logical, hop)
		if err != nil {
			return nil, err
		}
		c.udp = hc
	} else {
		uc, err := net.ListenUDP("udp", nil)
		if err != nil {
			return nil, err
		}
		configureUDPSocketBuffers(uc)
		c.udp = uc
	}
	var pc net.PacketConn = c.udp
	if hy2ObfsEnabled(tc) {
		key, err := hy2SalamanderKey(peer)
		if err != nil {
			c.close()
			return nil, err
		}
		pc = newHy2SalamanderConn(pc, key)
	}
	c.shaped = newHy2ShapedConn(pc)
	c.tr = &quic.Transport{Conn: c.shaped}
	conn, err := c.tr.Dial(ctx, logical, carrierClientTLSConfig(peer, tc, []string{hy2ALPN}), hy2QUICConfig(tc))
	if err != nil {
		c.close()
		return nil, err
	}
	c.conn = conn
	c.h3 = (&http3.Transport{}).NewClientConn(conn)
	return c, nil
}

// authenticate performs POST /auth with token (status 233 = accepted).
func (c *hy2ClientConn) authenticate(ctx context.Context, token string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+carrierSNI(c.tc)+hy2AuthPath, http.NoBody)
	if err != nil {
		return err
	}
	req.Header.Set(hy2HdrAuth, token)
	req.Header.Set(hy2HdrCCRX, strconv.Itoa(hy2Mbps(c.tc.Hy2DownMbps)))
	req.Header.Set(hy2HdrPadding, hy2Padding())
	resp, err := c.h3.RoundTrip(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	_ = resp.Body.Close()
	if resp.StatusCode != hy2StatusAuthOK {
		return fmt.Errorf("%w: status %d", errHy2AuthRejected, resp.StatusCode)
	}
	key, err := carrierPeerAuthKey(c.peer)
	if err != nil {
		return err
	}
	c.sessKey = hy2SessionKey(key, token)

	// Client tx = min(own up, server's announced receive rate).
	tx := hy2Mbps(c.tc.Hy2UpMbps)
	if rx, err := strconv.Atoi(strings.TrimSpace(resp.Header.Get(hy2HdrCCRX))); err == nil && rx > 0 && (tx == 0 || rx < tx) {
		tx = hy2Mbps(rx)
	}
	c.shaped.setRate(c.logical, tx)
	return nil
}

func hy2Dial(ctx context.Context, peer ServerPeer, tc TunnelConfig) (*hy2ClientConn, error) {
	c, err := hy2DialQUIC(ctx, peer, tc)
	if err != nil {
		return nil, err
	}
	key, err := carrierPeerAuthKey(peer)
	if err != nil {
		c.close()
		return nil, err
	}
	tok, err := carrierSignToken(key, hy2AuthLabel, hy2AuthPurpose)
	if err != nil {
		c.close()
		return nil, err
	}
	if err := c.authenticate(ctx, tok); err != nil {
		c.close()
		return nil, err
	}
	return c, nil
}

// openStream opens a 0x401 stream for route with the given MAC key and
// returns it after reading the server's status.
func (c *hy2ClientConn) openStreamWithKey(ctx context.Context, route string, sessKey []byte, extra []byte) (*quic.Stream, byte, error) {
	str, err := c.conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, 0, err
	}
	_ = str.SetDeadline(time.Now().Add(10 * time.Second))
	msg := hy2EncodeRequest(route, hy2StreamMAC(sessKey, route, str.StreamID()))
	msg = append(msg, extra...)
	if _, err := str.Write(msg); err != nil {
		hy2AbortStream(str)
		return nil, 0, err
	}
	status, _, err := hy2ReadResponse(str)
	if err != nil {
		hy2AbortStream(str)
		return nil, 0, err
	}
	return str, status, nil
}

func (c *hy2ClientConn) openStream(ctx context.Context, route string, extra []byte) (*quic.Stream, byte, error) {
	return c.openStreamWithKey(ctx, route, c.sessKey, extra)
}

var (
	hy2ClientsMu sync.Mutex
	hy2Clients   = make(map[string]*hy2ClientConn)
	hy2DialLocks sync.Map // key -> *sync.Mutex
)

func hy2ClientKey(peer ServerPeer, tc TunnelConfig) string {
	return strings.Join([]string{
		peer.ID, strings.TrimSpace(peer.IP), strconv.Itoa(tc.ListenPort), carrierSNI(tc), peerPin(peer, tc),
		strconv.FormatBool(hy2ObfsEnabled(tc)), strings.TrimSpace(tc.Hy2PortHop),
		strconv.Itoa(tc.Hy2UpMbps), strconv.Itoa(tc.Hy2DownMbps), strconv.Itoa(tc.StreamLimit),
	}, "|")
}

// hy2GetClient returns a live authenticated pooled connection, dialing if needed.
func hy2GetClient(ctx context.Context, peer ServerPeer, tc TunnelConfig) (*hy2ClientConn, error) {
	key := hy2ClientKey(peer, tc)
	lk, _ := hy2DialLocks.LoadOrStore(key, &sync.Mutex{})
	mu := lk.(*sync.Mutex)
	mu.Lock()
	defer mu.Unlock()

	hy2ClientsMu.Lock()
	c := hy2Clients[key]
	hy2ClientsMu.Unlock()
	if c != nil && c.alive() {
		return c, nil
	}
	if c != nil {
		c.close()
	}
	nc, err := hy2Dial(ctx, peer, tc)
	if err != nil {
		hy2ClientsMu.Lock()
		if hy2Clients[key] == c {
			delete(hy2Clients, key)
		}
		hy2ClientsMu.Unlock()
		return nil, err
	}
	hy2ClientsMu.Lock()
	// Drop pooled connections of this peer built from an older config.
	for k, old := range hy2Clients {
		if old.peer.ID == peer.ID && k != key {
			old.close()
			delete(hy2Clients, k)
		}
	}
	hy2Clients[key] = nc
	hy2ClientsMu.Unlock()
	return nc, nil
}

func stopHysteriaPeerResources(peerID string) {
	hy2ClientsMu.Lock()
	defer hy2ClientsMu.Unlock()
	for k, c := range hy2Clients {
		if c.peer.ID == peerID {
			c.close()
			delete(hy2Clients, k)
		}
	}
}

func hy2StatusError(status byte) error {
	switch status {
	case hy2StatusUnauthorized:
		return errors.New("hysteria2 stream unauthenticated")
	case hy2StatusForbidden:
		return errors.New("hysteria2 stream rejected: forbidden")
	case hy2StatusUnreachable:
		return errors.New("hysteria2 target unreachable")
	default:
		return fmt.Errorf("hysteria2 stream failed: status %d", status)
	}
}

func forwardHysteriaTraffic(client net.Conn, peer ServerPeer, tc TunnelConfig, targetPort string) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	c, err := hy2GetClient(ctx, peer, tc)
	if err != nil {
		_ = client.Close()
		return
	}
	str, status, err := c.openStream(ctx, hy2RouteTCP+strings.TrimSpace(targetPort), nil)
	if err != nil {
		if !c.alive() {
			c.close()
		}
		_ = client.Close()
		return
	}
	if status != hy2StatusOK {
		_ = str.Close()
		str.CancelRead(0)
		_ = client.Close()
		return
	}
	_ = str.SetDeadline(time.Time{})
	carrierPipe(&hy2Stream{s: str}, client, tc.SpeedLimitMBps)
}

func probeHysteria(peer ServerPeer, tc TunnelConfig, _ string) MethodResult {
	start := time.Now()
	err := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		c, err := hy2Dial(ctx, peer, tc)
		if err != nil {
			return err
		}
		defer c.close()
		str, status, err := c.openStream(ctx, hy2RouteProbe, nil)
		if err != nil {
			return err
		}
		defer hy2AbortStream(str)
		if status != hy2StatusOK {
			return hy2StatusError(status)
		}
		ping := make([]byte, hy2ProbePingBytes)
		_, _ = rand.Read(ping)
		if _, err := str.Write(ping); err != nil {
			return err
		}
		pong := make([]byte, hy2ProbePingBytes)
		if _, err := io.ReadFull(str, pong); err != nil {
			return err
		}
		if !bytes.Equal(ping, pong) {
			return errors.New("probe echo mismatch")
		}
		return nil
	}()
	return carrierProbeResult(tc, start, err)
}

// hy2SyncExchange sends raw (a JSON SyncPacket) on a sync stream.
func hy2SyncExchange(ctx context.Context, c *hy2ClientConn, raw []byte) (byte, *SyncResponse, error) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(raw)))
	str, status, err := c.openStream(ctx, hy2RouteSync, append(lenBuf[:], raw...))
	if err != nil {
		return 0, nil, err
	}
	defer func() {
		_ = str.Close()
		str.CancelRead(0)
	}()
	if status != hy2StatusOK {
		return status, nil, nil
	}
	if _, err := io.ReadFull(str, lenBuf[:]); err != nil {
		return status, nil, err
	}
	n := binary.BigEndian.Uint32(lenBuf[:])
	if n == 0 || n > hy2MaxSyncBody {
		return status, nil, errors.New("hy2: invalid sync response length")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(str, body); err != nil {
		return status, nil, err
	}
	var sr SyncResponse
	if err := json.Unmarshal(body, &sr); err != nil {
		return status, nil, err
	}
	return status, &sr, nil
}

func pushHysteriaParitySync(peer ServerPeer, tc TunnelConfig, latencyMS int64) bool {
	raw, err := json.Marshal(carrierBuildSyncPacket(peer, tc, latencyMS))
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	c, err := hy2GetClient(ctx, peer, tc)
	if err != nil {
		return false
	}
	status, sr, err := hy2SyncExchange(ctx, c, raw)
	if err != nil {
		if !c.alive() {
			c.close()
		}
		return false
	}
	if status != hy2StatusOK || sr == nil || !sr.OK {
		return false
	}
	applySyncResponseToPeer(peer.ID, *sr)
	return true
}
