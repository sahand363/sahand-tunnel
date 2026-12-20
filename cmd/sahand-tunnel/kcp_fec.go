package main

// Method 31 — UDP + KCP + FEC. EXPERIMENTAL, off by default, never chosen by
// automatic method selection.
//
// A reliable, ordered, latency-first transport over plain UDP, in the spirit
// of BackPack's documented "UDP + KCP + FEC" transport (clean-room, no
// BackPack code): github.com/xtaci/kcp-go (MIT) for ARQ and its
// Reed-Solomon FEC (klauspost/reedsolomon, MIT), smux on top.
//
//   - Always-on forward error correction: every group of D data packets is
//     followed by P parity packets (kcp_fec "D:P", default 10:3), so the
//     receiver repairs up to P lost packets per group at once instead of
//     waiting a round trip for a retransmission. Both ends use the value the
//     Master syncs, so they always match.
//   - Latency first, the same for every session: NoDelay, 10 ms tick,
//     fast resend after 2 duplicate ACKs, KCP congestion window OFF,
//     immediate ACKs, 1024-packet windows. That spends bandwidth to keep the
//     ping steady; it is not a fair-share bulk transport.
//   - Every datagram (KCP packet or FEC shard) is sealed with
//     XChaCha20-Poly1305 under a key derived from the pairing secret
//     (derivePeerSubKey, label below) with a random 24-byte nonce and the
//     direction bound into the AAD. A wrong key means silence: datagrams
//     that do not authenticate are dropped without any answer.
//   - Every smux stream carries its own one-time HMAC token, and forwards
//     only to the method's Forwarding Ports (bp_streams.go).
//
// Method 33 (TCP + PCK) runs this exact stack over TCP-looking segments
// instead of UDP datagrams (pck.go).

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	kcpfecMethodID  = 31
	kcpfecAuthLabel = "kcpfec"
	kcpfecAEADLabel = "kcpfec-datagram-aead-v1"

	kcpfecDefaultFEC  = "10:3"
	kcpfecMaxShards   = 64
	kcpfecMTU         = 1200 // KCP MTU; + FEC header + 40 B AEAD stays below 1280
	kcpfecWindow      = 1024
	kcpfecSocketBytes = 8 * 1024 * 1024
)

// kcpfecPacketConnHook lets tests wrap the raw datagram socket of both ends
// (packet loss simulation). nil in production.
var kcpfecPacketConnHook func(pc net.PacketConn, server bool) net.PacketConn

// parseKCPFEC parses "D:P" (also "D/P"). FEC is always on: P ≥ 1.
func parseKCPFEC(s string) (data, parity int, err error) {
	s = strings.TrimSpace(s)
	if s == "" {
		s = kcpfecDefaultFEC
	}
	a, b, ok := strings.Cut(strings.ReplaceAll(s, "/", ":"), ":")
	if !ok {
		return 0, 0, fmt.Errorf("kcp_fec %q: expected data:parity, e.g. 10:3", s)
	}
	data, e1 := strconv.Atoi(strings.TrimSpace(a))
	parity, e2 := strconv.Atoi(strings.TrimSpace(b))
	if e1 != nil || e2 != nil || data < 1 || parity < 1 || data > kcpfecMaxShards || parity > kcpfecMaxShards {
		return 0, 0, fmt.Errorf("kcp_fec %q: data and parity must be 1..%d", s, kcpfecMaxShards)
	}
	return data, parity, nil
}

// kcpfecShards returns the tunnel's FEC ratio, falling back to the default.
func kcpfecShards(tc TunnelConfig) (int, int) {
	d, p, err := parseKCPFEC(tc.KCPFEC)
	if err != nil {
		d, p, _ = parseKCPFEC(kcpfecDefaultFEC)
	}
	return d, p
}

func kcpfecConfigure(s *kcp.UDPSession) {
	s.SetStreamMode(true)
	s.SetWriteDelay(false)
	s.SetNoDelay(1, 10, 2, 1) // nodelay, 10 ms interval, fast resend 2, no congestion window
	s.SetACKNoDelay(true)
	s.SetWindowSize(kcpfecWindow, kcpfecWindow)
	s.SetMtu(kcpfecMTU)
}

func bpPeerSubKey(peer ServerPeer, label string) ([]byte, error) {
	stateMu.RLock()
	cfg := appCfg
	stateMu.RUnlock()
	return derivePeerSubKey(cfg, peer, label)
}

// ---------------------------------------------------------------------------
// Datagram AEAD
// ---------------------------------------------------------------------------

const (
	bpDirClientToServer byte = 0x01
	bpDirServerToClient byte = 0x02
)

// kcpfecAEADDropped counts inbound datagrams that failed authentication.
var kcpfecAEADDropped atomic.Uint64

// bpAEADPacketConn seals every outgoing datagram as
// nonce(24) || XChaCha20-Poly1305(datagram), AAD = label || direction, and
// silently drops every inbound datagram that does not authenticate.
type bpAEADPacketConn struct {
	net.PacketConn
	aead    cipher.AEAD
	sendAAD []byte
	recvAAD []byte

	rmu  sync.Mutex
	rbuf []byte
}

func newBPAEADPacketConn(inner net.PacketConn, key []byte, label string, server bool) (*bpAEADPacketConn, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	send, recv := bpDirClientToServer, bpDirServerToClient
	if server {
		send, recv = bpDirServerToClient, bpDirClientToServer
	}
	return &bpAEADPacketConn{
		PacketConn: inner,
		aead:       aead,
		sendAAD:    append([]byte(label), send),
		recvAAD:    append([]byte(label), recv),
		rbuf:       make([]byte, 64*1024),
	}, nil
}

func (c *bpAEADPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	ns := c.aead.NonceSize()
	out := make([]byte, ns, ns+len(p)+c.aead.Overhead())
	if _, err := rand.Read(out[:ns]); err != nil {
		return 0, err
	}
	out = c.aead.Seal(out, out[:ns], p, c.sendAAD)
	if _, err := c.PacketConn.WriteTo(out, addr); err != nil {
		if errors.Is(err, net.ErrClosed) {
			return 0, err
		}
		// A send error on a datagram socket (EPERM from a firewall DROP in
		// OUTPUT, ENOBUFS under a burst, EHOSTUNREACH while a route flaps,
		// a raw-socket error for method 33) is transient: treat it as one
		// lost datagram. Returning it would make kcp-go close the whole
		// session for good (notifyWriteError), so every stream on it would
		// hang until the smux keepalive gives up.
		bpTxDropped.Add(1)
		return len(p), nil
	}
	return len(p), nil
}

// bpTxDropped counts outgoing datagrams whose send failed and were treated as
// lost (methods 31 and 33).
var bpTxDropped atomic.Uint64

func (c *bpAEADPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	ns := c.aead.NonceSize()
	for {
		n, addr, err := c.PacketConn.ReadFrom(c.rbuf)
		if err != nil {
			return 0, addr, err
		}
		if n < ns+c.aead.Overhead() {
			kcpfecAEADDropped.Add(1)
			continue
		}
		pt, err := c.aead.Open(c.rbuf[ns:ns], c.rbuf[:ns], c.rbuf[ns:n], c.recvAAD) // in place
		if err != nil {
			kcpfecAEADDropped.Add(1)
			continue
		}
		return copy(p, pt), addr, nil
	}
}

// ---------------------------------------------------------------------------
// Generic KCP carrier (UDP for 31, PCK segments for 33)
// ---------------------------------------------------------------------------

type kcpCarrier struct {
	methodID  int
	authLabel string
	aeadLabel string
	// listen opens the server-side datagram socket on tc.ListenPort.
	listen func(peer ServerPeer, tc TunnelConfig) (net.PacketConn, error)
	// dial opens a client-side datagram socket and returns the server address.
	dial func(peer ServerPeer, tc TunnelConfig) (net.PacketConn, net.Addr, error)
}

// kcpServerListener closes the KCP listener, its datagram socket and every
// served session together.
type kcpServerListener struct {
	*kcp.Listener
	pc   net.PacketConn
	srv  *bpServer
	once sync.Once
}

func (l *kcpServerListener) Close() error {
	err := l.Listener.Close()
	l.once.Do(func() {
		l.srv.shutdown()
		_ = l.pc.Close()
	})
	return err
}

func (kc *kcpCarrier) startServer(peer ServerPeer, tc TunnelConfig) (net.Listener, error) {
	key, err := bpPeerSubKey(peer, kc.aeadLabel)
	if err != nil {
		return nil, err
	}
	pc, err := kc.listen(peer, tc)
	if err != nil {
		return nil, err
	}
	sealed, err := newBPAEADPacketConn(pc, key, kc.aeadLabel, true)
	if err != nil {
		_ = pc.Close()
		return nil, err
	}
	d, p := kcpfecShards(tc)
	kl, err := kcp.ServeConn(nil, d, p, sealed) // no KCP crypt: the AEAD is done by sealed
	if err != nil {
		_ = pc.Close()
		return nil, err
	}
	srv := newBPServer(peer, tc, kc.authLabel)
	ln := &kcpServerListener{Listener: kl, pc: pc, srv: srv}
	go func() {
		for {
			sess, err := kl.AcceptKCP()
			if err != nil {
				return
			}
			kcpfecConfigure(sess)
			remote := ""
			if ra := sess.RemoteAddr(); ra != nil {
				remote = ra.String()
			}
			go srv.serveConn(sess, extractHostOnly(remote))
		}
	}()
	return ln, nil
}

func extractHostOnly(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

// dialConn is the bpDialFunc of the carrier: a new KCP session (no
// rotation; a dead one is replaced when the smux keepalive gives up or a
// stream header times out).
func (kc *kcpCarrier) dialConn(peer ServerPeer, tc TunnelConfig, _ time.Duration) (io.ReadWriteCloser, time.Duration, error) {
	key, err := bpPeerSubKey(peer, kc.aeadLabel)
	if err != nil {
		return nil, 0, err
	}
	pc, raddr, err := kc.dial(peer, tc)
	if err != nil {
		return nil, 0, err
	}
	sealed, err := newBPAEADPacketConn(pc, key, kc.aeadLabel, false)
	if err != nil {
		_ = pc.Close()
		return nil, 0, err
	}
	var cb [4]byte
	if _, err := rand.Read(cb[:]); err != nil {
		_ = pc.Close()
		return nil, 0, err
	}
	d, p := kcpfecShards(tc)
	sess, err := kcp.NewConn4(binary.LittleEndian.Uint32(cb[:]), raddr, nil, d, p, true, sealed)
	if err != nil {
		_ = pc.Close()
		return nil, 0, err
	}
	kcpfecConfigure(sess)
	return sess, 0, nil
}

// ---------------------------------------------------------------------------
// Method 31: plain UDP datagrams
// ---------------------------------------------------------------------------

func kcpfecListenUDP(_ ServerPeer, tc TunnelConfig) (net.PacketConn, error) {
	uc, err := net.ListenUDP("udp", &net.UDPAddr{Port: tc.ListenPort})
	if err != nil {
		return nil, err
	}
	_ = uc.SetReadBuffer(kcpfecSocketBytes)
	_ = uc.SetWriteBuffer(kcpfecSocketBytes)
	var pc net.PacketConn = uc
	if h := kcpfecPacketConnHook; h != nil {
		pc = h(pc, true)
	}
	return pc, nil
}

func kcpfecDialUDP(peer ServerPeer, tc TunnelConfig) (net.PacketConn, net.Addr, error) {
	host := strings.TrimSpace(peer.IP)
	if host == "" {
		return nil, nil, errors.New("remote IP missing")
	}
	raddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, strconv.Itoa(tc.ListenPort)))
	if err != nil {
		return nil, nil, err
	}
	network := "udp4"
	if raddr.IP.To4() == nil {
		network = "udp6"
	}
	uc, err := net.ListenUDP(network, nil)
	if err != nil {
		return nil, nil, err
	}
	_ = uc.SetReadBuffer(kcpfecSocketBytes)
	_ = uc.SetWriteBuffer(kcpfecSocketBytes)
	var pc net.PacketConn = uc
	if h := kcpfecPacketConnHook; h != nil {
		pc = h(pc, false)
	}
	return pc, raddr, nil
}

var kcpfecCarrier = &kcpCarrier{
	methodID:  kcpfecMethodID,
	authLabel: kcpfecAuthLabel,
	aeadLabel: kcpfecAEADLabel,
	listen:    kcpfecListenUDP,
	dial:      kcpfecDialUDP,
}

func startKCPFECServerListener(peer ServerPeer, tc TunnelConfig) (net.Listener, error) {
	return kcpfecCarrier.startServer(peer, tc)
}

func startKCPFECPeerListeners(peer ServerPeer, tc TunnelConfig, bindEntries bool) []net.Listener {
	var out []net.Listener
	if ln, err := startKCPFECServerListener(peer, tc); err == nil {
		out = append(out, ln)
	}
	return append(out, bpBindEntries(peer, tc, bindEntries)...)
}

func forwardKCPFECTraffic(client net.Conn, peer ServerPeer, tc TunnelConfig, targetPort string) {
	bpForwardTraffic(kcpfecAuthLabel, kcpfecCarrier.dialConn, client, peer, tc, targetPort)
}

func probeKCPFEC(peer ServerPeer, tc TunnelConfig, _ string) MethodResult {
	return bpProbe(kcpfecAuthLabel, kcpfecCarrier.dialConn, peer, tc)
}

func pushKCPFECParitySync(peer ServerPeer, tc TunnelConfig, latencyMS int64) bool {
	return bpPushParitySync(kcpfecAuthLabel, kcpfecCarrier.dialConn, peer, tc, latencyMS)
}

func stopKCPFECPeerResources(peerID string) {
	stopBPPeerSessions(kcpfecAuthLabel, peerID)
}
