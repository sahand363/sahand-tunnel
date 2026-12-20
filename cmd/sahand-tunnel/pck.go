package main

// Method 33 — TCP + PCK (raw segments). EXPERIMENTAL, off by default, never
// chosen by automatic method selection. Linux + root (CAP_NET_RAW) only.
//
// Clean-room implementation inspired by the documented behaviour of
// BackPack's "TCP + PCK" transport; no BackPack code is used.
//
// The kernel's TCP stack is not used at all. Segments that look like those of
// an established TCP connection are built in userspace and read straight off
// the network device:
//
//   - receive: an AF_PACKET (SOCK_DGRAM, ETH_P_IP) socket with a classic BPF
//     filter for "TCP to my port". A packet socket taps the driver, upstream
//     of connection tracking, netfilter and reverse-path filtering;
//   - send: a raw IPPROTO_RAW socket (IP header built here). The source
//     address is this machine's real address and the ports are real:
//     NOTHING IS FORGED. Only the kernel connection state is missing (no
//     handshake, no socket);
//   - every segment carries a timestamps option (TSval/TSecr), sequence and
//     acknowledgement numbers that track the bytes actually exchanged in each
//     direction, a normal window, and the flag pattern of pck_flags
//     (PA | A | PA,A | PA,A,PA,PAU, cycled per segment);
//   - since the kernel has no socket on these ports it would answer every
//     segment with a RST; like SAHAND-RAW (24) narrow iptables rules are
//     installed while the method runs and removed when it stops:
//       filter OUTPUT     -p tcp --sport P --tcp-flags RST RST -j DROP
//       raw    PREROUTING -p tcp --dport P -j NOTRACK
//       raw    OUTPUT     -p tcp --sport P -j NOTRACK
//     all tagged with the comment "sahand-pck-P". Without iptables the
//     method still starts (and logs it) but kernel RSTs will make it flaky.
//
// Above the segment layer runs exactly the stack of method 31: KCP
// (nodelay, 10 ms, no congestion window) with always-on Reed-Solomon FEC,
// every datagram sealed with XChaCha20-Poly1305 under a key derived from the
// pairing secret, smux with a per-stream one-time HMAC token and Forwarding
// Ports enforcement.

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	pckMethodID     = 33
	pckAuthLabel    = "pck"
	pckAEADLabel    = "pck-datagram-aead-v1"
	pckDefaultFlags = "PA"

	pckTCPHeaderLen = 32 // 20 + NOP NOP TS(10)
	pckIPHeaderLen  = 20
	pckWindow       = 64240
	pckMaxSegment   = 1460
)

// pckLink moves whole IPv4 packets. The Linux implementation is in
// pck_linux.go; tests use an in-memory link (no root needed).
type pckLink interface {
	Send(pkt []byte, dst net.IP) error
	// Recv returns one inbound IPv4 packet addressed to the link's port
	// (it may return others; the caller filters).
	Recv(buf []byte) (int, error)
	Close() error
}

// pckLinkFactory opens the link for local port; replaced by tests.
var pckLinkFactory = openPCKSystemLink

// pckSkipFirewallForTest disables the iptables rules (tests).
var pckSkipFirewallForTest atomic.Bool

// ---------------------------------------------------------------------------
// Flag patterns
// ---------------------------------------------------------------------------

const (
	tcpFlagFIN byte = 0x01
	tcpFlagSYN byte = 0x02
	tcpFlagRST byte = 0x04
	tcpFlagPSH byte = 0x08
	tcpFlagACK byte = 0x10
	tcpFlagURG byte = 0x20
)

// parsePCKFlags parses a comma list of flag sets made of P, A, U
// (every set must contain A: data segments of an established connection).
func parsePCKFlags(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		s = pckDefaultFlags
	}
	var out []byte
	for _, part := range strings.Split(strings.ToUpper(s), ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		var f byte
		for _, ch := range part {
			switch ch {
			case 'P':
				f |= tcpFlagPSH
			case 'A':
				f |= tcpFlagACK
			case 'U':
				f |= tcpFlagURG
			default:
				return nil, fmt.Errorf("pck_flags: unknown flag %q in %q (use P, A, U)", ch, part)
			}
		}
		if f&tcpFlagACK == 0 {
			return nil, fmt.Errorf("pck_flags: %q must include A", part)
		}
		out = append(out, f)
	}
	if len(out) == 0 || len(out) > 16 {
		return nil, errors.New("pck_flags: 1..16 flag sets")
	}
	return out, nil
}

func pckFlagsFor(tc TunnelConfig) []byte {
	f, err := parsePCKFlags(tc.PCKFlags)
	if err != nil {
		f, _ = parsePCKFlags(pckDefaultFlags)
	}
	return f
}

// ---------------------------------------------------------------------------
// Segment encoding
// ---------------------------------------------------------------------------

type pckSegment struct {
	SrcIP, DstIP     net.IP
	SrcPort, DstPort uint16
	Seq, Ack         uint32
	Flags            byte
	Window           uint16
	TSVal, TSEcr     uint32
	Payload          []byte
}

func ipv4HeaderChecksum(h []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(h); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(h[i:]))
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// encodePCKPacket builds IPv4 header + TCP header (with timestamps) + payload.
func encodePCKPacket(s pckSegment, ipID uint16) ([]byte, error) {
	src, dst := s.SrcIP.To4(), s.DstIP.To4()
	if src == nil || dst == nil {
		return nil, errors.New("pck: IPv4 addresses required")
	}
	if len(s.Payload) > pckMaxSegment {
		return nil, errors.New("pck: payload larger than one segment")
	}
	total := pckIPHeaderLen + pckTCPHeaderLen + len(s.Payload)
	pkt := make([]byte, total)
	ip := pkt[:pckIPHeaderLen]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(total))
	binary.BigEndian.PutUint16(ip[4:], ipID)
	binary.BigEndian.PutUint16(ip[6:], 0x4000) // DF
	ip[8] = 64
	ip[9] = 6
	copy(ip[12:16], src)
	copy(ip[16:20], dst)
	binary.BigEndian.PutUint16(ip[10:], ipv4HeaderChecksum(ip))

	tcp := pkt[pckIPHeaderLen:]
	binary.BigEndian.PutUint16(tcp[0:], s.SrcPort)
	binary.BigEndian.PutUint16(tcp[2:], s.DstPort)
	binary.BigEndian.PutUint32(tcp[4:], s.Seq)
	binary.BigEndian.PutUint32(tcp[8:], s.Ack)
	tcp[12] = (pckTCPHeaderLen / 4) << 4
	tcp[13] = s.Flags
	w := s.Window
	if w == 0 {
		w = pckWindow
	}
	binary.BigEndian.PutUint16(tcp[14:], w)
	tcp[20], tcp[21], tcp[22], tcp[23] = 1, 1, 8, 10 // NOP NOP TS len 10
	binary.BigEndian.PutUint32(tcp[24:], s.TSVal)
	binary.BigEndian.PutUint32(tcp[28:], s.TSEcr)
	copy(tcp[pckTCPHeaderLen:], s.Payload)
	binary.BigEndian.PutUint16(tcp[16:], computeRFC1071TCPChecksum(src, dst, tcp))
	return pkt, nil
}

// decodePCKPacket parses an inbound IPv4 + TCP packet and verifies both
// checksums. Fragments, RST and SYN segments are rejected.
func decodePCKPacket(pkt []byte) (pckSegment, error) {
	var s pckSegment
	if len(pkt) < pckIPHeaderLen+20 || pkt[0]>>4 != 4 {
		return s, errors.New("pck: not IPv4")
	}
	ihl := int(pkt[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(pkt[2:]))
	if ihl < 20 || total < ihl+20 || total > len(pkt) || pkt[9] != 6 {
		return s, errors.New("pck: not a TCP packet")
	}
	if binary.BigEndian.Uint16(pkt[6:])&0x3fff != 0 {
		return s, errors.New("pck: fragment")
	}
	if !validIPv4HeaderChecksum(pkt[:ihl]) {
		return s, errors.New("pck: bad IP checksum")
	}
	s.SrcIP = cloneIP(net.IP(pkt[12:16]))
	s.DstIP = cloneIP(net.IP(pkt[16:20]))
	tcp := pkt[ihl:total]
	off := int(tcp[12]>>4) * 4
	if off < 20 || off > len(tcp) {
		return s, errors.New("pck: bad TCP offset")
	}
	csum := binary.BigEndian.Uint16(tcp[16:])
	vc := append([]byte(nil), tcp...)
	vc[16], vc[17] = 0, 0
	if computeRFC1071TCPChecksum(s.SrcIP, s.DstIP, vc) != csum {
		return s, errors.New("pck: bad TCP checksum")
	}
	s.SrcPort = binary.BigEndian.Uint16(tcp[0:])
	s.DstPort = binary.BigEndian.Uint16(tcp[2:])
	s.Seq = binary.BigEndian.Uint32(tcp[4:])
	s.Ack = binary.BigEndian.Uint32(tcp[8:])
	s.Flags = tcp[13]
	s.Window = binary.BigEndian.Uint16(tcp[14:])
	if s.Flags&(tcpFlagRST|tcpFlagSYN) != 0 {
		return s, errors.New("pck: RST/SYN ignored")
	}
	for opts := tcp[20:off]; len(opts) > 0; {
		switch opts[0] {
		case 0:
			opts = nil
		case 1:
			opts = opts[1:]
		default:
			if len(opts) < 2 || int(opts[1]) < 2 || int(opts[1]) > len(opts) {
				opts = nil
				continue
			}
			if opts[0] == 8 && opts[1] == 10 {
				s.TSVal = binary.BigEndian.Uint32(opts[2:])
				s.TSEcr = binary.BigEndian.Uint32(opts[6:])
			}
			opts = opts[opts[1]:]
		}
	}
	s.Payload = append([]byte(nil), tcp[off:]...)
	return s, nil
}

// ---------------------------------------------------------------------------
// net.PacketConn over the segment link (one pseudo connection per remote)
// ---------------------------------------------------------------------------

type pckFlow struct {
	localIP net.IP
	sndNxt  uint32
	rcvNxt  uint32
	tsRec   uint32
	flagIdx int
	seen    time.Time // last packet in either direction (idle flows are pruned)
}

// pckFlowIdle / pckFlowPruneAt: the Master opens every session from a new
// ephemeral port, so the server side would otherwise keep one flow per old
// session forever.
const (
	pckFlowIdle    = 10 * time.Minute
	pckFlowPruneAt = 64
)

type pckConn struct {
	link      pckLink
	localIP   net.IP // nil: use the inbound packet's destination
	localPort uint16
	peerIP    net.IP // optional source filter
	flags     []byte
	tsBase    time.Time
	tsOffset  uint32
	fw        *pckFirewall

	mu    sync.Mutex
	flows map[string]*pckFlow

	closed atomic.Bool
	rbuf   []byte
}

func randomU32() uint32 {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint32(b[:])
}

func newPCKConn(link pckLink, localIP net.IP, localPort uint16, peerIP net.IP, flags []byte, fw *pckFirewall) *pckConn {
	return &pckConn{
		link: link, localIP: cloneIP(localIP.To4()), localPort: localPort, peerIP: cloneIP(peerIP),
		flags: flags, tsBase: time.Now(), tsOffset: randomU32(), fw: fw,
		flows: make(map[string]*pckFlow), rbuf: make([]byte, 64*1024),
	}
}

func (c *pckConn) tsNow() uint32 {
	return c.tsOffset + uint32(time.Since(c.tsBase)/time.Millisecond)
}

func (c *pckConn) flowLocked(key string) *pckFlow {
	now := time.Now()
	f, ok := c.flows[key]
	if !ok {
		if len(c.flows) >= pckFlowPruneAt {
			for k, old := range c.flows {
				if now.Sub(old.seen) > pckFlowIdle {
					delete(c.flows, k)
				}
			}
		}
		f = &pckFlow{sndNxt: randomU32(), localIP: c.localIP}
		c.flows[key] = f
	}
	f.seen = now
	return f
}

func (c *pckConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		if c.closed.Load() {
			return 0, nil, net.ErrClosed
		}
		n, err := c.link.Recv(c.rbuf)
		if err != nil {
			if c.closed.Load() {
				return 0, nil, net.ErrClosed
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return 0, nil, err
		}
		s, err := decodePCKPacket(c.rbuf[:n])
		if err != nil || s.DstPort != c.localPort || len(s.Payload) == 0 {
			continue
		}
		if len(c.peerIP) > 0 && !c.peerIP.IsLoopback() && !s.SrcIP.Equal(c.peerIP) {
			continue
		}
		addr := &net.UDPAddr{IP: s.SrcIP, Port: int(s.SrcPort)}
		c.mu.Lock()
		f := c.flowLocked(addr.String())
		if f.localIP == nil {
			f.localIP = cloneIP(s.DstIP)
		}
		if end := s.Seq + uint32(len(s.Payload)); int32(end-f.rcvNxt) > 0 || f.rcvNxt == 0 {
			f.rcvNxt = end
		}
		f.tsRec = s.TSVal
		c.mu.Unlock()
		return copy(p, s.Payload), addr, nil
	}
}

func (c *pckConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	ua, ok := addr.(*net.UDPAddr)
	if !ok || ua.IP.To4() == nil {
		return 0, errors.New("pck: IPv4 destination required")
	}
	c.mu.Lock()
	f := c.flowLocked(ua.String())
	src := f.localIP
	if src == nil {
		src = resolveOutboundInterfaceIP(ua.IP.String())
		f.localIP = src
	}
	flags := c.flags[f.flagIdx%len(c.flags)]
	f.flagIdx++
	seg := pckSegment{
		SrcIP: src, DstIP: ua.IP, SrcPort: c.localPort, DstPort: uint16(ua.Port),
		Seq: f.sndNxt, Ack: f.rcvNxt, Flags: flags, TSVal: c.tsNow(), TSEcr: f.tsRec, Payload: p,
	}
	f.sndNxt += uint32(len(p))
	c.mu.Unlock()
	pkt, err := encodePCKPacket(seg, uint16(randomU32()))
	if err != nil {
		return 0, err
	}
	if err := c.link.Send(pkt, ua.IP); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *pckConn) Close() error {
	if c.closed.Swap(true) {
		return nil
	}
	err := c.link.Close()
	c.fw.release()
	return err
}

func (c *pckConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: c.localIP, Port: int(c.localPort)}
}
func (c *pckConn) SetDeadline(time.Time) error      { return nil }
func (c *pckConn) SetReadDeadline(time.Time) error  { return nil }
func (c *pckConn) SetWriteDeadline(time.Time) error { return nil }

// ---------------------------------------------------------------------------
// iptables rules (RST suppression + NOTRACK)
// ---------------------------------------------------------------------------

type pckFirewall struct {
	port  int
	rules [][]string
}

func pckRules(port int) [][]string {
	p := strconv.Itoa(port)
	tag := "sahand-pck-" + p
	return [][]string{
		{"-t", "filter", "OUTPUT", "-p", "tcp", "--sport", p, "--tcp-flags", "RST", "RST", "-m", "comment", "--comment", tag, "-j", "DROP"},
		{"-t", "raw", "PREROUTING", "-p", "tcp", "--dport", p, "-m", "comment", "--comment", tag, "-j", "NOTRACK"},
		{"-t", "raw", "OUTPUT", "-p", "tcp", "--sport", p, "-m", "comment", "--comment", tag, "-j", "NOTRACK"},
	}
}

func iptablesArgs(op string, rule []string) []string {
	// rule = -t <table> <chain> <spec...>
	return append([]string{rule[0], rule[1], op, rule[2]}, rule[3:]...)
}

// The ports whose rules this process installed are also kept in a small
// state file next to config.json, so rules left behind by a crash or a
// SIGKILL are removed the next time method 33 starts (the Master's ports are
// ephemeral and would otherwise pile up, 3 rules per session, forever), and
// SIGINT/SIGTERM (systemctl stop/restart) removes them before the process
// exits.
var (
	pckFwMu     sync.Mutex
	pckFwActive = map[*pckFirewall]struct{}{}
	pckFwInit   sync.Once
)

func pckFirewallStateFile() string {
	return filepath.Join(filepath.Dir(configPath()), "pck-firewall-ports")
}

// pckWriteStateLocked rewrites the state file from pckFwActive.
func pckWriteStateLocked() {
	var b strings.Builder
	for fw := range pckFwActive {
		if len(fw.rules) > 0 {
			b.WriteString(strconv.Itoa(fw.port))
			b.WriteByte('\n')
		}
	}
	path := pckFirewallStateFile()
	if b.Len() == 0 {
		_ = os.Remove(path)
		return
	}
	_ = os.WriteFile(path, []byte(b.String()), 0600)
}

// pckSweepStaleRules removes the rules of every port listed in the state
// file (left by an earlier run of this install that did not exit cleanly).
func pckSweepStaleRules() {
	data, err := os.ReadFile(pckFirewallStateFile())
	if err != nil {
		return
	}
	n := 0
	for _, line := range strings.Fields(string(data)) {
		port, err := strconv.Atoi(line)
		if err != nil || port <= 0 || port > 65535 {
			continue
		}
		for _, r := range pckRules(port) {
			for exec.Command("iptables", iptablesArgs("-D", r)...).Run() == nil {
				n++
			}
		}
	}
	_ = os.Remove(pckFirewallStateFile())
	if n > 0 {
		log.Printf("[method 33 TCP+PCK] removed %d stale iptables rules left by an earlier run", n)
	}
}

// releaseAllPCKFirewalls removes every rule this process installed.
func releaseAllPCKFirewalls() {
	pckFwMu.Lock()
	var all []*pckFirewall
	for fw := range pckFwActive {
		all = append(all, fw)
	}
	pckFwMu.Unlock()
	for _, fw := range all {
		fw.release()
	}
}

// acquirePCKFirewall installs the rules (only those not already present).
func acquirePCKFirewall(port int) *pckFirewall {
	fw := &pckFirewall{port: port}
	if pckSkipFirewallForTest.Load() || runtime.GOOS != "linux" {
		return fw
	}
	if _, err := exec.LookPath("iptables"); err != nil {
		log.Printf("[method 33 TCP+PCK] iptables not found: kernel RSTs are not suppressed on port %d, the tunnel will be unreliable", port)
		return fw
	}
	pckFwInit.Do(func() {
		pckSweepStaleRules()
		pckInstallSignalCleanup(releaseAllPCKFirewalls)
	})
	for _, r := range pckRules(port) {
		if exec.Command("iptables", iptablesArgs("-C", r)...).Run() == nil {
			continue
		}
		if err := exec.Command("iptables", iptablesArgs("-I", r)...).Run(); err != nil {
			log.Printf("[method 33 TCP+PCK] iptables rule failed on port %d: %v", port, err)
			continue
		}
		fw.rules = append(fw.rules, r)
	}
	if len(fw.rules) > 0 {
		pckFwMu.Lock()
		pckFwActive[fw] = struct{}{}
		pckWriteStateLocked()
		pckFwMu.Unlock()
	}
	return fw
}

func (fw *pckFirewall) release() {
	if fw == nil {
		return
	}
	pckFwMu.Lock()
	rules := fw.rules
	fw.rules = nil
	if _, ok := pckFwActive[fw]; ok {
		delete(pckFwActive, fw)
		pckWriteStateLocked()
	}
	pckFwMu.Unlock()
	for _, r := range rules {
		for exec.Command("iptables", iptablesArgs("-D", r)...).Run() == nil {
			// remove every copy (also leftovers of a crash)
		}
	}
}

// ---------------------------------------------------------------------------
// Carrier glue (KCP stack of method 31)
// ---------------------------------------------------------------------------

func pckListen(peer ServerPeer, tc TunnelConfig) (net.PacketConn, error) {
	if tc.ListenPort <= 0 || tc.ListenPort > 65535 {
		return nil, errors.New("pck: invalid listen port")
	}
	link, err := pckLinkFactory(uint16(tc.ListenPort))
	if err != nil {
		return nil, err
	}
	fw := acquirePCKFirewall(tc.ListenPort)
	return newPCKConn(link, nil, uint16(tc.ListenPort), net.ParseIP(strings.TrimSpace(peer.IP)), pckFlagsFor(tc), fw), nil
}

func pckDial(peer ServerPeer, tc TunnelConfig) (net.PacketConn, net.Addr, error) {
	ip := net.ParseIP(strings.TrimSpace(peer.IP)).To4()
	if ip == nil {
		return nil, nil, errors.New("pck: remote IPv4 address required")
	}
	port := allocateEphemeralRawTCPPort()
	link, err := pckLinkFactory(port)
	if err != nil {
		return nil, nil, err
	}
	fw := acquirePCKFirewall(int(port))
	local := resolveOutboundInterfaceIP(ip.String())
	pc := newPCKConn(link, local, port, ip, pckFlagsFor(tc), fw)
	return pc, &net.UDPAddr{IP: ip, Port: tc.ListenPort}, nil
}

var pckCarrier = &kcpCarrier{
	methodID:  pckMethodID,
	authLabel: pckAuthLabel,
	aeadLabel: pckAEADLabel,
	listen:    pckListen,
	dial:      pckDial,
}

func startPCKPeerListeners(peer ServerPeer, tc TunnelConfig, bindEntries bool) []net.Listener {
	var out []net.Listener
	ln, err := pckCarrier.startServer(peer, tc)
	if err == nil {
		out = append(out, ln)
	} else if tc.Enabled {
		log.Printf("[method 33 TCP+PCK] cannot start on port %d: %v", tc.ListenPort, err)
	}
	return append(out, bpBindEntries(peer, tc, bindEntries)...)
}

func forwardPCKTraffic(client net.Conn, peer ServerPeer, tc TunnelConfig, targetPort string) {
	bpForwardTraffic(pckAuthLabel, pckCarrier.dialConn, client, peer, tc, targetPort)
}

func probePCK(peer ServerPeer, tc TunnelConfig, _ string) MethodResult {
	return bpProbe(pckAuthLabel, pckCarrier.dialConn, peer, tc)
}

func pushPCKParitySync(peer ServerPeer, tc TunnelConfig, latencyMS int64) bool {
	return bpPushParitySync(pckAuthLabel, pckCarrier.dialConn, peer, tc, latencyMS)
}

func stopPCKPeerResources(peerID string) {
	stopBPPeerSessions(pckAuthLabel, peerID)
}
