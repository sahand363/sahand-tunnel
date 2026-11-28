package main

// Method 16 — DNS Tunnel (dnstt-style, slow).
//
// A real DNS tunnel in the spirit of David Fifield's dnstt
// (https://www.bamsoftware.com/software/dnstt/). The agent abroad runs an
// authoritative DNS server on UDP (and TCP) at tc.ListenPort for a delegated
// tunnel domain (e.g. "t.example.com"); the master in Iran sends TXT queries
// for <base32-data>.<domain> through a recursive resolver (plain UDP, DoH, or
// DoT). Upstream bytes ride in the query's QNAME labels; downstream bytes ride
// back in the TXT answer. When idle the client still polls (empty queries) with
// an exponential backoff so the server has a channel to push downstream data.
//
// On top of this unreliable, strictly request/response datagram channel we run
// the exact reliability + multiplexing stack dnstt uses:
//
//	github.com/xtaci/kcp-go/v5  -> KCP reliability / congestion control. KCP's
//	                               own BlockCrypt is NOT used (its AES mode has
//	                               no MAC); instead every KCP packet is sealed
//	                               by dnsAEADPacketConn with XChaCha20-Poly1305
//	                               keyed from the pairing secret (random 24-byte
//	                               nonce per packet, direction byte in the AAD),
//	                               so resolvers only ever see ciphertext and any
//	                               forged / modified / reflected packet is
//	                               dropped before KCP sees it. (dnstt uses Noise
//	                               NK for this; we reuse the pairing-secret KDF.)
//	github.com/xtaci/smux       -> stream multiplexing over the single KCP conn
//
// Each forwarded TCP connection is one smux stream. The first bytes on every
// stream are an authenticated header (carrierSignToken, bound to
// forward:<port> / probe / sync, with the shared nonce replay cache); the
// server enforces tc.ForwardPorts via carrierAuthorizeTarget. Discovery probe
// and parity sync run as their own smux streams over the same transport.

import (
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/tls"
	"encoding/base32"
	"encoding/base64"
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

	kcp "github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	dnsAuthLabel    = "dns-tun"
	dnsRouteProbe   = "probe"
	dnsRouteSync    = "sync"
	dnsRouteTCP     = "forward:"
	dnsSubKeyLabel  = "dns-tunnel-aead-v1"
	dnsDefaultTTDom = "t.example.com" // placeholder; real deploys set dns_domain to their delegated zone

	// RFC 1035 record types / classes / rcodes used here.
	dnsTypeTXT        uint16 = 16
	dnsTypeOPT        uint16 = 41
	dnsClassINet      uint16 = 1
	dnsRcodeNoError   uint16 = 0
	dnsRcodeFormErr   uint16 = 1
	dnsRcodeNXDomain  uint16 = 3
	dnsRcodeRefused   uint16 = 5
	dnsFlagResponse   uint16 = 0x8000
	dnsFlagAuthority  uint16 = 0x0400 // AA
	dnsEDNSPayloadMax uint16 = 4096

	// Sizing.
	dnsQNameBudget        = 250 // keep margin under the 255-byte QNAME limit
	dnsClientIDLen        = 8
	dnsQueryNonceLen      = 3                                                       // random per query so no two QNAMEs repeat (defeats resolver caching / query merging)
	dnsCryptHeaderBytes   = chacha20poly1305.NonceSizeX + chacha20poly1305.Overhead // per-packet AEAD overhead: 24-byte nonce + 16-byte Poly1305 tag
	dnsMinKCPMtu          = 50
	dnsDefaultUDPSize     = 512  // RFC 1035 limit when the query carries no EDNS0 OPT
	dnsMaxDownstreamUDP   = 1200 // cap on raw downstream bytes in a UDP TXT answer
	dnsMaxDownstreamTCP   = 8192 // raw downstream bytes packed into a TCP TXT answer
	dnsDownstreamHold     = 25 * time.Millisecond
	dnsClientWorkers      = 16
	dnsPollIntervalMin    = 5 * time.Millisecond
	dnsPollIntervalMax    = 2 * time.Second
	dnsStreamAuthMaxBytes = 512
	dnsProbeTimeout       = 6 * time.Second
	dnsSyncTimeout        = 8 * time.Second
	dnsFrameMax           = 16 * 1024
	dnsDownQueueIdleTTL   = 5 * time.Minute
)

// base32, lowercase, no padding — DNS labels are case-insensitive, so lowercase
// A–Z2–7 survives any resolver intact.
var dnsLabelEnc = base32.StdEncoding.WithPadding(base32.NoPadding)
var dnsTxtEnc = base64.StdEncoding.WithPadding(base64.NoPadding)

func dnsLowerB32(src []byte) string { return strings.ToLower(dnsLabelEnc.EncodeToString(src)) }
func dnsDecodeB32(s string) ([]byte, error) {
	return dnsLabelEnc.DecodeString(strings.ToUpper(s))
}

// ---------------------------------------------------------------------------
// Configuration helpers
// ---------------------------------------------------------------------------

func dnsTunnelDomain(tc TunnelConfig) string {
	d := strings.Trim(strings.TrimSpace(strings.ToLower(tc.DNSDomain)), ".")
	if d == "" {
		d = dnsDefaultTTDom
	}
	return d
}

// dnsUpstreamRawCapacity returns how many raw bytes (client id + KCP datagram)
// fit in one query's QNAME for the given domain. Both peers compute the same
// value from the domain, so the KCP MTU stays consistent end to end.
func dnsUpstreamRawCapacity(domain string) int {
	domWire := len(encodeDNSQName(domain)) // includes the root terminator
	dataWire := dnsQNameBudget - domWire
	if dataWire < 16 {
		dataWire = 16
	}
	// each label is <len><=63 chars>, so chars ~= dataWire * 63/64
	chars := dataWire * 63 / 64
	raw := chars * 5 / 8 // base32: 8 chars per 5 bytes
	if raw < dnsClientIDLen+dnsQueryNonceLen+dnsMinKCPMtu+dnsCryptHeaderBytes {
		raw = dnsClientIDLen + dnsQueryNonceLen + dnsMinKCPMtu + dnsCryptHeaderBytes
	}
	return raw
}

func dnsKCPMtu(domain string) int {
	mtu := dnsUpstreamRawCapacity(domain) - dnsClientIDLen - dnsQueryNonceLen - dnsCryptHeaderBytes
	if mtu < dnsMinKCPMtu {
		mtu = dnsMinKCPMtu
	}
	return mtu
}

// ---------------------------------------------------------------------------
// Authenticated encryption under KCP
// ---------------------------------------------------------------------------

// Direction bytes bound into the AEAD associated data, so a packet sealed by
// one side can never be reflected back at the same side.
const (
	dnsDirClientToServer byte = 0x01
	dnsDirServerToClient byte = 0x02
)

// dnsAEADDropped counts inbound packets dropped for failing authentication
// (all DNS tunnel instances; exposed for tests / diagnostics).
var dnsAEADDropped atomic.Uint64

// dnsAEADPacketConn wraps the DNS datagram channel that KCP runs over. Every
// outgoing KCP packet becomes nonce(24) || XChaCha20-Poly1305(packet) with AAD
// = label || direction; every incoming packet that does not authenticate is
// silently dropped (KCP retransmits what was lost).
type dnsAEADPacketConn struct {
	net.PacketConn
	aead    cipher.AEAD
	sendAAD []byte
	recvAAD []byte
}

func dnsAEADKey(cfg Config, peer ServerPeer) ([]byte, error) {
	return derivePeerSubKey(cfg, peer, dnsSubKeyLabel)
}

// newDNSAEADPacketConn wraps inner. isServer selects which direction byte is
// used for sealing and which is required when opening.
func newDNSAEADPacketConn(inner net.PacketConn, key []byte, isServer bool) (*dnsAEADPacketConn, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	send, recv := dnsDirClientToServer, dnsDirServerToClient
	if isServer {
		send, recv = dnsDirServerToClient, dnsDirClientToServer
	}
	return &dnsAEADPacketConn{
		PacketConn: inner,
		aead:       aead,
		sendAAD:    append([]byte(dnsSubKeyLabel), send),
		recvAAD:    append([]byte(dnsSubKeyLabel), recv),
	}, nil
}

func (c *dnsAEADPacketConn) seal(p []byte) []byte {
	ns := c.aead.NonceSize()
	out := make([]byte, ns, ns+len(p)+c.aead.Overhead())
	_, _ = rand.Read(out[:ns])
	return c.aead.Seal(out, out[:ns], p, c.sendAAD)
}

func (c *dnsAEADPacketConn) open(pkt []byte) ([]byte, bool) {
	ns := c.aead.NonceSize()
	if len(pkt) < ns+c.aead.Overhead() {
		return nil, false
	}
	pt, err := c.aead.Open(nil, pkt[:ns], pkt[ns:], c.recvAAD)
	if err != nil {
		return nil, false
	}
	return pt, true
}

func (c *dnsAEADPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if _, err := c.PacketConn.WriteTo(c.seal(p), addr); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *dnsAEADPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	buf := make([]byte, 64*1024)
	for {
		n, addr, err := c.PacketConn.ReadFrom(buf)
		if err != nil {
			return 0, addr, err
		}
		pt, ok := c.open(buf[:n])
		if !ok {
			dnsAEADDropped.Add(1)
			continue
		}
		return copy(p, pt), addr, nil
	}
}

func dnsConfigureKCP(s *kcp.UDPSession, mtu int) {
	s.SetMtu(mtu)
	s.SetStreamMode(true)
	s.SetWriteDelay(false)
	s.SetNoDelay(1, 10, 2, 1) // aggressive: nodelay on, 10ms interval, fast resend, no congestion window
	s.SetACKNoDelay(true)
	s.SetWindowSize(1024, 1024)
}

func dnsSmuxConfig() *smux.Config {
	c := smux.DefaultConfig()
	c.Version = 2
	c.KeepAliveInterval = 10 * time.Second
	c.KeepAliveTimeout = 30 * time.Second
	c.MaxFrameSize = 4096
	c.MaxReceiveBuffer = 4 * 1024 * 1024
	c.MaxStreamBuffer = 512 * 1024
	return c
}

// ---------------------------------------------------------------------------
// net.Addr for the pseudo datagram link
// ---------------------------------------------------------------------------

type dnsAddr struct{ id string }

func (a dnsAddr) Network() string { return "dns" }
func (a dnsAddr) String() string  { return a.id }

// ===========================================================================
// RFC 1035 wire helpers (QNAME codec, query build/parse, TXT response build)
// ===========================================================================

const (
	dnsFlagsStandardQuery    uint16 = 0x0100 // QR=0, Opcode=0, RD=1
	dnsFlagsStandardResponse uint16 = 0x8180 // QR=1, Opcode=0, RD=1, RA=1
)

// encodeDNSQName encodes a domain into RFC 1035 length-prefixed labels + root.
func encodeDNSQName(domain string) []byte {
	domain = strings.Trim(strings.TrimSpace(domain), ".")
	out := make([]byte, 0, len(domain)+2)
	for _, label := range strings.Split(domain, ".") {
		if len(label) == 0 {
			continue
		}
		if len(label) > 63 {
			label = label[:63]
		}
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	return append(out, 0x00)
}

// skipDNSName skips an RFC 1035 name starting at idx and returns the new offset.
func skipDNSName(pkt []byte, idx int) (int, error) {
	for hops := 0; hops < 128; hops++ {
		if idx >= len(pkt) {
			return idx, errors.New("truncated dns name")
		}
		l := int(pkt[idx])
		if l == 0 {
			return idx + 1, nil
		}
		if (l & 0xC0) == 0xC0 {
			if idx+2 > len(pkt) {
				return idx, errors.New("truncated dns pointer")
			}
			return idx + 2, nil
		}
		if (l & 0xC0) != 0 {
			return idx, errors.New("bad label type")
		}
		idx += 1 + l
	}
	return idx, errors.New("dns name too long")
}

// RFC 1035 section 4.2.2: DNS over TCP uses a 2-byte length prefix.
func writeRFC1035TCPMessage(w io.Writer, msg []byte) error {
	if len(msg) > 65535 {
		return errors.New("dns message too large")
	}
	out := make([]byte, 2+len(msg))
	binary.BigEndian.PutUint16(out[0:2], uint16(len(msg)))
	copy(out[2:], msg)
	_, err := w.Write(out)
	return err
}

func readRFC1035TCPMessage(r io.Reader) ([]byte, error) {
	var lp [2]byte
	if _, err := io.ReadFull(r, lp[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(lp[:]))
	if n < 12 {
		return nil, errors.New("invalid dns tcp message length")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func dnsReadName(pkt []byte, idx int) (labels []string, next int, err error) {
	for {
		if idx >= len(pkt) {
			return nil, idx, errors.New("truncated name")
		}
		l := int(pkt[idx])
		if l == 0 {
			return labels, idx + 1, nil
		}
		if (l & 0xC0) == 0xC0 { // compression pointer — not expected in a question
			if idx+2 > len(pkt) {
				return nil, idx, errors.New("truncated pointer")
			}
			return labels, idx + 2, nil
		}
		if idx+1+l > len(pkt) {
			return nil, idx, errors.New("truncated label")
		}
		labels = append(labels, string(pkt[idx+1:idx+1+l]))
		idx += 1 + l
	}
}

// dnsBuildQuery builds a standard recursive TXT query for <b32(clientID|nonce|payload)>.<domain>
// with an EDNS0 OPT record advertising a large UDP payload size.
func dnsBuildQuery(txID uint16, domain string, clientID []byte, payload []byte) []byte {
	raw := make([]byte, len(clientID)+dnsQueryNonceLen, len(clientID)+dnsQueryNonceLen+len(payload))
	copy(raw, clientID)
	_, _ = rand.Read(raw[len(clientID):])
	raw = append(raw, payload...)
	enc := dnsLowerB32(raw)

	var buf []byte
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], txID)
	binary.BigEndian.PutUint16(hdr[2:4], dnsFlagsStandardQuery) // QR=0 RD=1
	binary.BigEndian.PutUint16(hdr[4:6], 1)                     // QDCOUNT
	binary.BigEndian.PutUint16(hdr[10:12], 1)                   // ARCOUNT (OPT)
	buf = append(buf, hdr[:]...)

	// QNAME: data labels, then domain labels, then root.
	for len(enc) > 0 {
		n := len(enc)
		if n > 63 {
			n = 63
		}
		buf = append(buf, byte(n))
		buf = append(buf, enc[:n]...)
		enc = enc[n:]
	}
	buf = append(buf, encodeDNSQName(domain)...) // domain + root terminator

	var qtail [4]byte
	binary.BigEndian.PutUint16(qtail[0:2], dnsTypeTXT)
	binary.BigEndian.PutUint16(qtail[2:4], dnsClassINet)
	buf = append(buf, qtail[:]...)

	buf = append(buf, dnsBuildOPT()...)
	return buf
}

// dnsBuildOPT returns an EDNS0 OPT pseudo-RR advertising dnsEDNSPayloadMax.
func dnsBuildOPT() []byte {
	var opt [11]byte
	opt[0] = 0 // root name
	binary.BigEndian.PutUint16(opt[1:3], dnsTypeOPT)
	binary.BigEndian.PutUint16(opt[3:5], dnsEDNSPayloadMax) // UDP payload size in CLASS
	// opt[5..8] = extended rcode + version + flags = 0
	binary.BigEndian.PutUint16(opt[9:11], 0) // RDLEN = 0
	return opt[:]
}

type dnsQuery struct {
	txID         uint16
	questionWire []byte // qname+qtype+qclass, echoed verbatim in the response
	qnamePtr     bool   // whether question starts at offset 12 (for a 0xC00C answer name)
	clientID     []byte
	payload      []byte
	ednsSize     int // requester's advertised UDP payload size (512 without OPT)
}

// dnsParseQuery parses an inbound query. It returns an rcode to answer with when
// the query is not a well-formed tunnel query for our domain:
//   - rcode REFUSED for a foreign domain,
//   - rcode NXDOMAIN for our domain with an undecodable data label,
//   - rcode FORMERR for a structurally broken message.
//
// ok is true only for a valid tunnel query (rcode NoError).
func dnsParseQuery(pkt []byte, domain string) (q dnsQuery, rcode uint16, ok bool) {
	if len(pkt) < 12 {
		return q, dnsRcodeFormErr, false
	}
	q.txID = binary.BigEndian.Uint16(pkt[0:2])
	flags := binary.BigEndian.Uint16(pkt[2:4])
	if flags&dnsFlagResponse != 0 { // it's a response, not a query
		return q, dnsRcodeFormErr, false
	}
	qd := int(binary.BigEndian.Uint16(pkt[4:6]))
	if qd < 1 {
		return q, dnsRcodeFormErr, false
	}
	q.qnamePtr = true
	labels, next, err := dnsReadName(pkt, 12)
	if err != nil || next+4 > len(pkt) {
		return q, dnsRcodeFormErr, false
	}
	q.questionWire = append([]byte(nil), pkt[12:next+4]...)
	q.ednsSize = dnsQueryEDNSSize(pkt, next+4)

	// Split labels into [data...][domain...].
	domLabels := strings.Split(domain, ".")
	if len(labels) < len(domLabels) {
		return q, dnsRcodeRefused, false
	}
	tail := labels[len(labels)-len(domLabels):]
	for i := range domLabels {
		if !strings.EqualFold(tail[i], domLabels[i]) {
			return q, dnsRcodeRefused, false
		}
	}
	dataLabels := labels[:len(labels)-len(domLabels)]
	if len(dataLabels) == 0 {
		return q, dnsRcodeNXDomain, false
	}
	enc := strings.Join(dataLabels, "")
	raw, err := dnsDecodeB32(enc)
	if err != nil || len(raw) < dnsClientIDLen+dnsQueryNonceLen {
		return q, dnsRcodeNXDomain, false
	}
	q.clientID = raw[:dnsClientIDLen]
	q.payload = raw[dnsClientIDLen+dnsQueryNonceLen:]
	return q, dnsRcodeNoError, true
}

// dnsQueryEDNSSize scans the additional section for an OPT RR (only answer and
// authority sections of zero length are expected in a query) and returns its
// advertised UDP payload size, or 512 when there is none.
func dnsQueryEDNSSize(pkt []byte, idx int) int {
	if len(pkt) < 12 {
		return dnsDefaultUDPSize
	}
	an := int(binary.BigEndian.Uint16(pkt[6:8]))
	ns := int(binary.BigEndian.Uint16(pkt[8:10]))
	ar := int(binary.BigEndian.Uint16(pkt[10:12]))
	for i := 0; i < an+ns+ar && i < 16; i++ {
		next, err := skipDNSName(pkt, idx)
		if err != nil || next+10 > len(pkt) {
			return dnsDefaultUDPSize
		}
		typ := binary.BigEndian.Uint16(pkt[next : next+2])
		class := int(binary.BigEndian.Uint16(pkt[next+2 : next+4]))
		rdlen := int(binary.BigEndian.Uint16(pkt[next+8 : next+10]))
		if typ == dnsTypeOPT && i >= an+ns {
			if class < dnsDefaultUDPSize {
				return dnsDefaultUDPSize
			}
			return class
		}
		idx = next + 10 + rdlen
	}
	return dnsDefaultUDPSize
}

// dnsDownstreamBudget converts a response size limit into the number of raw
// (pre-base64) downstream bytes that fit next to the echoed question.
func dnsDownstreamBudget(limit, questionLen int) int {
	// header 12 + question + answer RR fixed 12 + OPT 11 + TXT length bytes
	room := limit - 12 - questionLen - 12 - 11
	room -= room/256 + 1
	raw := room * 3 / 4
	if raw < 0 {
		raw = 0
	}
	return raw
}

// dnsBuildResponse builds a response echoing the question. When rcode is NoError
// and txtBody is non-empty, it includes one TXT answer carrying base64(txtBody)
// split into <=255-byte character-strings. It always appends an OPT record.
func dnsBuildResponse(txID uint16, questionWire []byte, rcode uint16, txtBody []byte) []byte {
	var buf []byte
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], txID)
	flags := dnsFlagsStandardResponse | dnsFlagAuthority | (rcode & 0x000F)
	binary.BigEndian.PutUint16(hdr[2:4], flags)
	anCount := 0
	if rcode == dnsRcodeNoError && len(questionWire) > 0 {
		anCount = 1
	}
	qdCount := 0
	if len(questionWire) > 0 {
		qdCount = 1
	}
	binary.BigEndian.PutUint16(hdr[4:6], uint16(qdCount))
	binary.BigEndian.PutUint16(hdr[6:8], uint16(anCount))
	binary.BigEndian.PutUint16(hdr[10:12], 1) // ARCOUNT (OPT)
	buf = append(buf, hdr[:]...)

	if qdCount == 1 {
		buf = append(buf, questionWire...)
	}

	if anCount == 1 {
		// Answer RR: name pointer to offset 12, TYPE=TXT, CLASS=IN, TTL=0.
		var rr [10]byte
		rr[0] = 0xC0
		rr[1] = 0x0C
		binary.BigEndian.PutUint16(rr[2:4], dnsTypeTXT)
		binary.BigEndian.PutUint16(rr[4:6], dnsClassINet)
		binary.BigEndian.PutUint32(rr[6:10], 0) // TTL
		rdata := dnsEncodeTXT(txtBody)
		var rdlen [2]byte
		binary.BigEndian.PutUint16(rdlen[:], uint16(len(rdata)))
		buf = append(buf, rr[:]...)
		buf = append(buf, rdlen[:]...)
		buf = append(buf, rdata...)
	}

	buf = append(buf, dnsBuildOPT()...)
	return buf
}

// dnsEncodeTXT base64-encodes body and splits it into TXT character-strings.
func dnsEncodeTXT(body []byte) []byte {
	enc := dnsTxtEnc.EncodeToString(body)
	var out []byte
	for len(enc) > 0 {
		n := len(enc)
		if n > 255 {
			n = 255
		}
		out = append(out, byte(n))
		out = append(out, enc[:n]...)
		enc = enc[n:]
	}
	if len(out) == 0 {
		out = append(out, 0) // one empty character-string
	}
	return out
}

// dnsParseTXTResponse extracts and base64-decodes the TXT answer body from a
// response to a tunnel query.
func dnsParseTXTResponse(pkt []byte) ([]byte, error) {
	if len(pkt) < 12 {
		return nil, errors.New("short response")
	}
	flags := binary.BigEndian.Uint16(pkt[2:4])
	if flags&dnsFlagResponse == 0 {
		return nil, errors.New("not a response")
	}
	if rcode := flags & 0x000F; rcode != dnsRcodeNoError {
		return nil, fmt.Errorf("dns rcode %d", rcode)
	}
	qd := int(binary.BigEndian.Uint16(pkt[4:6]))
	an := int(binary.BigEndian.Uint16(pkt[6:8]))
	idx := 12
	for i := 0; i < qd; i++ {
		next, err := skipDNSName(pkt, idx)
		if err != nil || next+4 > len(pkt) {
			return nil, errors.New("bad question")
		}
		idx = next + 4
	}
	var b64 strings.Builder
	for i := 0; i < an; i++ {
		next, err := skipDNSName(pkt, idx)
		if err != nil || next+10 > len(pkt) {
			return nil, errors.New("bad answer header")
		}
		typ := binary.BigEndian.Uint16(pkt[next : next+2])
		rdlen := int(binary.BigEndian.Uint16(pkt[next+8 : next+10]))
		rstart := next + 10
		if rstart+rdlen > len(pkt) {
			return nil, errors.New("truncated rdata")
		}
		if typ == dnsTypeTXT {
			p := rstart
			for p < rstart+rdlen {
				l := int(pkt[p])
				p++
				if p+l > rstart+rdlen {
					return nil, errors.New("bad txt string")
				}
				b64.Write(pkt[p : p+l])
				p += l
			}
		}
		idx = rstart + rdlen
	}
	if b64.Len() == 0 {
		return nil, nil
	}
	return dnsTxtEnc.DecodeString(b64.String())
}

// Downstream datagrams are packed length-prefixed (uint16) into the TXT body.
func dnsPackDatagrams(dgrams [][]byte) []byte {
	var out []byte
	for _, d := range dgrams {
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(d)))
		out = append(out, l[:]...)
		out = append(out, d...)
	}
	return out
}

func dnsUnpackDatagrams(body []byte) [][]byte {
	var out [][]byte
	for len(body) >= 2 {
		n := int(binary.BigEndian.Uint16(body[0:2]))
		if 2+n > len(body) {
			break
		}
		out = append(out, append([]byte(nil), body[2:2+n]...))
		body = body[2+n:]
	}
	return out
}

// ===========================================================================
// SERVER: authoritative DNS server presented to KCP as a net.PacketConn
// ===========================================================================

type dnsDownQueue struct {
	ch       chan []byte
	lastSeen atomic.Int64
}

type dnsServerPacketConn struct {
	domain     string
	inbound    chan dnsInboundPacket
	downMu     sync.Mutex
	down       map[string]*dnsDownQueue
	rdDeadline atomic.Value // time.Time
	closeOnce  sync.Once
	done       chan struct{}
	localAddr  net.Addr
}

type dnsInboundPacket struct {
	data []byte
	addr net.Addr
}

func newDNSServerPacketConn(domain string, localAddr net.Addr) *dnsServerPacketConn {
	c := &dnsServerPacketConn{
		domain:    domain,
		inbound:   make(chan dnsInboundPacket, 1024),
		down:      make(map[string]*dnsDownQueue),
		done:      make(chan struct{}),
		localAddr: localAddr,
	}
	go c.janitor()
	return c
}

func (c *dnsServerPacketConn) downQueue(id string) *dnsDownQueue {
	c.downMu.Lock()
	defer c.downMu.Unlock()
	q, ok := c.down[id]
	if !ok {
		q = &dnsDownQueue{ch: make(chan []byte, 2048)}
		c.down[id] = q
	}
	q.lastSeen.Store(time.Now().UnixNano())
	return q
}

// janitor drops downstream queues of clients that stopped polling.
func (c *dnsServerPacketConn) janitor() {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-c.done:
			return
		case <-t.C:
			cutoff := time.Now().Add(-dnsDownQueueIdleTTL).UnixNano()
			c.downMu.Lock()
			for id, q := range c.down {
				if q.lastSeen.Load() < cutoff {
					delete(c.down, id)
				}
			}
			c.downMu.Unlock()
		}
	}
}

func (c *dnsServerPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	var timer <-chan time.Time
	if dl, ok := c.rdDeadline.Load().(time.Time); ok && !dl.IsZero() {
		d := time.Until(dl)
		if d <= 0 {
			return 0, nil, dnsTimeoutErr{}
		}
		t := time.NewTimer(d)
		defer t.Stop()
		timer = t.C
	}
	select {
	case <-c.done:
		return 0, nil, net.ErrClosed
	case <-timer:
		return 0, nil, dnsTimeoutErr{}
	case pkt := <-c.inbound:
		n := copy(p, pkt.data)
		return n, pkt.addr, nil
	}
}

func (c *dnsServerPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	select {
	case <-c.done:
		return 0, net.ErrClosed
	default:
	}
	q := c.downQueue(addr.String())
	buf := append([]byte(nil), p...)
	select {
	case q.ch <- buf:
	default: // queue saturated: drop (KCP will retransmit)
	}
	return len(p), nil
}

func (c *dnsServerPacketConn) Close() error {
	c.closeOnce.Do(func() { close(c.done) })
	return nil
}
func (c *dnsServerPacketConn) LocalAddr() net.Addr                { return c.localAddr }
func (c *dnsServerPacketConn) SetDeadline(t time.Time) error      { c.rdDeadline.Store(t); return nil }
func (c *dnsServerPacketConn) SetReadDeadline(t time.Time) error  { c.rdDeadline.Store(t); return nil }
func (c *dnsServerPacketConn) SetWriteDeadline(t time.Time) error { return nil }

type dnsTimeoutErr struct{}

func (dnsTimeoutErr) Error() string   { return "i/o timeout" }
func (dnsTimeoutErr) Timeout() bool   { return true }
func (dnsTimeoutErr) Temporary() bool { return true }

// handleQuery parses one query, feeds any upstream payload to KCP, collects
// available downstream datagrams for the client (briefly waiting), and returns
// the response bytes to send back on the same transport.
func (c *dnsServerPacketConn) handleQuery(raw []byte, overTCP bool) []byte {
	if len(raw) < 12 {
		return nil // not even a header: drop silently, like any DNS server
	}
	if binary.BigEndian.Uint16(raw[2:4])&dnsFlagResponse != 0 {
		return nil // never answer responses (avoids reflection loops)
	}
	q, rcode, ok := dnsParseQuery(raw, c.domain)
	if !ok {
		return dnsBuildResponse(q.txID, q.questionWire, rcode, nil)
	}
	maxDown := dnsMaxDownstreamTCP
	if !overTCP {
		maxDown = dnsDownstreamBudget(q.ednsSize, len(q.questionWire))
		if maxDown > dnsMaxDownstreamUDP {
			maxDown = dnsMaxDownstreamUDP
		}
	}

	clientID := dnsLowerB32(q.clientID)
	addr := dnsAddr{id: clientID}
	if len(q.payload) > 0 {
		select {
		case c.inbound <- dnsInboundPacket{data: append([]byte(nil), q.payload...), addr: addr}:
		case <-c.done:
			return dnsBuildResponse(q.txID, q.questionWire, dnsRcodeNoError, nil)
		}
	}

	q2 := c.downQueue(clientID)
	var dgrams [][]byte
	total := 0
	deadline := time.NewTimer(dnsDownstreamHold)
	defer deadline.Stop()
	// Wait up to the hold window for the first datagram, then drain greedily
	// while the next datagram still fits; one that does not fit is put back.
	var pending []byte
	select {
	case pending = <-q2.ch:
	case <-deadline.C:
	case <-c.done:
	}
	for pending != nil {
		if total+len(pending)+2 > maxDown {
			if len(dgrams) == 0 {
				break // too big for this response: drop, KCP retransmits
			}
			select {
			case q2.ch <- pending:
			default:
			}
			break
		}
		dgrams = append(dgrams, pending)
		total += len(pending) + 2
		pending = nil
		select {
		case pending = <-q2.ch:
		default:
		}
	}
	body := dnsPackDatagrams(dgrams)
	return dnsBuildResponse(q.txID, q.questionWire, dnsRcodeNoError, body)
}

// ---------------------------------------------------------------------------
// Server lifecycle
// ---------------------------------------------------------------------------

type dnsServerManager struct {
	pc        *dnsServerPacketConn
	kl        *kcp.Listener
	udp       *net.UDPConn
	tcp       net.Listener
	closeOnce sync.Once
}

func (m *dnsServerManager) closeAll() {
	m.closeOnce.Do(func() {
		if m.kl != nil {
			_ = m.kl.Close()
		}
		if m.pc != nil {
			_ = m.pc.Close()
		}
		if m.udp != nil {
			_ = m.udp.Close()
		}
		if m.tcp != nil {
			_ = m.tcp.Close()
		}
	})
}

var (
	dnsServerMu       sync.Mutex
	dnsServerManagers = make(map[string]*dnsServerManager)
)

func stopDNSTransportPeerResources(peerID string) {
	dnsServerMu.Lock()
	if m, ok := dnsServerManagers[peerID]; ok {
		m.closeAll()
		delete(dnsServerManagers, peerID)
	}
	dnsServerMu.Unlock()

	dnsClientSessionsMu.Lock()
	for k, s := range dnsClientSessions {
		if strings.HasPrefix(k, peerID+"|") {
			s.Close()
			delete(dnsClientSessions, k)
		}
	}
	dnsClientSessionsMu.Unlock()
}

// startDNSTransportServer binds the authoritative DNS server (UDP + TCP) and
// runs the KCP/smux stack over it. The returned PacketConn/Listener are the raw
// sockets so the engine's generic listener teardown also closes them.
func startDNSTransportServer(peer ServerPeer, tc TunnelConfig) (net.PacketConn, net.Listener) {
	stateMu.RLock()
	cfgSnapshot := appCfg
	stateMu.RUnlock()

	aeadKey, err := dnsAEADKey(cfgSnapshot, peer)
	if err != nil {
		return nil, nil
	}
	domain := dnsTunnelDomain(tc)
	mtu := dnsKCPMtu(domain)
	listenAddr := net.JoinHostPort("0.0.0.0", strconv.Itoa(tc.ListenPort))

	var udpConn *net.UDPConn
	if uAddr, err := net.ResolveUDPAddr("udp", listenAddr); err == nil {
		if uc, err := net.ListenUDP("udp", uAddr); err == nil {
			configureUDPSocketBuffers(uc)
			udpConn = uc
		}
	}
	var tcpLn net.Listener
	if tl, err := net.Listen("tcp", listenAddr); err == nil {
		tcpLn = tl
	}
	if udpConn == nil && tcpLn == nil {
		return nil, nil
	}

	pc := newDNSServerPacketConn(domain, dnsAddr{id: "dns-server"})
	var kl *kcp.Listener
	sealed, err := newDNSAEADPacketConn(pc, aeadKey, true)
	if err == nil {
		kl, err = kcp.ServeConn(nil, 0, 0, sealed) // no KCP crypt: AEAD is done by sealed
	}
	if err != nil {
		_ = pc.Close()
		if udpConn != nil {
			_ = udpConn.Close()
		}
		if tcpLn != nil {
			_ = tcpLn.Close()
		}
		return nil, nil
	}

	mgr := &dnsServerManager{pc: pc, kl: kl, udp: udpConn, tcp: tcpLn}
	dnsServerMu.Lock()
	if old, ok := dnsServerManagers[peer.ID]; ok {
		old.closeAll()
	}
	dnsServerManagers[peer.ID] = mgr
	dnsServerMu.Unlock()

	if udpConn != nil {
		go dnsServeUDP(udpConn, pc)
	}
	if tcpLn != nil {
		go dnsServeTCP(tcpLn, pc)
	}
	go dnsAcceptKCPSessions(kl, peer, tc, mtu)

	return udpConn, tcpLn
}

func dnsServeUDP(uc *net.UDPConn, pc *dnsServerPacketConn) {
	buf := make([]byte, 65535)
	for {
		n, src, err := uc.ReadFromUDP(buf)
		if err != nil {
			return
		}
		raw := append([]byte(nil), buf[:n]...)
		go func() {
			resp := pc.handleQuery(raw, false)
			if resp != nil {
				_, _ = uc.WriteToUDP(resp, src)
			}
		}()
	}
}

func dnsServeTCP(ln net.Listener, pc *dnsServerPacketConn) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go dnsHandleTCPConn(conn, pc)
	}
}

func dnsHandleTCPConn(conn net.Conn, pc *dnsServerPacketConn) {
	defer conn.Close()
	for {
		_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		msg, err := readRFC1035TCPMessage(conn)
		if err != nil {
			return
		}
		resp := pc.handleQuery(msg, true)
		if resp == nil {
			continue
		}
		_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
		if err := writeRFC1035TCPMessage(conn, resp); err != nil {
			return
		}
	}
}

func dnsAcceptKCPSessions(kl *kcp.Listener, peer ServerPeer, tc TunnelConfig, mtu int) {
	for {
		sess, err := kl.AcceptKCP()
		if err != nil {
			return
		}
		dnsConfigureKCP(sess, mtu)
		go dnsServeSmux(sess, peer, tc)
	}
}

func dnsServeSmux(kcpConn net.Conn, peer ServerPeer, tc TunnelConfig) {
	defer kcpConn.Close()
	mux, err := smux.Server(kcpConn, dnsSmuxConfig())
	if err != nil {
		return
	}
	defer mux.Close()
	for {
		stream, err := mux.AcceptStream()
		if err != nil {
			return
		}
		go dnsHandleStream(stream, peer, tc)
	}
}

// dnsReadStreamHeader reads a 2-byte-length-prefixed authenticated route header.
func dnsReadStreamHeader(stream net.Conn) (route, token string, err error) {
	_ = stream.SetReadDeadline(time.Now().Add(15 * time.Second))
	var lb [2]byte
	if _, err = io.ReadFull(stream, lb[:]); err != nil {
		return "", "", err
	}
	n := int(binary.BigEndian.Uint16(lb[:]))
	if n == 0 || n > dnsStreamAuthMaxBytes {
		return "", "", errors.New("bad header length")
	}
	hb := make([]byte, n)
	if _, err = io.ReadFull(stream, hb); err != nil {
		return "", "", err
	}
	_ = stream.SetReadDeadline(time.Time{})
	parts := strings.SplitN(string(hb), " ", 2)
	if len(parts) != 2 {
		return "", "", errors.New("malformed header")
	}
	return parts[0], parts[1], nil
}

func dnsWriteStreamHeader(stream net.Conn, route, token string) error {
	payload := []byte(route + " " + token)
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(payload)))
	_ = stream.SetWriteDeadline(time.Now().Add(15 * time.Second))
	if _, err := stream.Write(append(lb[:], payload...)); err != nil {
		return err
	}
	_ = stream.SetWriteDeadline(time.Time{})
	return nil
}

func dnsHandleStream(stream *smux.Stream, peer ServerPeer, tc TunnelConfig) {
	defer stream.Close()
	route, token, err := dnsReadStreamHeader(stream)
	if err != nil {
		return
	}
	key, err := carrierPeerAuthKey(peer)
	if err != nil {
		return
	}
	if carrierVerifyToken(key, dnsAuthLabel, route, token) != nil {
		return
	}
	// Queries arrive via recursive resolvers, so there is no meaningful peer IP;
	// use the session's client id (never equal to an IP) as the remote label.
	remoteHost := "dns-client"
	if ra := stream.RemoteAddr(); ra != nil {
		remoteHost = "dns:" + ra.String()
	}

	fs := newDNSFramedStream(stream)
	switch {
	case route == dnsRouteProbe:
		_ = stream.SetDeadline(time.Now().Add(15 * time.Second))
		ping, err := io.ReadAll(io.LimitReader(fs, 256))
		if err != nil {
			return
		}
		_, _ = fs.Write(ping) // echo
		_ = fs.CloseWrite()
		markPeerConnectedInbound(peer.ID, remoteHost, tc.ID, tc.ListenPort, 1)

	case route == dnsRouteSync:
		_ = stream.SetDeadline(time.Now().Add(30 * time.Second))
		raw, err := io.ReadAll(io.LimitReader(fs, 256*1024))
		if err != nil {
			return
		}
		var pkt SyncPacket
		if json.Unmarshal(raw, &pkt) != nil {
			return
		}
		resp, err := carrierHandleSync(peer, remoteHost, pkt)
		if err != nil {
			return
		}
		out, _ := json.Marshal(resp)
		_, _ = fs.Write(out)
		_ = fs.CloseWrite()

	case strings.HasPrefix(route, dnsRouteTCP):
		if !tc.Enabled {
			return
		}
		port, err := carrierAuthorizeTarget(tc, strings.TrimPrefix(route, dnsRouteTCP))
		if err != nil {
			return
		}
		target, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), 5*time.Second)
		if err != nil {
			return
		}
		enableKeepAlive(target)
		carrierPipe(fs, target, tc.SpeedLimitMBps)
	}
}

// dnsFramedStream carries a byte stream over a smux stream as uint16
// length-prefixed frames. smux has no half-close (Close drops unread data), so
// a zero-length frame is the explicit FIN, like the empty Chunk in the gRPC
// carrier. Implements carrierStream.
type dnsFramedStream struct {
	s       *smux.Stream
	rmu     sync.Mutex
	rbuf    []byte
	rEOF    bool
	wmu     sync.Mutex
	finSent bool
}

func newDNSFramedStream(s *smux.Stream) *dnsFramedStream { return &dnsFramedStream{s: s} }

func (f *dnsFramedStream) Read(p []byte) (int, error) {
	f.rmu.Lock()
	defer f.rmu.Unlock()
	for len(f.rbuf) == 0 {
		if f.rEOF {
			return 0, io.EOF
		}
		var lb [2]byte
		if _, err := io.ReadFull(f.s, lb[:]); err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF // stream dropped without our FIN frame: abort, not EOF
			}
			return 0, err
		}
		n := int(binary.BigEndian.Uint16(lb[:]))
		if n == 0 {
			f.rEOF = true
			return 0, io.EOF
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(f.s, buf); err != nil {
			return 0, err
		}
		f.rbuf = buf
	}
	n := copy(p, f.rbuf)
	f.rbuf = f.rbuf[n:]
	return n, nil
}

func (f *dnsFramedStream) Write(p []byte) (int, error) {
	f.wmu.Lock()
	defer f.wmu.Unlock()
	if f.finSent {
		return 0, io.ErrClosedPipe
	}
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > dnsFrameMax {
			n = dnsFrameMax
		}
		frame := make([]byte, 2+n)
		binary.BigEndian.PutUint16(frame[0:2], uint16(n))
		copy(frame[2:], p[:n])
		if _, err := f.s.Write(frame); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (f *dnsFramedStream) CloseWrite() error {
	f.wmu.Lock()
	defer f.wmu.Unlock()
	if f.finSent {
		return nil
	}
	f.finSent = true
	_, err := f.s.Write([]byte{0, 0})
	return err
}

func (f *dnsFramedStream) Close() error { return f.s.Close() }

// ===========================================================================
// CLIENT: resolver round trippers + a net.PacketConn that polls DNS
// ===========================================================================

type dnsRoundTripper interface {
	exchange(query []byte) ([]byte, error)
	Close() error
}

// UDP (direct to the agent, or to a recursive resolver).
type dnsUDPRoundTripper struct {
	addr    string
	timeout time.Duration
}

func (r *dnsUDPRoundTripper) exchange(query []byte) ([]byte, error) {
	conn, err := net.DialTimeout("udp", r.addr, r.timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(r.timeout))
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), buf[:n]...), nil
}
func (r *dnsUDPRoundTripper) Close() error { return nil }

// DNS-over-TCP / DoT (host:853 over TLS).
type dnsTCPRoundTripper struct {
	addr    string
	tls     bool
	timeout time.Duration
}

func (r *dnsTCPRoundTripper) exchange(query []byte) ([]byte, error) {
	d := net.Dialer{Timeout: r.timeout}
	var conn net.Conn
	var err error
	if r.tls {
		host, _, _ := net.SplitHostPort(r.addr)
		conn, err = tls.DialWithDialer(&d, "tcp", r.addr, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	} else {
		conn, err = d.Dial("tcp", r.addr)
	}
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(r.timeout))
	if err := writeRFC1035TCPMessage(conn, query); err != nil {
		return nil, err
	}
	return readRFC1035TCPMessage(conn)
}
func (r *dnsTCPRoundTripper) Close() error { return nil }

// DoH (RFC 8484, application/dns-message).
type dnsDoHRoundTripper struct {
	url     string
	client  *http.Client
	timeout time.Duration
}

func (r *dnsDoHRoundTripper) exchange(query []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), r.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.url, strings.NewReader(string(query)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("doh status %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 65535))
}
func (r *dnsDoHRoundTripper) Close() error { return nil }

// dnsNewRoundTripper builds the resolver transport from tc.DNSResolver. Empty or
// "direct" means talk UDP straight to the agent (also what the loopback test
// uses); otherwise the master's queries go through a public recursive resolver.
func dnsNewRoundTripper(peer ServerPeer, tc TunnelConfig) (dnsRoundTripper, error) {
	res := strings.TrimSpace(tc.DNSResolver)
	serverAddr := net.JoinHostPort(strings.TrimSpace(peer.IP), strconv.Itoa(tc.ListenPort))
	switch {
	case res == "" || strings.EqualFold(res, "direct"):
		return &dnsUDPRoundTripper{addr: serverAddr, timeout: dnsProbeTimeout}, nil
	case strings.HasPrefix(strings.ToLower(res), "https://"):
		return &dnsDoHRoundTripper{url: res, client: &http.Client{Timeout: dnsProbeTimeout}, timeout: dnsProbeTimeout}, nil
	case strings.HasPrefix(strings.ToLower(res), "dot:") || strings.HasPrefix(strings.ToLower(res), "tls:"):
		addr := res[strings.IndexByte(res, ':')+1:]
		if _, _, err := net.SplitHostPort(addr); err != nil {
			addr = net.JoinHostPort(addr, "853")
		}
		return &dnsTCPRoundTripper{addr: addr, tls: true, timeout: dnsProbeTimeout}, nil
	case strings.HasPrefix(strings.ToLower(res), "tcp:"):
		addr := res[len("tcp:"):]
		if _, _, err := net.SplitHostPort(addr); err != nil {
			addr = net.JoinHostPort(addr, "53")
		}
		return &dnsTCPRoundTripper{addr: addr, timeout: dnsProbeTimeout}, nil
	default: // "host" or "host:port" -> recursive UDP resolver
		addr := res
		if _, _, err := net.SplitHostPort(addr); err != nil {
			addr = net.JoinHostPort(addr, "53")
		}
		return &dnsUDPRoundTripper{addr: addr, timeout: dnsProbeTimeout}, nil
	}
}

type dnsClientPacketConn struct {
	rt         dnsRoundTripper
	domain     string
	clientID   [dnsClientIDLen]byte
	serverAddr net.Addr
	outbound   chan []byte
	inbound    chan []byte
	rdDeadline atomic.Value
	pollIv     atomic.Int64 // current idle poll interval (ns)
	closeOnce  sync.Once
	done       chan struct{}
	wg         sync.WaitGroup
}

func newDNSClientPacketConn(rt dnsRoundTripper, domain string) *dnsClientPacketConn {
	c := &dnsClientPacketConn{
		rt:         rt,
		domain:     domain,
		serverAddr: dnsAddr{id: "dns-server"},
		outbound:   make(chan []byte, 1024),
		inbound:    make(chan []byte, 2048),
		done:       make(chan struct{}),
	}
	_, _ = rand.Read(c.clientID[:])
	c.pollIv.Store(int64(dnsPollIntervalMin))
	for i := 0; i < dnsClientWorkers; i++ {
		c.wg.Add(1)
		go c.worker()
	}
	return c
}

func (c *dnsClientPacketConn) worker() {
	defer c.wg.Done()
	for {
		var payload []byte
		iv := time.Duration(c.pollIv.Load())
		timer := time.NewTimer(iv)
		select {
		case <-c.done:
			timer.Stop()
			return
		case payload = <-c.outbound:
			timer.Stop()
		case <-timer.C:
			// idle: send an empty poll query to pull downstream data
		}

		txID := uint16(randomIntN(65535) + 1)
		query := dnsBuildQuery(txID, c.domain, c.clientID[:], payload)
		resp, err := c.rt.exchange(query)
		if err != nil {
			c.backoff() // a lost upstream datagram is retransmitted by KCP
			continue
		}
		body, err := dnsParseTXTResponse(resp)
		if err != nil {
			c.backoff()
			continue
		}
		dgrams := dnsUnpackDatagrams(body)
		if len(dgrams) == 0 && len(payload) == 0 {
			c.backoff()
		} else {
			c.pollIv.Store(int64(dnsPollIntervalMin))
		}
		for _, d := range dgrams {
			select {
			case c.inbound <- d:
			case <-c.done:
				return
			}
		}
	}
}

func (c *dnsClientPacketConn) backoff() {
	cur := time.Duration(c.pollIv.Load())
	next := cur * 2
	if next > dnsPollIntervalMax {
		next = dnsPollIntervalMax
	}
	c.pollIv.Store(int64(next))
}

func (c *dnsClientPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	var timer <-chan time.Time
	if dl, ok := c.rdDeadline.Load().(time.Time); ok && !dl.IsZero() {
		d := time.Until(dl)
		if d <= 0 {
			return 0, nil, dnsTimeoutErr{}
		}
		t := time.NewTimer(d)
		defer t.Stop()
		timer = t.C
	}
	select {
	case <-c.done:
		return 0, nil, net.ErrClosed
	case <-timer:
		return 0, nil, dnsTimeoutErr{}
	case d := <-c.inbound:
		n := copy(p, d)
		return n, c.serverAddr, nil
	}
}

func (c *dnsClientPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	buf := append([]byte(nil), p...)
	select {
	case <-c.done:
		return 0, net.ErrClosed
	case c.outbound <- buf:
	default: // never block KCP's flush loop; a dropped datagram is retransmitted
	}
	return len(p), nil
}

func (c *dnsClientPacketConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.done)
		_ = c.rt.Close()
	})
	return nil
}
func (c *dnsClientPacketConn) LocalAddr() net.Addr                { return dnsAddr{id: "dns-client"} }
func (c *dnsClientPacketConn) SetDeadline(t time.Time) error      { c.rdDeadline.Store(t); return nil }
func (c *dnsClientPacketConn) SetReadDeadline(t time.Time) error  { c.rdDeadline.Store(t); return nil }
func (c *dnsClientPacketConn) SetWriteDeadline(t time.Time) error { return nil }

// ---------------------------------------------------------------------------
// Client session (KCP + smux over the DNS packet conn)
// ---------------------------------------------------------------------------

type dnsClientSession struct {
	pc  *dnsClientPacketConn
	kcp *kcp.UDPSession
	mux *smux.Session
}

func (s *dnsClientSession) Close() {
	if s.mux != nil {
		_ = s.mux.Close()
	}
	if s.kcp != nil {
		_ = s.kcp.Close() // ownConn closes pc too
	}
}

func dnsDialSession(peer ServerPeer, tc TunnelConfig) (*dnsClientSession, error) {
	stateMu.RLock()
	cfgSnapshot := appCfg
	stateMu.RUnlock()

	aeadKey, err := dnsAEADKey(cfgSnapshot, peer)
	if err != nil {
		return nil, err
	}
	domain := dnsTunnelDomain(tc)
	mtu := dnsKCPMtu(domain)

	rt, err := dnsNewRoundTripper(peer, tc)
	if err != nil {
		return nil, err
	}
	pc := newDNSClientPacketConn(rt, domain)
	sealed, err := newDNSAEADPacketConn(pc, aeadKey, false)
	if err != nil {
		_ = pc.Close()
		return nil, err
	}

	convid := uint32(randomIntN(1<<30)) + 1
	kcpConn, err := kcp.NewConn4(convid, pc.serverAddr, nil, 0, 0, true, sealed) // no KCP crypt: AEAD is done by sealed
	if err != nil {
		_ = pc.Close()
		return nil, err
	}
	dnsConfigureKCP(kcpConn, mtu)

	mux, err := smux.Client(kcpConn, dnsSmuxConfig())
	if err != nil {
		_ = kcpConn.Close()
		return nil, err
	}
	return &dnsClientSession{pc: pc, kcp: kcpConn, mux: mux}, nil
}

// dnsOpenAuthedStream opens a smux stream and sends its authenticated header.
func dnsOpenAuthedStream(s *dnsClientSession, peer ServerPeer, route string) (*smux.Stream, error) {
	key, err := carrierPeerAuthKey(peer)
	if err != nil {
		return nil, err
	}
	tok, err := carrierSignToken(key, dnsAuthLabel, route)
	if err != nil {
		return nil, err
	}
	stream, err := s.mux.OpenStream()
	if err != nil {
		return nil, err
	}
	if err := dnsWriteStreamHeader(stream, route, tok); err != nil {
		_ = stream.Close()
		return nil, err
	}
	return stream, nil
}

// ===========================================================================
// ENGINE INTEGRATION: traffic forward, probe, parity sync
// ===========================================================================

var (
	dnsClientSessionsMu sync.Mutex
	dnsClientSessions   = make(map[string]*dnsClientSession)
)

func dnsSessionKey(peer ServerPeer, tc TunnelConfig) string {
	return strings.Join([]string{peer.ID, strings.TrimSpace(peer.IP), strconv.Itoa(tc.ListenPort),
		dnsTunnelDomain(tc), strings.TrimSpace(tc.DNSResolver)}, "|")
}

// dnsSharedSession returns the long-lived KCP+smux session for this peer and
// tunnel settings (dnstt-style: one session, one smux stream per connection),
// dialing a new one when there is none or the old one died.
func dnsSharedSession(peer ServerPeer, tc TunnelConfig, fresh bool) (*dnsClientSession, error) {
	key := dnsSessionKey(peer, tc)
	dnsClientSessionsMu.Lock()
	defer dnsClientSessionsMu.Unlock()
	if s, ok := dnsClientSessions[key]; ok {
		if !fresh && !s.mux.IsClosed() {
			return s, nil
		}
		s.Close()
		delete(dnsClientSessions, key)
	}
	s, err := dnsDialSession(peer, tc)
	if err != nil {
		return nil, err
	}
	dnsClientSessions[key] = s
	return s, nil
}

func forwardDNSTransportTraffic(client net.Conn, peer ServerPeer, tc TunnelConfig, targetPort string) {
	defer client.Close()

	route := dnsRouteTCP + strings.TrimSpace(targetPort)
	var stream *smux.Stream
	for attempt := 0; attempt < 2 && stream == nil; attempt++ {
		sess, err := dnsSharedSession(peer, tc, attempt > 0)
		if err != nil {
			return
		}
		stream, _ = dnsOpenAuthedStream(sess, peer, route)
	}
	if stream == nil {
		return
	}
	carrierPipe(newDNSFramedStream(stream), client, tc.SpeedLimitMBps)
}

func probeDNSTransport(peer ServerPeer, tc TunnelConfig, _ string) MethodResult {
	res := MethodResult{
		MethodID:  tc.ID,
		Direction: "outbound",
		TestedAt:  formatMasterClockSec(masterNow()),
	}
	start := time.Now()

	sess, err := dnsDialSession(peer, tc)
	if err != nil {
		res.Success = false
		res.ErrorReason = "Authentication failure"
		return res
	}
	defer sess.Close()

	stream, err := dnsOpenAuthedStream(sess, peer, dnsRouteProbe)
	if err != nil {
		res.Success = false
		res.ErrorReason = "Protocol mismatch"
		return res
	}
	defer stream.Close()

	_ = stream.SetDeadline(time.Now().Add(dnsProbeTimeout))
	fs := newDNSFramedStream(stream)
	ping := []byte(strconv.FormatInt(time.Now().UnixNano(), 10))
	if _, err := fs.Write(ping); err != nil || fs.CloseWrite() != nil {
		res.Success = false
		res.ErrorReason = "Timeout"
		return res
	}
	buf, err := io.ReadAll(io.LimitReader(fs, 256))
	if err != nil {
		res.Success = false
		res.ErrorReason = carrierClassifyDialError(err)
		if res.ErrorReason == "Protocol mismatch" {
			res.ErrorReason = "Authentication failure" // server closes the stream on a rejected token
		}
		return res
	}
	if string(buf) != string(ping) {
		res.Success = false
		res.ErrorReason = "Protocol mismatch"
		return res
	}
	rtt := time.Since(start).Milliseconds()
	if rtt <= 0 {
		rtt = 1
	}
	res.Success = true
	res.LatencyMS = rtt
	res.MinLatencyMS = rtt
	res.MaxLatencyMS = rtt
	return res
}

func pushDNSTransportParitySync(peer ServerPeer, tc TunnelConfig, latencyMS int64) bool {
	sess, err := dnsDialSession(peer, tc)
	if err != nil {
		return false
	}
	defer sess.Close()

	stream, err := dnsOpenAuthedStream(sess, peer, dnsRouteSync)
	if err != nil {
		return false
	}
	defer stream.Close()

	raw, err := json.Marshal(carrierBuildSyncPacket(peer, tc, latencyMS))
	if err != nil {
		return false
	}
	_ = stream.SetDeadline(time.Now().Add(dnsSyncTimeout))
	fs := newDNSFramedStream(stream)
	if _, err := fs.Write(raw); err != nil || fs.CloseWrite() != nil {
		return false
	}
	respRaw, err := io.ReadAll(io.LimitReader(fs, 256*1024))
	if err != nil || len(respRaw) == 0 {
		return false
	}
	var resp SyncResponse
	if json.Unmarshal(respRaw, &resp) != nil || !resp.OK {
		return false
	}
	applySyncResponseToPeer(peer.ID, resp)
	return true
}

// startDNSTransportUDPEntryForwarder is intentionally a no-op: the dnstt-style
// transport carries forwarded TCP streams only, so no UDP entry port is bound.
func startDNSTransportUDPEntryForwarder(_ ServerPeer, _ TunnelConfig, _ string) net.PacketConn {
	return nil
}

// isDNSLastResort reports whether a method must be kept out of automatic
// selection. Method 16 (DNS tunnel) is slow and only useful when every other
// transport is blocked, so the failover engine never picks it on its own; it is
// used only when the operator enables it explicitly.
func isDNSLastResort(methodID int) bool { return methodID == 16 }
