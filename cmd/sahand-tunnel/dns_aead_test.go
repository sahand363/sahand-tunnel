package main

import (
	"bytes"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// dnsChanPacketConn is an in-memory net.PacketConn for the AEAD unit test.
type dnsChanPacketConn struct {
	in  chan []byte
	out chan []byte
}

func (c *dnsChanPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case b := <-c.in:
		return copy(p, b), dnsAddr{id: "peer"}, nil
	case <-time.After(2 * time.Second):
		return 0, nil, dnsTimeoutErr{}
	}
}
func (c *dnsChanPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.out <- append([]byte(nil), p...)
	return len(p), nil
}
func (c *dnsChanPacketConn) Close() error                     { return nil }
func (c *dnsChanPacketConn) LocalAddr() net.Addr              { return dnsAddr{id: "local"} }
func (c *dnsChanPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *dnsChanPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *dnsChanPacketConn) SetWriteDeadline(time.Time) error { return nil }

func TestDNSTunnelAEADDropsTamperedPackets(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	c2s := make(chan []byte, 16)
	s2c := make(chan []byte, 16)
	cli, err := newDNSAEADPacketConn(&dnsChanPacketConn{in: s2c, out: c2s}, key, false)
	if err != nil {
		t.Fatal(err)
	}
	srvRaw := &dnsChanPacketConn{in: c2s, out: s2c}
	srv, err := newDNSAEADPacketConn(srvRaw, key, true)
	if err != nil {
		t.Fatal(err)
	}
	wrong, _ := newDNSAEADPacketConn(&dnsChanPacketConn{in: s2c, out: c2s}, bytes.Repeat([]byte{8}, 32), false)

	msg := []byte("kcp-segment-payload")
	_, _ = cli.WriteTo(msg, nil)
	sealed := <-c2s
	if len(sealed) != len(msg)+dnsCryptHeaderBytes || dnsCryptHeaderBytes != 40 {
		t.Fatalf("sealed len %d, overhead %d", len(sealed), dnsCryptHeaderBytes)
	}
	if bytes.Contains(sealed, msg) {
		t.Fatal("plaintext visible on the wire")
	}

	before := dnsAEADDropped.Load()
	tampered := append([]byte(nil), sealed...)
	tampered[len(tampered)-20] ^= 0x01 // ciphertext bit flip
	c2s <- tampered
	nonceFlip := append([]byte(nil), sealed...)
	nonceFlip[0] ^= 0x80 // nonce bit flip
	c2s <- nonceFlip
	c2s <- sealed[:30]             // truncated
	_, _ = wrong.WriteTo(msg, nil) // wrong key
	// Reflection: a server->client packet replayed at the server must fail (direction in AAD).
	_, _ = srv.WriteTo(msg, nil)
	c2s <- <-s2c
	c2s <- sealed // the genuine one, last

	buf := make([]byte, 1500)
	n, _, err := srv.ReadFrom(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(buf[:n], msg) {
		t.Fatalf("got %q", buf[:n])
	}
	if d := dnsAEADDropped.Load() - before; d != 5 {
		t.Fatalf("dropped %d packets, want 5", d)
	}
}

// TestDNSTunnelTrafficSurvivesTampering puts a UDP "resolver" between master and
// agent that corrupts KCP payloads in both directions; corrupted packets must be
// dropped by the AEAD layer and KCP must retransmit until the echo completes.
func TestDNSTunnelTrafficSurvivesTampering(t *testing.T) {
	peer, tc, echoPort := setupDNSTestEnv(t)
	startDNSTestServer(t, peer, tc)
	domain := dnsTunnelDomain(tc)

	proxy, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proxy.Close() })
	upstream := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: tc.ListenPort}
	var upTampered, downTampered atomic.Int64
	var counter atomic.Int64
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := proxy.ReadFromUDP(buf)
			if err != nil {
				return
			}
			query := append([]byte(nil), buf[:n]...)
			go func(query []byte, from *net.UDPAddr) {
				q, _, ok := dnsParseQuery(query, domain)
				if ok && len(q.payload) > 0 && counter.Add(1)%3 == 0 {
					p := append([]byte(nil), q.payload...)
					p[len(p)/2] ^= 0x40
					query = dnsBuildQuery(q.txID, domain, q.clientID, p)
					upTampered.Add(1)
				}
				uc, err := net.DialUDP("udp", nil, upstream)
				if err != nil {
					return
				}
				defer uc.Close()
				_ = uc.SetDeadline(time.Now().Add(5 * time.Second))
				if _, err := uc.Write(query); err != nil {
					return
				}
				rb := make([]byte, 65535)
				rn, err := uc.Read(rb)
				if err != nil {
					return
				}
				resp := rb[:rn]
				if ok {
					if body, perr := dnsParseTXTResponse(resp); perr == nil {
						dgrams := dnsUnpackDatagrams(body)
						if len(dgrams) > 0 && counter.Add(1)%3 == 0 {
							d := append([]byte(nil), dgrams[0]...)
							d[len(d)-1] ^= 0x01
							dgrams[0] = d
							resp = dnsBuildResponse(q.txID, q.questionWire, dnsRcodeNoError, dnsPackDatagrams(dgrams))
							downTampered.Add(1)
						}
					}
				}
				_, _ = proxy.WriteToUDP(resp, from)
			}(query, from)
		}
	}()

	tc.DNSResolver = proxy.LocalAddr().String()
	before := dnsAEADDropped.Load()
	addr := startCarrierEntry(t, forwardDNSTransportTraffic, peer, tc, strconv.Itoa(echoPort))
	carrierEchoRoundTrip(t, addr, 32*1024)

	if upTampered.Load() == 0 || downTampered.Load() == 0 {
		t.Fatalf("proxy did not tamper: up=%d down=%d", upTampered.Load(), downTampered.Load())
	}
	if dnsAEADDropped.Load()-before == 0 {
		t.Fatal("tampered packets were not dropped by the AEAD layer")
	}
}
