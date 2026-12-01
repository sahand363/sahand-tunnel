package main

import (
	"bufio"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type sharedThrottleBucket struct {
	mu               sync.Mutex
	bytesLimitPerSec int64
	bytesSentThisSec int64
	lastSecStart     time.Time
}

type throttledWriter struct {
	w       io.Writer
	counter *uint64
	bucket  *sharedThrottleBucket
}

var (
	discoveryMu     sync.Mutex
	discoveryCancel = make(map[string]chan struct{})

	engineMu          sync.Mutex
	activeListeners   = make(map[string][]net.Listener)
	activePacketConns = make(map[string][]net.PacketConn)

	sharedBuckets   = make(map[int64]*sharedThrottleBucket)
	sharedBucketsMu sync.Mutex

	appRxBytes uint64
	appTxBytes uint64
)

func newThrottledWriter(w io.Writer, counter *uint64, mbPerSec float64) io.Writer {
	limit := int64(mbPerSec * 1024.0 * 1024.0)
	if limit <= 0 {
		return &throttledWriter{w: w, counter: counter, bucket: nil}
	}
	sharedBucketsMu.Lock()
	b, ok := sharedBuckets[limit]
	if !ok {
		b = &sharedThrottleBucket{
			bytesLimitPerSec: limit,
			lastSecStart:     time.Now(),
		}
		sharedBuckets[limit] = b
	}
	sharedBucketsMu.Unlock()
	return &throttledWriter{w: w, counter: counter, bucket: b}
}

func parseSpeedLimit(raw string) float64 {
	val, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
	if err != nil || val < 0 {
		return 0
	}
	return val
}

func (t *throttledWriter) Write(p []byte) (int, error) {
	if t.bucket == nil || t.bucket.bytesLimitPerSec <= 0 {
		n, err := t.w.Write(p)
		if n > 0 {
			atomic.AddUint64(t.counter, uint64(n))
		}
		return n, err
	}
	total := 0
	for len(p) > 0 {
		t.bucket.mu.Lock()
		now := time.Now()
		if now.Sub(t.bucket.lastSecStart) >= 250*time.Millisecond {
			t.bucket.bytesSentThisSec = 0
			t.bucket.lastSecStart = now
		}
		windowLimit := t.bucket.bytesLimitPerSec / 4
		if windowLimit < 16384 {
			windowLimit = 16384
		}
		avail := windowLimit - t.bucket.bytesSentThisSec
		if avail <= 0 {
			t.bucket.mu.Unlock()
			time.Sleep(15 * time.Millisecond)
			continue
		}
		chunk := int64(len(p))
		if chunk > avail {
			chunk = avail
		}
		if chunk > 32768 {
			chunk = 32768
		}
		t.bucket.bytesSentThisSec += chunk
		t.bucket.mu.Unlock()

		n, err := t.w.Write(p[:chunk])
		total += n
		if n > 0 {
			atomic.AddUint64(t.counter, uint64(n))
		}
		if err != nil {
			return total, err
		}
		p = p[chunk:]
	}
	return total, nil
}

func enableKeepAlive(c net.Conn) {
	if tcp, ok := c.(*net.TCPConn); ok {
		_ = tcp.SetKeepAlive(true)
		_ = tcp.SetKeepAlivePeriod(20 * time.Second)
		_ = tcp.SetNoDelay(true)
	}
}

func verifyCertPin(rawCerts [][]byte, expectedPin string) error {
	expectedPin = strings.ToLower(strings.TrimSpace(strings.ReplaceAll(expectedPin, ":", "")))
	if expectedPin == "" {
		return nil
	}
	if len(rawCerts) == 0 {
		return errors.New("no peer certificate presented")
	}
	sum := sha256.Sum256(rawCerts[0])
	actualPin := hex.EncodeToString(sum[:])
	if !strings.EqualFold(actualPin, expectedPin) {
		return fmt.Errorf("certificate pin mismatch")
	}
	return nil
}

// pinVerifyConnection returns a tls VerifyConnection callback that enforces the
// SHA-256 certificate pin of the peer's leaf certificate (empty pin = no check,
// matching verifyCertPin semantics for legacy pairings).
func pinVerifyConnection(pin string) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		raw := make([][]byte, 0, len(cs.PeerCertificates))
		for _, c := range cs.PeerCertificates {
			raw = append(raw, c.Raw)
		}
		return verifyCertPin(raw, pin)
	}
}

// peerPin picks the per-tunnel pin first, then the peer-wide pin.
func peerPin(peer ServerPeer, tc TunnelConfig) string {
	if pin := strings.TrimSpace(tc.CertPin); pin != "" {
		return pin
	}
	return strings.TrimSpace(peer.RemoteCertPin)
}

func parsePortList(raw string) []string {
	var res []string
	for _, part := range strings.Split(raw, ",") {
		p := strings.TrimSpace(part)
		if strings.Contains(p, ":") {
			segs := strings.Split(p, ":")
			p = segs[len(segs)-1]
		}
		if n, err := strconv.Atoi(p); err == nil && n >= 1 && n <= 65535 {
			res = append(res, strconv.Itoa(n))
		}
	}
	return res
}

func formatConnectionInitiator(localRole, direction string) string {
	if localRole == "master" {
		if direction == "outbound" {
			return "Master → Agent"
		}
		return "Agent → Master"
	}
	if direction == "outbound" {
		return "Agent → Master"
	}
	return "Master → Agent"
}

func shouldBindEntryPorts() bool {
	stateMu.RLock()
	role := appCfg.Role
	stateMu.RUnlock()
	return role != "agent"
}

func stopAllServerListeners(peerID string) {
	stopWSSPeerResources(peerID)
	stopQUICPeerResources(peerID)
	stopRatholePeerResources(peerID)
	stopNoiseStealthPeerResources(peerID)
	stopReverseTCPPeerResources(peerID)
	stopSOCKS5PeerResources(peerID)
	stopSSHTunnelPeerResources(peerID)
	stopUDPRelayPeerResources(peerID)
	stopDNSTransportPeerResources(peerID)
	stopWebTransportPeerResources(peerID)
	stopHysteriaPeerResources(peerID)
	stopTCPMultiplexPeerResources(peerID)
	stopWSMultiplexPeerResources(peerID)
	stopSahandRawPeerResources(peerID)
	stopGREFRPPeerResources(peerID)
	stopSpoofWGPeerResources(peerID)
	stopSpoofNativePeerResources(peerID)
	stopAnyTLSPeerResources(peerID)

	engineMu.Lock()
	defer engineMu.Unlock()
	if list, ok := activeListeners[peerID]; ok {
		for _, ln := range list {
			_ = ln.Close()
		}
		delete(activeListeners, peerID)
	}
	if pList, ok := activePacketConns[peerID]; ok {
		for _, pc := range pList {
			_ = pc.Close()
		}
		delete(activePacketConns, peerID)
	}
}

// listenerSyncMu serialises syncServerListeners. Callers run concurrently (panel
// save, discovery loop, every incoming parity sync on the agent); unserialised,
// two runs interleaved stop/bind, the loser failed to bind ("address in use") and
// then overwrote activeListeners, orphaning the winner's listeners. Those kept
// serving a stale TunnelConfig (e.g. Enabled=false) forever and could no longer be
// closed or rebound.
var listenerSyncMu sync.Mutex

func shortPeerID(id string) string {
	if len(id) > 6 {
		return id[:6]
	}
	return id
}

// Coalesced asynchronous resync for the panel save handlers: the HTTP request
// returns as soon as the config is saved. At most one resync per peer waits;
// it binds from the config current when it starts (syncServerListeners always
// re-reads it under listenerSyncMu), so later saves are covered by it and the
// listenerSyncMu serialisation (orphaned-listener fix) is kept.
var (
	resyncPendingMu sync.Mutex
	resyncPending   = map[string]bool{}
)

func scheduleListenerResync(peer ServerPeer) {
	resyncPendingMu.Lock()
	if resyncPending[peer.ID] {
		resyncPendingMu.Unlock()
		return
	}
	resyncPending[peer.ID] = true
	resyncPendingMu.Unlock()
	go func() {
		listenerSyncMu.Lock()
		defer listenerSyncMu.Unlock()
		resyncPendingMu.Lock()
		delete(resyncPending, peer.ID)
		resyncPendingMu.Unlock()
		syncServerListenersLocked(peer)
	}()
}

func syncServerListeners(peer ServerPeer) {
	waitStart := time.Now()
	listenerSyncMu.Lock()
	defer listenerSyncMu.Unlock()
	if w := time.Since(waitStart); w >= time.Second {
		log.Printf("listener resync for peer %s waited %dms for a concurrent resync", shortPeerID(peer.ID), w.Milliseconds())
	}
	syncServerListenersLocked(peer)
}

// syncServerListenersLocked does the work; caller holds listenerSyncMu.
func syncServerListenersLocked(peer ServerPeer) {

	// A caller's snapshot may be older than the config a concurrent run applied;
	// always bind from the current config of this peer when it is known.
	stateMu.RLock()
	for i := range appCfg.Servers {
		if appCfg.Servers[i].ID == peer.ID {
			peer = appCfg.Servers[i]
			break
		}
	}
	stateMu.RUnlock()

	syncStart := time.Now()
	stopAllServerListeners(peer.ID)
	stopDur := time.Since(syncStart)

	var bound []net.Listener
	var boundUDP []net.PacketConn
	tunnels := normalizeTunnels(peer.Tunnels)
	bindEntries := shouldBindEntryPorts()

	// Per-method start timing (logged only when a resync is slow).
	var slowParts []string
	lastID, lastStart := 0, time.Now()
	markStart := func(id int) {
		if lastID != 0 {
			if d := time.Since(lastStart); d >= 100*time.Millisecond {
				slowParts = append(slowParts, fmt.Sprintf("%02d=%dms", lastID, d.Milliseconds()))
			}
		}
		lastID, lastStart = id, time.Now()
	}
	defer func() {
		markStart(0)
		if total := time.Since(syncStart); total >= time.Second {
			log.Printf("listener resync for peer %s took %dms (stop %dms) slow: %s",
				shortPeerID(peer.ID), total.Milliseconds(), stopDur.Milliseconds(), strings.Join(slowParts, " "))
		}
	}()

	for _, tun := range tunnels {
		tc := tun
		markStart(tc.ID)
		if !tc.Implemented {
			continue
		}

		// Method 27 (Spoof Pipe): drives the external spoof-tunnel core; adapters WireGuard or the AEAD UDP envelope ("pure"/"quic"/"noise")
		if tc.ID == 27 {
			tLn, uConn, err := startSpoofNativeServer(peer, tc)
			if err == nil {
				if tLn != nil {
					bound = append(bound, tLn)
				}
				if uConn != nil {
					boundUDP = append(boundUDP, uConn)
				}
			}
			if tc.Enabled && peer.IP != "" && bindEntries {
				forwardPorts := parsePortList(tc.ForwardPorts)
				for _, fp := range forwardPorts {
					targetPort := fp
					entryLn, err := net.Listen("tcp", "0.0.0.0:"+targetPort)
					if err == nil {
						bound = append(bound, entryLn)
						go acceptTrafficEntryLoop(entryLn, peer, tc, targetPort)
						if udpEntry := startSpoofNativeUDPEntryForwarder(peer, tc, targetPort); udpEntry != nil {
							boundUDP = append(boundUDP, udpEntry)
						}
					}
				}
			}
			continue
		}

		// Method 26 (Spoof + WireGuard): Bidirectional IP-Spoofing Pipe + WireGuard Overlay Engine
		if tc.ID == 26 {
			if ln, err := startSpoofWGServerListener(peer, tc); err == nil && ln != nil {
				bound = append(bound, ln)
			}
			if tc.Enabled && peer.IP != "" && bindEntries {
				forwardPorts := parsePortList(tc.ForwardPorts)
				for _, fp := range forwardPorts {
					targetPort := fp
					entryLn, err := net.Listen("tcp", "0.0.0.0:"+targetPort)
					if err == nil {
						bound = append(bound, entryLn)
						go acceptTrafficEntryLoop(entryLn, peer, tc, targetPort)
						if udpEntry := startSpoofWGUDPEntryForwarder(peer, tc, targetPort); udpEntry != nil {
							boundUDP = append(boundUDP, udpEntry)
						}
					}
				}
			}
			continue
		}

		// Method 25 (GRE + TLS Carrier): Point-to-Point GRE Tunnel + built-in TLS carrier (FRP is not run)
		if tc.ID == 25 {
			cLn, eLns, uConns, err := startGREFRPServer(peer, tc)
			if err == nil {
				if cLn != nil {
					bound = append(bound, cLn)
				}
				bound = append(bound, eLns...)
				boundUDP = append(boundUDP, uConns...)
			}
			continue
		}

		// Method 24 (SAHAND-RAW): Raw Packet Tunnel Engine (RFC 793 Framing + X25519/ChaCha20-Poly1305 + ARQ + Mux)
		if tc.ID == 24 {
			if pConn, err := startSahandRawServer(peer, tc); err == nil && pConn != nil {
				boundUDP = append(boundUDP, pConn)
			}
			if tc.Enabled && peer.IP != "" && bindEntries {
				forwardPorts := parsePortList(tc.ForwardPorts)
				for _, fp := range forwardPorts {
					targetPort := fp
					entryLn, err := net.Listen("tcp", "0.0.0.0:"+targetPort)
					if err == nil {
						bound = append(bound, entryLn)
						go acceptTrafficEntryLoop(entryLn, peer, tc, targetPort)
						if udpEntry := startSahandRawUDPEntryForwarder(peer, tc, targetPort); udpEntry != nil {
							boundUDP = append(boundUDP, udpEntry)
						}
					}
				}
			}
			continue
		}

		// Method 01 (WSS): Standards-compliant RFC 6455 WebSocket Secure Server & Upgrader
		if tc.ID == 1 {
			if ln, err := startWSSServerListener(peer, tc); err == nil {
				bound = append(bound, ln)
			}
			if tc.Enabled && peer.IP != "" && bindEntries {
				forwardPorts := parsePortList(tc.ForwardPorts)
				for _, fp := range forwardPorts {
					targetPort := fp
					entryLn, err := net.Listen("tcp", "0.0.0.0:"+targetPort)
					if err == nil {
						bound = append(bound, entryLn)
						go acceptTrafficEntryLoop(entryLn, peer, tc, targetPort)
					}
				}
			}
			continue
		}

		// Method 23 (HTTP Upgrade): Genuine RFC 9110 Section 7.8 / Xray httpupgrade (101 Switching Protocols + Raw Stream)
		if tc.ID == 23 {
			if ln, err := startHTTPUpgradeServerListener(peer, tc); err == nil {
				bound = append(bound, ln)
			}
			if tc.Enabled && peer.IP != "" && bindEntries {
				forwardPorts := parsePortList(tc.ForwardPorts)
				for _, fp := range forwardPorts {
					targetPort := fp
					entryLn, err := net.Listen("tcp", "0.0.0.0:"+targetPort)
					if err == nil {
						bound = append(bound, entryLn)
						go acceptTrafficEntryLoop(entryLn, peer, tc, targetPort)
					}
				}
			}
			continue
		}

		// Method 22 (WebSocket Multiplex): RFC 6455 WebSocket over TLS carrying an smux v2 session (mux_smux.go)
		if tc.ID == 22 {
			if ln, err := startWSMultiplexServerListener(peer, tc); err == nil {
				bound = append(bound, ln)
			}
			if tc.Enabled && peer.IP != "" && bindEntries {
				forwardPorts := parsePortList(tc.ForwardPorts)
				for _, fp := range forwardPorts {
					targetPort := fp
					entryLn, err := net.Listen("tcp", "0.0.0.0:"+targetPort)
					if err == nil {
						bound = append(bound, entryLn)
						go acceptTrafficEntryLoop(entryLn, peer, tc, targetPort)
					}
				}
			}
			continue
		}

		// Method 21 (TCP Multiplex): HMAC-authenticated raw TCP carrying an smux v2 session (mux_smux.go)
		if tc.ID == 21 {
			if ln, err := startTCPMultiplexServerListener(peer, tc); err == nil {
				bound = append(bound, ln)
			}
			if tc.Enabled && peer.IP != "" && bindEntries {
				forwardPorts := parsePortList(tc.ForwardPorts)
				for _, fp := range forwardPorts {
					targetPort := fp
					entryLn, err := net.Listen("tcp", "0.0.0.0:"+targetPort)
					if err == nil {
						bound = append(bound, entryLn)
						go acceptTrafficEntryLoop(entryLn, peer, tc, targetPort)
					}
				}
			}
			continue
		}

		// Method 20 (mTLS Stream): Genuine TLS 1.3 Mutual X.509 Certificate Authentication
		if tc.ID == 20 {
			if ln, err := startMTLSStreamServerListener(peer, tc); err == nil {
				bound = append(bound, ln)
			}
			if tc.Enabled && peer.IP != "" && bindEntries {
				forwardPorts := parsePortList(tc.ForwardPorts)
				for _, fp := range forwardPorts {
					targetPort := fp
					entryLn, err := net.Listen("tcp", "0.0.0.0:"+targetPort)
					if err == nil {
						bound = append(bound, entryLn)
						go acceptTrafficEntryLoop(entryLn, peer, tc, targetPort)
					}
				}
			}
			continue
		}

		// Method 19 (WebTransport): WebTransport over HTTP/3 (Extended CONNECT) on UDP + HTTP/2-over-TLS fallback on TCP
		if tc.ID == 19 {
			uConn, tLn := startWebTransportServer(peer, tc)
			if uConn != nil {
				boundUDP = append(boundUDP, uConn)
			}
			if tLn != nil {
				bound = append(bound, tLn)
			}
			if tc.Enabled && peer.IP != "" && bindEntries {
				forwardPorts := parsePortList(tc.ForwardPorts)
				for _, fp := range forwardPorts {
					targetPort := fp
					entryLn, err := net.Listen("tcp", "0.0.0.0:"+targetPort)
					if err == nil {
						bound = append(bound, entryLn)
						go acceptTrafficEntryLoop(entryLn, peer, tc, targetPort)
						if udpEntry := startWebTransportUDPEntryForwarder(peer, tc, targetPort); udpEntry != nil {
							boundUDP = append(boundUDP, udpEntry)
						}
					}
				}
			}
			continue
		}

		// Method 29 (Hysteria2-style QUIC): HTTP/3 auth + Salamander over UDP (EXPERIMENTAL)
		if tc.ID == 29 {
			if pc, err := startHysteriaServer(peer, tc); err == nil {
				boundUDP = append(boundUDP, pc)
			}
			if tc.Enabled && peer.IP != "" && bindEntries {
				for _, fp := range parsePortList(tc.ForwardPorts) {
					targetPort := fp
					if entryLn, err := net.Listen("tcp", "0.0.0.0:"+targetPort); err == nil {
						bound = append(bound, entryLn)
						go acceptTrafficEntryLoop(entryLn, peer, tc, targetPort)
					}
				}
			}
			continue
		}

		// Method 18 (HTTP Long Polling): Streaming HTTP/1.1 Event-Stream Carrier
		if tc.ID == 18 {
			if ln, err := startHTTPLongPollingServerListener(peer, tc); err == nil {
				bound = append(bound, ln)
			}
			if tc.Enabled && peer.IP != "" && bindEntries {
				forwardPorts := parsePortList(tc.ForwardPorts)
				for _, fp := range forwardPorts {
					targetPort := fp
					entryLn, err := net.Listen("tcp", "0.0.0.0:"+targetPort)
					if err == nil {
						bound = append(bound, entryLn)
						go acceptTrafficEntryLoop(entryLn, peer, tc, targetPort)
					}
				}
			}
			continue
		}

		// Method 17 (TLS over TCP): Record-Layer Authenticated TLS over TCP
		if tc.ID == 17 {
			if ln, err := startTLSOverTCPServerListener(peer, tc); err == nil {
				bound = append(bound, ln)
			}
			if tc.Enabled && peer.IP != "" && bindEntries {
				forwardPorts := parsePortList(tc.ForwardPorts)
				for _, fp := range forwardPorts {
					targetPort := fp
					entryLn, err := net.Listen("tcp", "0.0.0.0:"+targetPort)
					if err == nil {
						bound = append(bound, entryLn)
						go acceptTrafficEntryLoop(entryLn, peer, tc, targetPort)
					}
				}
			}
			continue
		}

		// Method 16 (DNS Tunnel): dnstt-style authoritative DNS server (UDP+TCP) carrying KCP+smux
		if tc.ID == 16 {
			uConn, tLn := startDNSTransportServer(peer, tc)
			if uConn != nil {
				boundUDP = append(boundUDP, uConn)
			}
			if tLn != nil {
				bound = append(bound, tLn)
			}
			if tc.Enabled && peer.IP != "" && bindEntries {
				forwardPorts := parsePortList(tc.ForwardPorts)
				for _, fp := range forwardPorts {
					targetPort := fp
					entryLn, err := net.Listen("tcp", "0.0.0.0:"+targetPort)
					if err == nil {
						bound = append(bound, entryLn)
						go acceptTrafficEntryLoop(entryLn, peer, tc, targetPort)
						if udpEntry := startDNSTransportUDPEntryForwarder(peer, tc, targetPort); udpEntry != nil {
							boundUDP = append(boundUDP, udpEntry)
						}
					}
				}
			}
			continue
		}

		// Method 15 (UDP Relay): Authenticated Binary UDP Datagram Relay + Companion Stream Carrier
		if tc.ID == 15 {
			uConn, tLn := startUDPRelayServer(peer, tc)
			if uConn != nil {
				boundUDP = append(boundUDP, uConn)
			}
			if tLn != nil {
				bound = append(bound, tLn)
			}
			if tc.Enabled && peer.IP != "" && bindEntries {
				forwardPorts := parsePortList(tc.ForwardPorts)
				for _, fp := range forwardPorts {
					targetPort := fp
					entryLn, err := net.Listen("tcp", "0.0.0.0:"+targetPort)
					if err == nil {
						bound = append(bound, entryLn)
						go acceptTrafficEntryLoop(entryLn, peer, tc, targetPort)
						if udpEntry := startUDPRelayEntryForwarder(peer, tc, targetPort); udpEntry != nil {
							boundUDP = append(boundUDP, udpEntry)
						}
					}
				}
			}
			continue
		}

		// Method 14 (Raw TCP): Zero-ASCII Binary Preamble + Unframed Raw TCP Splicing
		if tc.ID == 14 {
			if ln, err := startRawTCPServerListener(peer, tc); err == nil {
				bound = append(bound, ln)
			}
			if tc.Enabled && peer.IP != "" && bindEntries {
				forwardPorts := parsePortList(tc.ForwardPorts)
				for _, fp := range forwardPorts {
					targetPort := fp
					entryLn, err := net.Listen("tcp", "0.0.0.0:"+targetPort)
					if err == nil {
						bound = append(bound, entryLn)
						go acceptTrafficEntryLoop(entryLn, peer, tc, targetPort)
					}
				}
			}
			continue
		}

		// Method 13 (SSH Tunnel): Genuine RFC 4251-4254 SSH-2 Server & direct-tcpip Channels
		if tc.ID == 13 {
			if ln, err := startSSHTunnelServerListener(peer, tc); err == nil {
				bound = append(bound, ln)
			}
			if tc.Enabled && peer.IP != "" && bindEntries {
				forwardPorts := parsePortList(tc.ForwardPorts)
				for _, fp := range forwardPorts {
					targetPort := fp
					entryLn, err := net.Listen("tcp", "0.0.0.0:"+targetPort)
					if err == nil {
						bound = append(bound, entryLn)
						go acceptTrafficEntryLoop(entryLn, peer, tc, targetPort)
					}
				}
			}
			continue
		}

		// Method 12 (SOCKS5): Genuine RFC 1928 + RFC 1929 SOCKS5 Server (TCP CONNECT + UDP ASSOCIATE)
		if tc.ID == 12 {
			if ln, err := startSOCKS5ServerListener(peer, tc); err == nil {
				bound = append(bound, ln)
			}
			if tc.Enabled && peer.IP != "" && bindEntries {
				forwardPorts := parsePortList(tc.ForwardPorts)
				for _, fp := range forwardPorts {
					targetPort := fp
					entryLn, err := net.Listen("tcp", "0.0.0.0:"+targetPort)
					if err == nil {
						bound = append(bound, entryLn)
						go acceptTrafficEntryLoop(entryLn, peer, tc, targetPort)
						if udpEntry := startSOCKS5UDPEntryForwarder(peer, tc, targetPort); udpEntry != nil {
							boundUDP = append(boundUDP, udpEntry)
						}
					}
				}
			}
			continue
		}

		// Method 11 (Reverse TCP): Warm Reverse Socket Pool + Control Channel
		if tc.ID == 11 {
			if ln, err := startReverseTCPServerListener(peer, tc); err == nil {
				bound = append(bound, ln)
			}
			if tc.Enabled && peer.IP != "" {
				startReverseTCPClientWorker(peer, tc)
				if bindEntries {
					forwardPorts := parsePortList(tc.ForwardPorts)
					for _, fp := range forwardPorts {
						targetPort := fp
						entryLn, err := net.Listen("tcp", "0.0.0.0:"+targetPort)
						if err == nil {
							bound = append(bound, entryLn)
							go acceptTrafficEntryLoop(entryLn, peer, tc, targetPort)
						}
					}
				}
			}
			continue
		}

		// Method 10 (Noise TCP Stealth): Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s with obfuscated length headers
		if tc.ID == 10 {
			if ln, err := startNoiseStealthServerListener(peer, tc); err == nil {
				bound = append(bound, ln)
			}
			if tc.Enabled && peer.IP != "" && bindEntries {
				forwardPorts := parsePortList(tc.ForwardPorts)
				for _, fp := range forwardPorts {
					targetPort := fp
					entryLn, err := net.Listen("tcp", "0.0.0.0:"+targetPort)
					if err == nil {
						bound = append(bound, entryLn)
						go acceptTrafficEntryLoop(entryLn, peer, tc, targetPort)
						if udpEntry := startNoiseStealthUDPEntryForwarder(peer, tc, targetPort); udpEntry != nil {
							boundUDP = append(boundUDP, udpEntry)
						}
					}
				}
			}
			continue
		}

		// Method 09 (Rathole): Genuine Noise_NK_25519_ChaChaPoly_BLAKE2s listener + Reverse Control Channel
		if tc.ID == 9 {
			if ln, err := startRatholeServerListener(peer, tc); err == nil {
				bound = append(bound, ln)
			}
			if tc.Enabled && peer.IP != "" {
				startRatholeReverseClient(peer, tc)
				if bindEntries {
					forwardPorts := parsePortList(tc.ForwardPorts)
					for _, fp := range forwardPorts {
						targetPort := fp
						entryLn, err := net.Listen("tcp", "0.0.0.0:"+targetPort)
						if err == nil {
							bound = append(bound, entryLn)
							go acceptTrafficEntryLoop(entryLn, peer, tc, targetPort)
							if udpEntry := startRatholeUDPEntryForwarder(peer, tc, targetPort); udpEntry != nil {
								boundUDP = append(boundUDP, udpEntry)
							}
						}
					}
				}
			}
			continue
		}

		// Method 05 (ShadowTLS v3, experimental): own server on its own port;
		// unauthenticated connections are relayed to shadowtls_handshake.
		if tc.ID == 5 {
			if ln, err := startShadowTLSServerListener(peer, tc); err == nil {
				bound = append(bound, ln)
			}
			if tc.Enabled && peer.IP != "" && bindEntries {
				for _, fp := range parsePortList(tc.ForwardPorts) {
					targetPort := fp
					if entryLn, err := net.Listen("tcp", "0.0.0.0:"+targetPort); err == nil {
						bound = append(bound, entryLn)
						go acceptTrafficEntryLoop(entryLn, peer, tc, targetPort)
					}
				}
			}
			continue
		}

		// Method 28 (REALITY, experimental): xtls/reality server on its own port;
		// unauthenticated connections are forwarded to reality_dest.
		if tc.ID == 28 {
			if ln, err := startRealityServerListener(peer, tc); err == nil {
				bound = append(bound, ln)
			}
			if tc.Enabled && peer.IP != "" && bindEntries {
				for _, fp := range parsePortList(tc.ForwardPorts) {
					targetPort := fp
					if entryLn, err := net.Listen("tcp", "0.0.0.0:"+targetPort); err == nil {
						bound = append(bound, entryLn)
						go acceptTrafficEntryLoop(entryLn, peer, tc, targetPort)
					}
				}
			}
			continue
		}

		// Method 02 (gRPC) and Method 03 (HTTP/2): real protocol servers on the
		// method's own port (google.golang.org/grpc, golang.org/x/net/http2).
		if tc.ID == 2 || tc.ID == 3 {
			var ln net.Listener
			var err error
			if tc.ID == 2 {
				ln, err = startGRPCServerListener(peer, tc)
			} else {
				ln, err = startHTTP2ServerListener(peer, tc)
			}
			if err == nil {
				bound = append(bound, ln)
			}
			if tc.Enabled && peer.IP != "" && bindEntries {
				forwardPorts := parsePortList(tc.ForwardPorts)
				for _, fp := range forwardPorts {
					targetPort := fp
					entryLn, err := net.Listen("tcp", "0.0.0.0:"+targetPort)
					if err == nil {
						bound = append(bound, entryLn)
						go acceptTrafficEntryLoop(entryLn, peer, tc, targetPort)
					}
				}
			}
			continue
		}

		// Method 30 (AnyTLS-style padded TLS): own listener + entry ports, see anytls.go.
		if tc.ID == 30 {
			bound = append(bound, startAnyTLSPeerListeners(peer, tc, bindEntries)...)
			continue
		}

		// Method 07 (Trojan, experimental): own listener + entry ports, see trojan.go.
		if tc.ID == 7 {
			bound = append(bound, startTrojanPeerListeners(peer, tc, bindEntries)...)
			continue
		}

		if tc.ID == 8 {
			_ = registerQUICPeerListener(peer, tc)
		}

		listenAddr := fmt.Sprintf("0.0.0.0:%d", tc.ListenPort)
		var ln net.Listener
		var err error
		if tc.ID == 6 {
			ln, err = net.Listen("tcp", listenAddr)
		} else {
			nextProtos := []string{"http/1.1"}
			if tc.ID == 8 {
				nextProtos = quicTCPFallbackALPN
			}
			tlsCfg := &tls.Config{
				Certificates: []tls.Certificate{localCert},
				MinVersion:   tls.VersionTLS12,
				NextProtos:   nextProtos,
			}
			ln, err = tls.Listen("tcp", listenAddr, tlsCfg)
		}

		if err == nil {
			bound = append(bound, ln)
			go acceptTunnelServerLoop(ln, peer.ID, tc)
		}

		// Engine 2: Bind local forwarding entry ports ONLY on the Entry Server (Master) when Traffic Tunnel toggle is ON
		if tc.Enabled && peer.IP != "" && bindEntries {
			forwardPorts := parsePortList(tc.ForwardPorts)
			for _, fp := range forwardPorts {
				targetPort := fp
				entryLn, err := net.Listen("tcp", "0.0.0.0:"+targetPort)
				if err == nil {
					bound = append(bound, entryLn)
					go acceptTrafficEntryLoop(entryLn, peer, tc, targetPort)
					if tc.ID == 8 {
						if udpEntry := startQUICUDPEntryForwarder(peer, tc, targetPort); udpEntry != nil {
							boundUDP = append(boundUDP, udpEntry)
						}
					}
				}
			}
		}
	}

	engineMu.Lock()
	activeListeners[peer.ID] = bound
	activePacketConns[peer.ID] = boundUDP
	engineMu.Unlock()
}

func acceptTunnelServerLoop(ln net.Listener, peerID string, tc TunnelConfig) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go handleIncomingTunnelConn(conn, peerID, tc)
	}
}

func handleIncomingTunnelConn(conn net.Conn, peerID string, tc TunnelConfig) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	// Method 06 and the TCP fallback of 08 use binary framing (tunnel_binframe.go).
	if tc.ID == 6 || tc.ID == 8 {
		handleBinaryTunnelConn(conn, peerID, tc)
		return
	}

	remoteHost, _, _ := net.SplitHostPort(conn.RemoteAddr().String())

	br := bufio.NewReader(conn)
	firstLine, err := br.ReadString('\n')
	if err != nil {
		return
	}

	// A raw HTTP/2 preface is not served here: method 03 runs its own
	// x/net/http2 server on its own port.
	if strings.HasPrefix(firstLine, "PRI * HTTP/2.0") {
		return
	}

	parts := strings.Fields(firstLine)
	if len(parts) < 2 {
		return
	}

	var targetPort, syncPayloadB64, timeHeader, authHeader string
	for {
		line, err := br.ReadString('\n')
		if err != nil || line == "\r\n" || line == "\n" {
			break
		}
		low := strings.ToLower(line)
		if strings.HasPrefix(low, "x-sahand-sync:") {
			syncPayloadB64 = strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
		} else if strings.HasPrefix(low, "x-sahand-time:") {
			timeHeader = strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
		} else if strings.HasPrefix(low, "proxy-authorization:") {
			authHeader = strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
		}
	}

	// Method 04 carries the target in the CONNECT request line
	// ("CONNECT probe:<n>" or "CONNECT 127.0.0.1:<port>"); parity sync is a
	// GET with X-Sahand-Sync. Nothing else is accepted on this listener.
	if parts[0] == "CONNECT" {
		if strings.HasPrefix(parts[1], "probe:") {
			targetPort = parts[1]
		} else if idx := strings.LastIndex(parts[1], ":"); idx >= 0 {
			targetPort = parts[1][idx+1:]
		}
	}

	// Every request on this listener must be authenticated with the pairing
	// secret of the peer the listener is bound to (see tunnel_auth.go). The
	// purpose binds the credential to the sync payload / probe / target port.
	var purpose string
	switch {
	case syncPayloadB64 != "":
		purpose = tunnelSyncPurpose(syncPayloadB64)
	case strings.HasPrefix(targetPort, "probe:"):
		purpose = tunnelProbePurpose(strings.TrimPrefix(targetPort, "probe:"))
	default:
		purpose = tunnelForwardPurpose(targetPort)
	}
	authedPeerID, authErr := verifyTunnelAuthHeader(authHeader, peerID, purpose)
	if authErr != nil {
		rejectTunnelRequest(conn)
		return
	}

	if timeHeader != "" {
		applyMasterTimeHeader(timeHeader)
	}

	// Engine 1: Config Sync & Lifeline Handshake (authenticated above)
	if syncPayloadB64 != "" {
		raw, err := base64.StdEncoding.DecodeString(syncPayloadB64)
		if err != nil {
			return
		}
		var pkt SyncPacket
		if json.Unmarshal(raw, &pkt) != nil {
			return
		}
		if pkt.PeerID != "" && pkt.PeerID != authedPeerID {
			rejectTunnelRequest(conn)
			return
		}
		resp := processIncomingSync(authedPeerID, remoteHost, pkt)
		respBytes, _ := json.Marshal(resp)
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"))
		_, _ = conn.Write(respBytes)
		return
	}

	// Only method 04 (HTTP CONNECT) uses this text path; anything that is not
	// a CONNECT gets the same rejection as a failed credential.
	if parts[0] != "CONNECT" || tc.ID != 4 {
		rejectTunnelRequest(conn)
		return
	}

	// Engine 1: Discovery Probe (Method 04)
	if strings.HasPrefix(targetPort, "probe:") {
		markPeerConnectedInbound(authedPeerID, remoteHost, tc.ID, tc.ListenPort, 1)
		handleHTTPConnectProbeReply(conn)
		return
	}

	// Engine 2: Actual Traffic Forwarding (strictly requires Traffic Tunnel toggle to be ON)
	if !tc.Enabled {
		_, _ = conn.Write([]byte("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n"))
		return
	}

	// Only ports explicitly listed in this tunnel's ForwardPorts may be
	// relayed to 127.0.0.1 (empty request = first configured port).
	allowedPort, portErr := authorizeWSSTargetPort(tc, targetPort)
	if portErr != nil {
		rejectTunnelRequest(conn)
		return
	}
	targetPort = allowedPort

	_ = conn.SetDeadline(time.Time{})

	handleHTTPConnectIncomingTraffic(conn, br, tc, targetPort)
}

func acceptTrafficEntryLoop(ln net.Listener, peer ServerPeer, tc TunnelConfig, targetPort string) {
	for {
		client, err := ln.Accept()
		if err != nil {
			return
		}
		enableKeepAlive(client)
		go handleTrafficEntryClient(client, peer, tc, targetPort)
	}
}

// entryTunnelFor picks the method that carries a new connection accepted on a
// master entry port. Each enabled method binds its own Forwarding Ports; when
// several enabled methods list the same port, only the first binds it, and the
// connection is carried by the current active method if that method lists the
// port too. This is what makes the automatic method rotation move traffic: give
// the methods you want to fail over between the same Forwarding Port. Otherwise
// (port not listed by the active method, no active method) the binding method
// carries it, as before.
func entryTunnelFor(peer ServerPeer, tc TunnelConfig, targetPort string) (ServerPeer, TunnelConfig) {
	stateMu.RLock()
	defer stateMu.RUnlock()
	if appCfg.Role != "master" {
		return peer, tc
	}
	for i := range appCfg.Servers {
		srv := &appCfg.Servers[i]
		if srv.ID != peer.ID {
			continue
		}
		if srv.ActiveMethodID <= 0 || srv.ActiveMethodID == tc.ID {
			return peer, tc
		}
		for j := range srv.Tunnels {
			at := srv.Tunnels[j]
			if at.ID != srv.ActiveMethodID {
				continue
			}
			if !at.Enabled || !at.Implemented {
				return peer, tc
			}
			for _, fp := range parsePortList(at.ForwardPorts) {
				if fp == targetPort {
					return *srv, at
				}
			}
			return peer, tc
		}
		return peer, tc
	}
	return peer, tc
}

func handleTrafficEntryClient(client net.Conn, peer ServerPeer, tc TunnelConfig, targetPort string) {
	peer, tc = entryTunnelFor(peer, tc, targetPort)
	switch tc.ID {
	case 2:
		forwardGRPCTraffic(client, peer, tc, targetPort)
	case 3:
		forwardHTTP2Traffic(client, peer, tc, targetPort)
	case 4:
		forwardHTTPConnectTraffic(client, peer, tc, targetPort)
	case 5:
		forwardShadowTLSTraffic(client, peer, tc, targetPort)
	case 6:
		forwardTCPRelayTraffic(client, peer, tc, targetPort)
	case 7:
		forwardTrojanTraffic(client, peer, tc, targetPort)
	case 8:
		forwardQUICTraffic(client, peer, tc, targetPort)
	case 9:
		forwardRatholeTraffic(client, peer, tc, targetPort)
	case 10:
		forwardNoiseStealthTraffic(client, peer, tc, targetPort)
	case 11:
		forwardReverseTCPTraffic(client, peer, tc, targetPort)
	case 12:
		forwardSOCKS5Traffic(client, peer, tc, targetPort)
	case 13:
		forwardSSHTunnelTraffic(client, peer, tc, targetPort)
	case 14, 15:
		forwardRawTCPTraffic(client, peer, tc, targetPort)
	case 16:
		forwardDNSTransportTraffic(client, peer, tc, targetPort)
	case 17:
		forwardTLSOverTCPTraffic(client, peer, tc, targetPort)
	case 18:
		forwardHTTPLongPollingTraffic(client, peer, tc, targetPort)
	case 19:
		forwardWebTransportTraffic(client, peer, tc, targetPort)
	case 29:
		forwardHysteriaTraffic(client, peer, tc, targetPort)
	case 20:
		forwardMTLSStreamTraffic(client, peer, tc, targetPort)
	case 21:
		forwardTCPMultiplexTraffic(client, peer, tc, targetPort)
	case 22:
		forwardWSMultiplexTraffic(client, peer, tc, targetPort)
	case 23:
		forwardHTTPUpgradeTraffic(client, peer, tc, targetPort)
	case 24:
		forwardSahandRawTraffic(client, peer, tc, targetPort)
	case 25:
		forwardGREFRPTraffic(client, peer, tc, targetPort)
	case 26:
		forwardSpoofWGTraffic(client, peer, tc, targetPort)
	case 27:
		forwardSpoofNativeTraffic(client, peer, tc, targetPort)
	case 28:
		forwardRealityTraffic(client, peer, tc, targetPort)
	case 30:
		forwardAnyTLSTraffic(client, peer, tc, targetPort)
	default:
		forwardWSSTraffic(client, peer, tc, targetPort)
	}
}

func recordLifelineEvent(peer *ServerPeer, mID int, mName string, port int, sec int, lat int64, dir, initiator string) {
	nowStr := formatMasterTimestamp(masterNow())
	if len(peer.RecentLifelines) > 0 {
		top := &peer.RecentLifelines[0]
		if top.MethodID == mID && top.Port == port && top.Direction == dir {
			if lat > 1 {
				top.LatencyMS = lat
			}
			top.Initiator = initiator
			return
		}
	}
	ev := LifelineEvent{
		MethodID:    mID,
		MethodName:  mName,
		Port:        port,
		Security:    sec,
		LatencyMS:   lat,
		Direction:   dir,
		Initiator:   initiator,
		ConnectedAt: nowStr,
	}
	history := []LifelineEvent{ev}
	for _, old := range peer.RecentLifelines {
		if len(history) >= 20 {
			break
		}
		history = append(history, old)
	}
	peer.RecentLifelines = history
}

// detachTunnels gives srv its own Tunnels backing array (and GREFRP copies)
// before an in-place write under stateMu. ServerPeer values handed to
// listeners and goroutines share the old array and read it without the lock;
// copy-on-write keeps those readers race-free.
func detachTunnels(srv *ServerPeer) {
	if srv == nil {
		return
	}
	ts := append([]TunnelConfig(nil), srv.Tunnels...)
	for i := range ts {
		if ts[i].GREFRP != nil {
			cp := *ts[i].GREFRP
			ts[i].GREFRP = &cp
		}
	}
	srv.Tunnels = ts
}

// tunnelEnabled reports whether method id is enabled (Traffic Tunnel on) and
// implemented in srv's config. Caller holds stateMu.
func tunnelEnabled(srv *ServerPeer, id int) bool {
	if srv == nil || id <= 0 {
		return false
	}
	for i := range srv.Tunnels {
		if srv.Tunnels[i].ID == id {
			return srv.Tunnels[i].Enabled && srv.Tunnels[i].Implemented
		}
	}
	return false
}

// clearActiveIfDisabled clears the active method when it is no longer enabled
// (disabled in the panel, or synced disabled from the master) and reports
// whether it did. Caller holds stateMu and should then restart discovery so an
// enabled method takes over.
func clearActiveIfDisabled(srv *ServerPeer) bool {
	if srv == nil || srv.ActiveMethodID <= 0 || tunnelEnabled(srv, srv.ActiveMethodID) {
		return false
	}
	srv.ActiveMethodID = 0
	srv.ActiveMethod = ""
	srv.ActivePort = 0
	srv.ActiveSecurity = 0
	srv.ActiveLatencyMS = 0
	srv.ActiveDirection = ""
	srv.LastInboundAt = 0
	if srv.Running {
		srv.Status = "TESTING"
	}
	return true
}

// inboundMaySetActive decides whether an inbound connection over methodID may
// become the active method. A disabled method never does. On the master the
// active method is chosen only by the master's own outbound probes: the master
// carries the traffic (entry ports bind only there), and before, the agent's
// probes and syncs (agent→master still working) kept re-marking the master
// active on a method the master could no longer reach, so it never failed over.
// An inbound connection on the master only records that the agent is alive
// (LastInboundAt), which also wakes a scheduled retry.
func inboundMaySetActive(srv *ServerPeer, role string, methodID int) bool {
	if role == "master" {
		return false
	}
	return tunnelEnabled(srv, methodID)
}

func markPeerConnectedInbound(peerID, remoteIP string, methodID, port int, latencyMS int64) {
	stateMu.Lock()
	defer stateMu.Unlock()

	initiator := formatConnectionInitiator(appCfg.Role, "inbound")
	testedStr := formatMasterClockSec(masterNow())

	for i := range appCfg.Servers {
		srv := &appCfg.Servers[i]
		if srv.ID == peerID || srv.IP == remoteIP || len(appCfg.Servers) == 1 {
			if !inboundMaySetActive(srv, appCfg.Role, methodID) {
				if appCfg.Role == "master" && tunnelEnabled(srv, methodID) {
					srv.LastInboundAt = time.Now().Unix()
				}
				break
			}
			srv.Status = "CONNECTED"
			srv.Running = true
			srv.NextRetryAt = ""
			srv.ActiveDirection = "inbound"
			srv.ActiveInitiator = initiator
			srv.LastInboundAt = time.Now().Unix()
			for _, m := range methodCatalogue {
				if m.ID == methodID {
					srv.ActiveMethodID = m.ID
					srv.ActiveMethod = m.Name
					srv.ActivePort = port
					srv.ActiveSecurity = m.Security
					if latencyMS > 1 || srv.ActiveLatencyMS == 0 {
						srv.ActiveLatencyMS = latencyMS
					}
					recordLifelineEvent(srv, m.ID, m.Name, port, m.Security, srv.ActiveLatencyMS, "inbound", initiator)
					break
				}
			}
			detachTunnels(srv)
			for j := range srv.Tunnels {
				if srv.Tunnels[j].ID == methodID {
					srv.Tunnels[j].LastDiscovery = MethodResult{
						MethodID:  methodID,
						Success:   true,
						Direction: "inbound",
						LatencyMS: srv.ActiveLatencyMS,
						TestedAt:  testedStr,
					}
					break
				}
			}
			_ = saveConfig(configPath(), appCfg)
			break
		}
	}
}

func processIncomingSync(localPeerID, remoteIP string, pkt SyncPacket) SyncResponse {
	stateMu.Lock()
	defer stateMu.Unlock()

	matched := false
	for i := range appCfg.Servers {
		if localPeerID != "" && appCfg.Servers[i].ID == localPeerID {
			matched = true
			break
		}
	}
	if !matched {
		return SyncResponse{OK: false}
	}

	if appCfg.Role == "agent" && pkt.MasterUnix > 0 {
		appCfg.MasterClockDelta = pkt.MasterUnix - time.Now().Unix()
		appCfg.MasterTZOffsetSec = pkt.MasterTZOff
		if pkt.MasterTZName != "" {
			appCfg.MasterTZName = pkt.MasterTZName
		}
	}

	var resp SyncResponse
	resp.OK = true
	resp.NodeID = appCfg.NodeID
	resp.CertPin = appCfg.CertPin
	resp.MasterSigningPublicKey = appCfg.MasterSigningPublicKey
	resp.MasterNoiseStaticPublicKey = appCfg.MasterNoiseStaticPublicKey
	resp.AgentSigningPublicKey = appCfg.AgentSigningPublicKey
	resp.AgentNoiseStaticPublicKey = appCfg.AgentNoiseStaticPublicKey
	if appCfg.Role == "master" {
		now := time.Now()
		zName, zOff := now.Zone()
		resp.MasterUnix = now.Unix()
		resp.MasterTZName = zName
		resp.MasterTZOff = zOff
	}

	initiator := formatConnectionInitiator(appCfg.Role, "inbound")

	for i := range appCfg.Servers {
		srv := &appCfg.Servers[i]
		// Match strictly on the peer identity the caller's transport has
		// authenticated. No IP-only or single-server wildcard matching: an
		// unauthenticated sender must never be able to rewrite pins/keys.
		if localPeerID != "" && srv.ID == localPeerID {
			if pkt.CertPin != "" {
				srv.RemoteCertPin = pkt.CertPin
			}
			if _, err := decodeHexExact(pkt.AgentNoiseStaticPublicKey, 32); err == nil {
				srv.AgentNoiseStaticPublicKey = strings.ToLower(strings.TrimSpace(pkt.AgentNoiseStaticPublicKey))
			}
			if _, err := decodeHexExact(pkt.AgentSigningPublicKey, 32); err == nil {
				srv.AgentSigningPublicKey = strings.ToLower(strings.TrimSpace(pkt.AgentSigningPublicKey))
			}
			if _, err := decodeHexExact(pkt.MasterNoiseStaticPublicKey, 32); err == nil && srv.MasterNoiseStaticPublicKey == "" {
				srv.MasterNoiseStaticPublicKey = strings.ToLower(strings.TrimSpace(pkt.MasterNoiseStaticPublicKey))
			}
			if appCfg.Role == "agent" && len(pkt.Tunnels) == 30 && pkt.ConfigVersion >= srv.ConfigVersion {
				srv.Tunnels = normalizeTunnels(pkt.Tunnels)
				srv.ConfigVersion = pkt.ConfigVersion
				srv.SyncState = "synced"
				go syncServerListeners(*srv)
				if clearActiveIfDisabled(srv) && srv.Running {
					go startDiscoveryLoop(srv.ID)
				}
			}
			srv.SyncState = "synced"
			if !inboundMaySetActive(srv, appCfg.Role, pkt.MethodID) {
				// sync over a disabled method, or the master (which picks its
				// active method itself): keys/config applied, active unchanged
				if appCfg.Role == "master" && tunnelEnabled(srv, pkt.MethodID) {
					srv.LastInboundAt = time.Now().Unix()
				}
				resp.ConfigVersion = srv.ConfigVersion
				resp.Tunnels = srv.Tunnels
				_ = saveConfig(configPath(), appCfg)
				break
			}
			srv.Status = "CONNECTED"
			srv.Running = true
			srv.NextRetryAt = ""
			srv.ActiveDirection = "inbound"
			srv.ActiveInitiator = initiator
			srv.LastInboundAt = time.Now().Unix()
			if pkt.LatencyMS > 0 {
				srv.ActiveLatencyMS = pkt.LatencyMS
			}
			for _, m := range methodCatalogue {
				if m.ID == pkt.MethodID {
					srv.ActiveMethodID = m.ID
					srv.ActiveMethod = m.Name
					if pkt.Port > 0 {
						srv.ActivePort = pkt.Port
					} else {
						srv.ActivePort = m.DefaultPort
					}
					srv.ActiveSecurity = m.Security
					recordLifelineEvent(srv, m.ID, m.Name, srv.ActivePort, m.Security, srv.ActiveLatencyMS, "inbound", initiator)
					break
				}
			}
			resp.ConfigVersion = srv.ConfigVersion
			resp.Tunnels = srv.Tunnels
			_ = saveConfig(configPath(), appCfg)
			break
		}
	}
	return resp
}

func probeSingleMethod(peer ServerPeer, tc TunnelConfig) MethodResult {
	res := MethodResult{
		MethodID:  tc.ID,
		Direction: "outbound",
		TestedAt:  formatMasterClockSec(masterNow()),
	}

	if !tc.Implemented {
		res.Success = false
		res.ErrorReason = "Driver not implemented"
		return res
	}
	if strings.TrimSpace(peer.IP) == "" {
		res.Success = false
		res.ErrorReason = "Remote IP missing"
		return res
	}

	stateMu.RLock()
	localNodeID := appCfg.NodeID
	stateMu.RUnlock()

	switch tc.ID {
	case 1:
		res = probeWSS(peer, tc, localNodeID)
	case 2:
		res = probeGRPC(peer, tc, localNodeID)
	case 3:
		res = probeHTTP2(peer, tc, localNodeID)
	case 4:
		res = probeHTTPConnect(peer, tc, localNodeID)
	case 5:
		res = probeShadowTLS(peer, tc, localNodeID)
	case 6:
		res = probeTCPRelay(peer, tc, localNodeID)
	case 7:
		res = probeTrojan(peer, tc, localNodeID)
	case 8:
		res = probeQUIC(peer, tc, localNodeID)
	case 9:
		res = probeRathole(peer, tc, localNodeID)
	case 10:
		res = probeNoiseStealth(peer, tc, localNodeID)
	case 11:
		res = probeReverseTCP(peer, tc, localNodeID)
	case 12:
		res = probeSOCKS5(peer, tc, localNodeID)
	case 13:
		res = probeSSHTunnel(peer, tc, localNodeID)
	case 14:
		res = probeRawTCP(peer, tc, localNodeID)
	case 15:
		res = probeUDPRelay(peer, tc, localNodeID)
	case 16:
		res = probeDNSTransport(peer, tc, localNodeID)
	case 17:
		res = probeTLSOverTCP(peer, tc, localNodeID)
	case 18:
		res = probeHTTPLongPolling(peer, tc, localNodeID)
	case 19:
		res = probeWebTransport(peer, tc, localNodeID)
	case 29:
		res = probeHysteria(peer, tc, localNodeID)
	case 20:
		res = probeMTLSStream(peer, tc, localNodeID)
	case 21:
		res = probeTCPMultiplex(peer, tc, localNodeID)
	case 22:
		res = probeWSMultiplex(peer, tc, localNodeID)
	case 23:
		res = probeHTTPUpgrade(peer, tc, localNodeID)
	case 24:
		res = probeSahandRaw(peer, tc, localNodeID)
	case 25:
		res = probeGREFRP(peer, tc, localNodeID)
	case 26:
		res = probeSpoofWG(peer, tc, localNodeID)
	case 27:
		res = probeSpoofNative(peer, tc, localNodeID)
	case 28:
		res = probeReality(peer, tc, localNodeID)
	case 30:
		res = probeAnyTLS(peer, tc, localNodeID)
	default:
		res.Success = false
		res.ErrorReason = "Driver not implemented"
	}
	res.TestedAt = formatMasterClockSec(masterNow())
	return res
}

func pushParitySyncOverMethod(peer ServerPeer, tc TunnelConfig, latencyMS int64) bool {
	switch tc.ID {
	case 5:
		return pushShadowTLSParitySync(peer, tc, latencyMS)
	case 28:
		return pushRealityParitySync(peer, tc, latencyMS)
	case 30:
		return pushAnyTLSParitySync(peer, tc, latencyMS)
	case 7:
		return pushTrojanParitySync(peer, tc, latencyMS)
	case 27:
		return pushSpoofNativeParitySync(peer, tc, latencyMS)
	case 26:
		return pushSpoofWGParitySync(peer, tc, latencyMS)
	case 25:
		return pushGREFRPParitySync(peer, tc, latencyMS)
	case 24:
		return pushSahandRawParitySync(peer, tc, latencyMS)
	case 1:
		return pushWSSParitySync(peer, tc, latencyMS)
	case 23:
		return pushHTTPUpgradeParitySync(peer, tc, latencyMS)
	case 22:
		return pushWSMultiplexParitySync(peer, tc, latencyMS)
	case 21:
		return pushTCPMultiplexParitySync(peer, tc, latencyMS)
	case 20:
		return pushMTLSStreamParitySync(peer, tc, latencyMS)
	case 19:
		return pushWebTransportParitySync(peer, tc, latencyMS)
	case 29:
		return pushHysteriaParitySync(peer, tc, latencyMS)
	case 18:
		return pushHTTPLongPollingParitySync(peer, tc, latencyMS)
	case 3:
		return pushHTTP2ParitySync(peer, tc, latencyMS)
	case 2:
		return pushGRPCParitySync(peer, tc, latencyMS)
	case 17:
		return pushTLSOverTCPParitySync(peer, tc, latencyMS)
	case 16:
		return pushDNSTransportParitySync(peer, tc, latencyMS)
	case 15:
		return pushUDPRelayParitySync(peer, tc, latencyMS)
	case 14:
		return pushRawTCPParitySync(peer, tc, latencyMS)
	case 13:
		return pushSSHTunnelParitySync(peer, tc, latencyMS)
	case 12:
		return pushSOCKS5ParitySync(peer, tc, latencyMS)
	case 11:
		return pushReverseTCPParitySync(peer, tc, latencyMS)
	case 10:
		return pushNoiseStealthParitySync(peer, tc, latencyMS)
	case 9:
		return pushRatholeParitySync(peer, tc, latencyMS)
	case 8:
		if pushQUICParitySync(peer, tc, latencyMS) {
			return true
		}
		return pushQUICTCPFallbackParitySync(peer, tc, latencyMS)
	case 6:
		return pushTCPRelayParitySync(peer, tc, latencyMS)
	}

	stateMu.RLock()
	senderID := appCfg.NodeID
	role := appCfg.Role
	certPin := appCfg.CertPin
	mSignPub := appCfg.MasterSigningPublicKey
	mNoisePub := appCfg.MasterNoiseStaticPublicKey
	aSignPub := appCfg.AgentSigningPublicKey
	aNoisePub := appCfg.AgentNoiseStaticPublicKey
	stateMu.RUnlock()

	targetAddr := net.JoinHostPort(peer.IP, strconv.Itoa(tc.ListenPort))
	rawConn, err := net.DialTimeout("tcp", targetAddr, 4*time.Second)
	if err != nil {
		return false
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(6 * time.Second))

	sni := strings.TrimSpace(tc.SNI)
	if sni == "" {
		sni = "www.speedtest.net"
	}

	var conn net.Conn = rawConn
	{ // generic sync path: only method 04 (TLS) gets here
		tlsConn := tls.Client(rawConn, &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: true, // self-signed carrier cert; authenticity enforced by pin below
			MinVersion:         tls.VersionTLS12,
			VerifyConnection:   pinVerifyConnection(peerPin(peer, tc)),
		})
		if err := tlsConn.Handshake(); err != nil {
			return false
		}
		defer tlsConn.Close()
		conn = tlsConn
	}

	padLen := 32 + randomIntN(128)
	padHex, _ := randomHex(padLen)

	pkt := SyncPacket{
		Type:                       "parity_sync",
		SenderID:                   senderID,
		PeerID:                     peer.ID,
		MethodID:                   tc.ID,
		Port:                       tc.ListenPort,
		LatencyMS:                  latencyMS,
		ConfigVersion:              peer.ConfigVersion,
		CertPin:                    certPin,
		MasterSigningPublicKey:     mSignPub,
		MasterNoiseStaticPublicKey: mNoisePub,
		AgentSigningPublicKey:      aSignPub,
		AgentNoiseStaticPublicKey:  aNoisePub,
		Padding:                    padHex,
	}
	if role == "master" {
		now := time.Now()
		zName, zOff := now.Zone()
		pkt.MasterUnix = now.Unix()
		pkt.MasterTZName = zName
		pkt.MasterTZOff = zOff
		pkt.Tunnels = peer.Tunnels
	}
	rawPkt, _ := json.Marshal(pkt)
	b64 := base64.StdEncoding.EncodeToString(rawPkt)

	authLine, err := tunnelAuthHeaderLine(peer, tunnelSyncPurpose(b64))
	if err != nil {
		return false
	}
	req := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\n%sX-Sahand-Time: %s\r\nX-Sahand-Sync: %s\r\n\r\n",
		sni, authLine, buildMasterTimeHeader(), b64)
	if _, err := conn.Write([]byte(req)); err != nil {
		return false
	}

	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil || !strings.Contains(status, "200") {
		return false
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil || line == "\r\n" || line == "\n" {
			break
		}
	}
	body, err := io.ReadAll(br)
	if err != nil {
		return false
	}
	var resp SyncResponse
	if json.Unmarshal(body, &resp) != nil || !resp.OK {
		return false
	}

	applySyncResponseToPeer(peer.ID, resp)
	return true
}

func applySyncResponseToPeer(peerID string, resp SyncResponse) {
	stateMu.Lock()
	if appCfg.Role == "agent" && resp.MasterUnix > 0 {
		appCfg.MasterClockDelta = resp.MasterUnix - time.Now().Unix()
		appCfg.MasterTZOffsetSec = resp.MasterTZOff
		if resp.MasterTZName != "" {
			appCfg.MasterTZName = resp.MasterTZName
		}
	}
	for i := range appCfg.Servers {
		if appCfg.Servers[i].ID == peerID {
			if appCfg.Role == "agent" && len(resp.Tunnels) == 30 && resp.ConfigVersion >= appCfg.Servers[i].ConfigVersion {
				appCfg.Servers[i].Tunnels = normalizeTunnels(resp.Tunnels)
				appCfg.Servers[i].ConfigVersion = resp.ConfigVersion
				go syncServerListeners(appCfg.Servers[i])
				if clearActiveIfDisabled(&appCfg.Servers[i]) && appCfg.Servers[i].Running {
					go startDiscoveryLoop(appCfg.Servers[i].ID)
				}
			}
			if resp.CertPin != "" {
				appCfg.Servers[i].RemoteCertPin = resp.CertPin
			}
			if _, err := decodeHexExact(resp.AgentNoiseStaticPublicKey, 32); err == nil {
				appCfg.Servers[i].AgentNoiseStaticPublicKey = strings.ToLower(strings.TrimSpace(resp.AgentNoiseStaticPublicKey))
			}
			if _, err := decodeHexExact(resp.AgentSigningPublicKey, 32); err == nil {
				appCfg.Servers[i].AgentSigningPublicKey = strings.ToLower(strings.TrimSpace(resp.AgentSigningPublicKey))
			}
			if _, err := decodeHexExact(resp.MasterNoiseStaticPublicKey, 32); err == nil && appCfg.Servers[i].MasterNoiseStaticPublicKey == "" {
				appCfg.Servers[i].MasterNoiseStaticPublicKey = strings.ToLower(strings.TrimSpace(resp.MasterNoiseStaticPublicKey))
			}
			appCfg.Servers[i].SyncState = "synced"
			_ = saveConfig(configPath(), appCfg)
			break
		}
	}
	stateMu.Unlock()
}

func sortedTunnelIndices(tunnels []TunnelConfig) []int {
	order := make([]int, 0, len(tunnels))
	for i := range tunnels {
		// Only methods whose Traffic Tunnel is enabled are candidates for the
		// active method: before, discovery could pick (and the panel then showed)
		// a disabled method because every method's server listener keeps running.
		if !tunnels[i].Enabled || !tunnels[i].Implemented {
			continue
		}
		order = append(order, i)
	}
	sort.SliceStable(order, func(i, j int) bool {
		if li, lj := isDNSLastResort(tunnels[order[i]].ID), isDNSLastResort(tunnels[order[j]].ID); li != lj {
			return lj // last-resort transports are tried after every other method
		}
		if tunnels[order[i]].Security != tunnels[order[j]].Security {
			return tunnels[order[i]].Security > tunnels[order[j]].Security
		}
		return tunnels[order[i]].ID < tunnels[order[j]].ID
	})
	return order
}

func switchNextMethod(peerID string) (bool, string, error) {
	stateMu.RLock()
	localRole := appCfg.Role
	var peerSnapshot *ServerPeer
	for i := range appCfg.Servers {
		if appCfg.Servers[i].ID == peerID {
			cp := appCfg.Servers[i]
			peerSnapshot = &cp
			break
		}
	}
	stateMu.RUnlock()

	if peerSnapshot == nil {
		return false, "", errors.New("server not found")
	}

	tunnelsSnapshot := make([]TunnelConfig, len(peerSnapshot.Tunnels))
	copy(tunnelsSnapshot, peerSnapshot.Tunnels)
	order := sortedTunnelIndices(tunnelsSnapshot)

	startPos := 0
	if peerSnapshot.ActiveMethodID > 0 {
		for pos, idx := range order {
			if tunnelsSnapshot[idx].ID == peerSnapshot.ActiveMethodID {
				startPos = (pos + 1) % len(order)
				break
			}
		}
	}

	testedResults := make(map[int]MethodResult)
	var chosenCandidate *TunnelConfig
	var chosenResult MethodResult

	for step := 0; step < len(order); step++ {
		pos := (startPos + step) % len(order)
		tc := tunnelsSnapshot[order[pos]]

		if peerSnapshot.ActiveMethodID > 0 && tc.ID == peerSnapshot.ActiveMethodID {
			continue
		}
		if !tc.Implemented {
			continue
		}

		res := probeSingleMethod(*peerSnapshot, tc)
		testedResults[tc.ID] = res

		if res.Success {
			if pushParitySyncOverMethod(*peerSnapshot, tc, res.LatencyMS) {
				chosen := tc
				chosenCandidate = &chosen
				chosenResult = res
				break
			}
		}
		time.Sleep(time.Duration(70+randomIntN(90)) * time.Millisecond)
	}

	stateMu.Lock()
	var updatedPeer *ServerPeer
	for i := range appCfg.Servers {
		if appCfg.Servers[i].ID == peerID {
			updatedPeer = &appCfg.Servers[i]
			break
		}
	}
	if updatedPeer == nil {
		stateMu.Unlock()
		return false, "", errors.New("server not found")
	}

	detachTunnels(updatedPeer)
	for i := range updatedPeer.Tunnels {
		if r, ok := testedResults[updatedPeer.Tunnels[i].ID]; ok {
			updatedPeer.Tunnels[i].LastDiscovery = r
		}
	}

	if chosenCandidate != nil {
		initiator := formatConnectionInitiator(localRole, "outbound")
		updatedPeer.Running = true
		updatedPeer.Status = "CONNECTED"
		updatedPeer.ActiveMethodID = chosenCandidate.ID
		updatedPeer.ActiveMethod = chosenCandidate.Name
		updatedPeer.ActivePort = chosenCandidate.ListenPort
		updatedPeer.ActiveSecurity = chosenCandidate.Security
		updatedPeer.ActiveLatencyMS = chosenResult.LatencyMS
		updatedPeer.ActiveDirection = "outbound"
		updatedPeer.ActiveInitiator = initiator
		updatedPeer.NextRetryAt = ""
		updatedPeer.SyncState = "synced"
		recordLifelineEvent(updatedPeer, chosenCandidate.ID, chosenCandidate.Name, chosenCandidate.ListenPort, chosenCandidate.Security, chosenResult.LatencyMS, "outbound", initiator)
		_ = saveConfig(configPath(), appCfg)
		stateMu.Unlock()

		ensureLivenessMonitorRunning(peerID)
		msg := fmt.Sprintf("Switched to Method %02d (%s %d%%) on port %d",
			chosenCandidate.ID, chosenCandidate.Name, chosenCandidate.Security, chosenCandidate.ListenPort)
		return true, msg, nil
	}

	_ = saveConfig(configPath(), appCfg)
	curName := updatedPeer.ActiveMethod
	stateMu.Unlock()

	if curName != "" {
		return false, fmt.Sprintf("No other method responded; stayed on %s", curName), nil
	}
	return false, "No working method responded", nil
}

func ensureLivenessMonitorRunning(peerID string) {
	discoveryMu.Lock()
	_, exists := discoveryCancel[peerID]
	discoveryMu.Unlock()
	if !exists {
		startDiscoveryLoop(peerID)
	}
}

func isPeerAlreadyConnected(peerID string) bool {
	stateMu.RLock()
	defer stateMu.RUnlock()
	for i := range appCfg.Servers {
		if appCfg.Servers[i].ID == peerID {
			return appCfg.Servers[i].Status == "CONNECTED" && appCfg.Servers[i].ActiveMethodID > 0
		}
	}
	return false
}

// discoveryRetryDelay is the wait after a discovery round in which no enabled
// method answered. It used to be 10–30 min from the first failed round, so after
// a short outage of every method the panel stayed on "RETRY SCHEDULED" (and the
// master had no active method) for up to 30 min after the network came back.
// Now: ~1, ~2, ~4 min, then the old 10–30 min (all with jitter).
func discoveryRetryDelay(failedRounds int) time.Duration {
	switch {
	case failedRounds <= 1:
		return time.Duration(60+randomIntN(31)) * time.Second
	case failedRounds == 2:
		return time.Duration(120+randomIntN(61)) * time.Second
	case failedRounds == 3:
		return time.Duration(240+randomIntN(121)) * time.Second
	}
	return time.Duration(10+randomIntN(21)) * time.Minute
}

func peerLastInboundAt(peerID string) int64 {
	stateMu.RLock()
	defer stateMu.RUnlock()
	for i := range appCfg.Servers {
		if appCfg.Servers[i].ID == peerID {
			return appCfg.Servers[i].LastInboundAt
		}
	}
	return 0
}

func startDiscoveryLoop(peerID string) {
	discoveryMu.Lock()
	if ch, ok := discoveryCancel[peerID]; ok {
		close(ch)
	}
	stopCh := make(chan struct{})
	discoveryCancel[peerID] = stopCh
	discoveryMu.Unlock()

	go func() {
		failedRounds := 0 // consecutive discovery rounds in which no enabled method answered
		for {
			select {
			case <-stopCh:
				return
			default:
			}

			stateMu.Lock()
			localRole := appCfg.Role
			var peer *ServerPeer
			for i := range appCfg.Servers {
				if appCfg.Servers[i].ID == peerID {
					peer = &appCfg.Servers[i]
					break
				}
			}
			if peer == nil || !peer.Running {
				stateMu.Unlock()
				return
			}

			alreadyConnected := peer.Status == "CONNECTED" && peer.ActiveMethodID > 0
			if !alreadyConnected {
				peer.Status = "TESTING"
				peer.NextRetryAt = ""
			}
			peerSnapshot := *peer
			tunnelsSnapshot := make([]TunnelConfig, len(peer.Tunnels))
			copy(tunnelsSnapshot, peer.Tunnels)
			stateMu.Unlock()

			if !alreadyConnected {
				order := sortedTunnelIndices(tunnelsSnapshot)
				results := make(map[int]MethodResult, 30)
				var bestCandidate *TunnelConfig
				var bestResult MethodResult

				for _, idx := range order {
					select {
					case <-stopCh:
						return
					default:
					}
					if isPeerAlreadyConnected(peerID) {
						break
					}
					tc := tunnelsSnapshot[idx]
					res := probeSingleMethod(peerSnapshot, tc)
					results[tc.ID] = res

					if res.Success {
						chosen := tc
						bestCandidate = &chosen
						bestResult = res
						break
					}
					if tc.Implemented {
						time.Sleep(time.Duration(90+randomIntN(140)) * time.Millisecond)
					}
				}

				stateMu.Lock()
				var updatedPeer *ServerPeer
				for i := range appCfg.Servers {
					if appCfg.Servers[i].ID == peerID {
						updatedPeer = &appCfg.Servers[i]
						break
					}
				}
				if updatedPeer == nil || !updatedPeer.Running {
					stateMu.Unlock()
					return
				}

				detachTunnels(updatedPeer)
				for i := range updatedPeer.Tunnels {
					if r, ok := results[updatedPeer.Tunnels[i].ID]; ok {
						updatedPeer.Tunnels[i].LastDiscovery = r
					}
				}

				if updatedPeer.Status == "CONNECTED" && updatedPeer.ActiveMethodID > 0 && bestCandidate == nil {
					_ = saveConfig(configPath(), appCfg)
					stateMu.Unlock()
				} else if bestCandidate == nil {
					failedRounds++
					retryDuration := discoveryRetryDelay(failedRounds)
					nextRetry := masterNow().Add(retryDuration)
					updatedPeer.Status = "RETRY SCHEDULED"
					updatedPeer.ActiveMethodID = 0
					updatedPeer.ActiveMethod = ""
					updatedPeer.ActivePort = 0
					updatedPeer.NextRetryAt = formatMasterClock(nextRetry)
					_ = saveConfig(configPath(), appCfg)
					stateMu.Unlock()

					retryTicker := time.NewTicker(5 * time.Second)
					deadline := time.Now().Add(retryDuration)
					inboundAtStart := peerLastInboundAt(peerID)
					for time.Now().Before(deadline) {
						select {
						case <-stopCh:
							retryTicker.Stop()
							return
						case <-retryTicker.C:
							// connected meanwhile, or (master) the agent reached us
							// over an enabled method: retry discovery now
							if isPeerAlreadyConnected(peerID) || peerLastInboundAt(peerID) != inboundAtStart {
								deadline = time.Now()
							}
						}
					}
					retryTicker.Stop()
					continue
				} else {
					failedRounds = 0
					initiator := formatConnectionInitiator(localRole, "outbound")
					updatedPeer.Status = "CONNECTED"
					updatedPeer.ActiveMethodID = bestCandidate.ID
					updatedPeer.ActiveMethod = bestCandidate.Name
					updatedPeer.ActivePort = bestCandidate.ListenPort
					updatedPeer.ActiveSecurity = bestCandidate.Security
					updatedPeer.ActiveLatencyMS = bestResult.LatencyMS
					updatedPeer.ActiveDirection = "outbound"
					updatedPeer.ActiveInitiator = initiator
					updatedPeer.NextRetryAt = ""
					recordLifelineEvent(updatedPeer, bestCandidate.ID, bestCandidate.Name, bestCandidate.ListenPort, bestCandidate.Security, bestResult.LatencyMS, "outbound", initiator)
					peerCopy := *updatedPeer
					_ = saveConfig(configPath(), appCfg)
					stateMu.Unlock()

					_ = pushParitySyncOverMethod(peerCopy, *bestCandidate, bestResult.LatencyMS)
					go syncServerListeners(peerCopy)
				}
			}

			for {
				jitterWait := time.Duration(65+randomIntN(45)) * time.Second
				timer := time.NewTimer(jitterWait)
				select {
				case <-stopCh:
					timer.Stop()
					return
				case <-timer.C:
				}

				stateMu.RLock()
				var curPeer *ServerPeer
				for i := range appCfg.Servers {
					if appCfg.Servers[i].ID == peerID {
						cp := appCfg.Servers[i]
						curPeer = &cp
						break
					}
				}
				stateMu.RUnlock()

				if curPeer == nil || !curPeer.Running {
					return
				}

				// The master carries the traffic (entry ports bind only there), so it
				// always checks its active method itself; recent inbound activity from
				// the agent does not prove the master→agent direction still works.
				if localRole != "master" && curPeer.ActiveDirection == "inbound" && time.Now().Unix()-curPeer.LastInboundAt < 240 {
					continue
				}

				var activeTun *TunnelConfig
				for i := range curPeer.Tunnels {
					if curPeer.Tunnels[i].ID == curPeer.ActiveMethodID {
						t := curPeer.Tunnels[i]
						activeTun = &t
						break
					}
				}
				if activeTun == nil || !activeTun.Enabled || !activeTun.Implemented {
					stateMu.Lock()
					for i := range appCfg.Servers {
						if appCfg.Servers[i].ID == peerID {
							if clearActiveIfDisabled(&appCfg.Servers[i]) {
								_ = saveConfig(configPath(), appCfg)
							}
							break
						}
					}
					stateMu.Unlock()
					break
				}
				chk := probeSingleMethod(*curPeer, *activeTun)
				if chk.Success {
					stateMu.Lock()
					for i := range appCfg.Servers {
						if appCfg.Servers[i].ID == peerID {
							appCfg.Servers[i].ActiveLatencyMS = chk.LatencyMS
							break
						}
					}
					stateMu.Unlock()
					continue
				}

				stateMu.Lock()
				stillInboundAlive := false
				for i := range appCfg.Servers {
					if appCfg.Servers[i].ID == peerID {
						if localRole != "master" && time.Now().Unix()-appCfg.Servers[i].LastInboundAt < 240 {
							stillInboundAlive = true
						} else {
							log.Printf("peer %s: active method %02d failed its health check (%s); looking for another enabled method",
								shortPeerID(peerID), activeTun.ID, chk.ErrorReason)
							appCfg.Servers[i].Status = "TESTING"
							appCfg.Servers[i].ActiveMethodID = 0
							appCfg.Servers[i].ActiveMethod = ""
						}
						break
					}
				}
				stateMu.Unlock()
				if !stillInboundAlive {
					break
				}
			}
		}
	}()
}

func stopDiscoveryLoop(peerID string) {
	discoveryMu.Lock()
	if ch, ok := discoveryCancel[peerID]; ok {
		close(ch)
		delete(discoveryCancel, peerID)
	}
	discoveryMu.Unlock()
}
