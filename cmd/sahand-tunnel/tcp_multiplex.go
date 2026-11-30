package main

// Method 21 — TCP Multiplex (unencrypted).
//
// Carrier: one plain TCP connection per peer + port. The server speaks first
// with a 24-byte random challenge; the client answers with a 16-byte
// HMAC-SHA256(pairing key, domain|challenge) tag; the server answers one
// status byte (0x00) or closes. After that the connection carries an smux v2
// session (see mux_smux.go) with per-stream flow control.
//
// The payload is NOT encrypted (the method name says so): the handshake only
// authenticates the peer, so it is not suitable for cross-border use.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	tcpMuxLabel        = "tcp-mux"
	tcpMuxChallengeLen = 24
	tcpMuxTagLen       = 16
)

func computeTCPMuxHandshakeMAC(authKey []byte, nonce []byte) []byte {
	mac := hmac.New(sha256.New, authKey)
	_, _ = mac.Write([]byte("sahand-tcpmux-smux-v2:"))
	_, _ = mac.Write(nonce)
	return mac.Sum(nil)[:tcpMuxTagLen]
}

func stopTCPMultiplexPeerResources(peerID string) {
	stopMuxPeerSessions(tcpMuxLabel, peerID)
}

// dialTCPMuxCarrier dials and authenticates one raw TCP carrier connection.
func dialTCPMuxCarrier(peer ServerPeer, tc TunnelConfig, timeout time.Duration) (io.ReadWriteCloser, error) {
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

	nonce := make([]byte, tcpMuxChallengeLen)
	if _, err := io.ReadFull(rawConn, nonce); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	if _, err := rawConn.Write(computeTCPMuxHandshakeMAC(authKey, nonce)); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	var status [1]byte
	if _, err := io.ReadFull(rawConn, status[:]); err != nil || status[0] != 0x00 {
		_ = rawConn.Close()
		return nil, errors.New("tcp multiplex handshake rejected")
	}
	_ = rawConn.SetDeadline(time.Time{})
	return rawConn, nil
}

func startTCPMultiplexServerListener(peer ServerPeer, tc TunnelConfig) (net.Listener, error) {
	ln, err := net.Listen("tcp", carrierListenAddr(tc))
	if err != nil {
		return nil, err
	}
	srv := newMuxServer(peer, tc)
	go func() {
		for {
			rawConn, err := ln.Accept()
			if err != nil {
				return
			}
			enableKeepAlive(rawConn)
			go handleIncomingTCPMultiplexConn(rawConn, srv)
		}
	}()
	return &carrierListener{Listener: ln, onClose: srv.shutdown}, nil
}

func handleIncomingTCPMultiplexConn(rawConn net.Conn, srv *muxServer) {
	_ = rawConn.SetDeadline(time.Now().Add(10 * time.Second))

	authKey, err := carrierPeerAuthKey(srv.peer)
	if err != nil {
		_ = rawConn.Close()
		return
	}
	nonce := make([]byte, tcpMuxChallengeLen)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		_ = rawConn.Close()
		return
	}
	if _, err := rawConn.Write(nonce); err != nil {
		_ = rawConn.Close()
		return
	}
	tag := make([]byte, tcpMuxTagLen)
	if _, err := io.ReadFull(rawConn, tag); err != nil {
		_ = rawConn.Close()
		return
	}
	if subtle.ConstantTimeCompare(tag, computeTCPMuxHandshakeMAC(authKey, nonce)) != 1 {
		_ = rawConn.Close()
		return
	}
	if _, err := rawConn.Write([]byte{0x00}); err != nil {
		_ = rawConn.Close()
		return
	}
	_ = rawConn.SetDeadline(time.Time{})

	remoteHost, _, _ := net.SplitHostPort(rawConn.RemoteAddr().String())
	srv.serve(rawConn, remoteHost)
}

// ============================================================================
// ENGINE 1 & ENGINE 2 ENTRY POINTS FOR TCP MULTIPLEX
// ============================================================================

func probeTCPMultiplex(peer ServerPeer, tc TunnelConfig, _ string) MethodResult {
	return muxProbe(tcpMuxLabel, dialTCPMuxCarrier, peer, tc)
}

func pushTCPMultiplexParitySync(peer ServerPeer, tc TunnelConfig, latencyMS int64) bool {
	return muxPushParitySync(tcpMuxLabel, dialTCPMuxCarrier, peer, tc, latencyMS)
}

func forwardTCPMultiplexTraffic(client net.Conn, peer ServerPeer, tc TunnelConfig, targetPort string) {
	muxForwardTraffic(tcpMuxLabel, dialTCPMuxCarrier, client, peer, tc, targetPort)
}
