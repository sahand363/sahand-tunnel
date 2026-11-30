package main

// Method 06 — TCP Relay (unencrypted). Plain TCP to the shared tunnel
// listener; every connection starts with one binary request
// (tunnel_binframe.go) authenticated with the pairing-secret HMAC credential.
// The relayed payload is not encrypted.

import (
	"net"
	"strconv"
	"strings"
	"time"
)

func dialTCPRelay(peer ServerPeer, tc TunnelConfig, timeout time.Duration) (net.Conn, error) {
	targetAddr := net.JoinHostPort(strings.TrimSpace(peer.IP), strconv.Itoa(tc.ListenPort))
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	conn, err := dialer.Dial("tcp", targetAddr)
	if err != nil {
		return nil, err
	}
	enableKeepAlive(conn)
	return conn, nil
}

func probeTCPRelay(peer ServerPeer, tc TunnelConfig, localNodeID string) MethodResult {
	res := MethodResult{
		MethodID:  tc.ID,
		Direction: "outbound",
		TestedAt:  time.Now().UTC().Format("15:04:05 UTC"),
	}

	start := time.Now()
	rawConn, err := dialTCPRelay(peer, tc, 4*time.Second)
	if err != nil {
		res.Success = false
		if strings.Contains(err.Error(), "timeout") || strings.Contains(err.Error(), "i/o timeout") {
			res.ErrorReason = "Timeout"
		} else {
			res.ErrorReason = "Port unreachable"
		}
		return res
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(5 * time.Second))

	if err := binTunnelRoundTrip(rawConn, peer, binTunnelKindProbe, strconv.Itoa(tc.ListenPort), buildMasterTimeHeader(), nil); err != nil {
		res.Success = false
		if strings.Contains(err.Error(), "timeout") {
			res.ErrorReason = "Timeout"
		} else {
			res.ErrorReason = "Protocol mismatch"
		}
		return res
	}

	res.Success = true
	res.LatencyMS = time.Since(start).Milliseconds()
	if res.LatencyMS <= 0 {
		res.LatencyMS = 1
	}
	return res
}

func pushTCPRelayParitySync(peer ServerPeer, tc TunnelConfig, latencyMS int64) bool {
	rawConn, err := dialTCPRelay(peer, tc, 4*time.Second)
	if err != nil {
		return false
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(6 * time.Second))
	return binTunnelParitySync(rawConn, peer, tc, latencyMS)
}

func forwardTCPRelayTraffic(client net.Conn, peer ServerPeer, tc TunnelConfig, targetPort string) {
	defer client.Close()

	rawConn, err := dialTCPRelay(peer, tc, 8*time.Second)
	if err != nil {
		return
	}
	defer rawConn.Close()

	_ = rawConn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := binTunnelRoundTrip(rawConn, peer, binTunnelKindForward, targetPort, "", nil); err != nil {
		return
	}
	_ = rawConn.SetDeadline(time.Time{})

	carrierPipe(closeWriteConn{rawConn}, client, tc.SpeedLimitMBps)
}
