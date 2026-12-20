package main

// Stream helpers that used to live in raw_tcp.go (method 14, removed
// 2026-12-17) and are still used by method 20 (mTLS Stream).

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
)

func handleRawTCPParitySyncServer(conn net.Conn, effectivePeerID, remoteHost string) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return
	}
	pktLen := binary.BigEndian.Uint32(lenBuf[:])
	if pktLen == 0 || pktLen > 256*1024 {
		return
	}
	rawPkt := make([]byte, pktLen)
	if _, err := io.ReadFull(conn, rawPkt); err != nil {
		return
	}
	var pkt SyncPacket
	if json.Unmarshal(rawPkt, &pkt) != nil {
		return
	}

	resp := processIncomingSync(effectivePeerID, remoteHost, pkt)
	respBytes, err := json.Marshal(resp)
	if err != nil {
		return
	}
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(respBytes)))
	_, _ = conn.Write(lenBuf[:])
	_, _ = conn.Write(respBytes)
}

func pipeRawTCPStreams(tunnelConn net.Conn, localConn net.Conn, speedLimitMBps string) {
	mbLimit := parseSpeedLimit(speedLimitMBps)
	toTunnel := newThrottledWriter(tunnelConn, &appTxBytes, mbLimit)
	toLocal := newThrottledWriter(localConn, &appRxBytes, mbLimit)

	done := make(chan struct{}, 2)
	go func() {
		buf := make([]byte, 32*1024)
		_, _ = io.CopyBuffer(toTunnel, localConn, buf)
		if tc, ok := tunnelConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		} else {
			_ = tunnelConn.Close()
		}
		done <- struct{}{}
	}()
	go func() {
		buf := make([]byte, 32*1024)
		_, _ = io.CopyBuffer(toLocal, tunnelConn, buf)
		if tc, ok := localConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		} else {
			_ = localConn.Close()
		}
		done <- struct{}{}
	}()
	<-done
}
