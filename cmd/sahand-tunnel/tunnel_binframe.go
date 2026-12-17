package main

// (Since 2026-12-17 only the TCP fallback of 08 uses this; method 06 was removed.)
// Binary request framing on the shared tunnel listener for method 06 (TCP
// Relay, plain TCP) and the TLS-over-TCP fallback of method 08 (QUIC). It
// replaces the old HTTP-like text request/status lines (RELAY / QUIC verbs
// with a product protocol token, X-Tunnel-Mode / X-Target-Port headers) and
// carries the same information with no protocol name or text marker on the
// wire:
//
//	client -> server
//	  [hlen:2 BE][header: hlen bytes][payload]
//	  header = [kind:1]
//	           [clen:2 BE][credential]   "<peerID>:<unixTS>.<nonce>.<hmac>"
//	           [plen:1][port field]      probe: listen port, forward: target port ("" = default)
//	           [tlen:1][master time header]
//	           [padlen:1][random padding 0..63]
//	  payload = sync only: [u32 len][JSON SyncPacket]
//	server -> client
//	  [status:1]  (+ sync: [u32 len][JSON SyncResponse]); forward: raw bytes follow
//
// kind: 0x01 probe, 0x02 forward, 0x03 sync.
// status: 0x00 OK, 0x01 forbidden (traffic off / port not in ForwardPorts),
// 0x02 target unreachable, 0x03 bad request. An unauthenticated or malformed
// request gets no answer at all: the connection is just closed.
//
// The credential is exactly the HMAC credential of tunnel_auth.go (same key,
// purposes, timestamp window and nonce replay cache), sent raw instead of as a
// base64 "Proxy-Authorization: Basic" header. Purposes:
// probe -> tunnelProbePurpose(port field), forward -> tunnelForwardPurpose(port
// field), sync -> tunnelSyncPurpose(base64(JSON)).

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"time"
)

const (
	binTunnelKindProbe   byte = 0x01
	binTunnelKindForward byte = 0x02
	binTunnelKindSync    byte = 0x03

	binTunnelStatusOK         byte = 0x00
	binTunnelStatusForbidden  byte = 0x01
	binTunnelStatusBadGateway byte = 0x02
	binTunnelStatusBadRequest byte = 0x03

	binTunnelMaxHeader = 2048
	binTunnelMaxSync   = 256 * 1024
)

type binTunnelRequest struct {
	Kind       byte
	Credential string
	Port       string
	TimeHdr    string
	SyncRaw    []byte
}

func binTunnelPurpose(kind byte, port string, syncRaw []byte) (string, error) {
	switch kind {
	case binTunnelKindProbe:
		return tunnelProbePurpose(port), nil
	case binTunnelKindForward:
		return tunnelForwardPurpose(port), nil
	case binTunnelKindSync:
		return tunnelSyncPurpose(base64.StdEncoding.EncodeToString(syncRaw)), nil
	default:
		return "", errors.New("unknown request kind")
	}
}

// encodeBinTunnelRequest builds the request with a fresh credential for peer.
func encodeBinTunnelRequest(peer ServerPeer, kind byte, port, timeHdr string, syncRaw []byte) ([]byte, error) {
	purpose, err := binTunnelPurpose(kind, port, syncRaw)
	if err != nil {
		return nil, err
	}
	hv, err := buildTunnelAuthHeaderValue(peer, purpose)
	if err != nil {
		return nil, err
	}
	cred, err := base64.StdEncoding.DecodeString(strings.TrimSpace(strings.TrimPrefix(hv, "Basic ")))
	if err != nil {
		return nil, err
	}
	if len(port) > 255 || len(timeHdr) > 255 || len(cred) > 1024 {
		return nil, errors.New("request field too long")
	}
	var padLen [1]byte
	_, _ = rand.Read(padLen[:])
	pad := make([]byte, int(padLen[0]%64))
	_, _ = rand.Read(pad)

	hdr := make([]byte, 0, 8+len(cred)+len(port)+len(timeHdr)+len(pad))
	hdr = append(hdr, kind)
	hdr = binary.BigEndian.AppendUint16(hdr, uint16(len(cred)))
	hdr = append(hdr, cred...)
	hdr = append(hdr, byte(len(port)))
	hdr = append(hdr, port...)
	hdr = append(hdr, byte(len(timeHdr)))
	hdr = append(hdr, timeHdr...)
	hdr = append(hdr, byte(len(pad)))
	hdr = append(hdr, pad...)

	out := make([]byte, 0, 2+len(hdr)+4+len(syncRaw))
	out = binary.BigEndian.AppendUint16(out, uint16(len(hdr)))
	out = append(out, hdr...)
	if kind == binTunnelKindSync {
		out = binary.BigEndian.AppendUint32(out, uint32(len(syncRaw)))
		out = append(out, syncRaw...)
	}
	return out, nil
}

// readBinTunnelRequest reads exactly one request (no read-ahead, so forwarded
// bytes that follow stay on the connection).
func readBinTunnelRequest(r io.Reader) (binTunnelRequest, error) {
	var req binTunnelRequest
	var lb [2]byte
	if _, err := io.ReadFull(r, lb[:]); err != nil {
		return req, err
	}
	n := int(binary.BigEndian.Uint16(lb[:]))
	if n < 6 || n > binTunnelMaxHeader {
		return req, errors.New("bad header length")
	}
	hdr := make([]byte, n)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return req, err
	}
	malformed := errors.New("malformed header")
	req.Kind = hdr[0]
	p := hdr[1:]
	if len(p) < 2 {
		return req, malformed
	}
	cl := int(binary.BigEndian.Uint16(p))
	p = p[2:]
	if len(p) < cl {
		return req, malformed
	}
	req.Credential = string(p[:cl])
	p = p[cl:]
	field := func() (string, bool) {
		if len(p) < 1 || len(p) < 1+int(p[0]) {
			return "", false
		}
		v := string(p[1 : 1+int(p[0])])
		p = p[1+int(p[0]):]
		return v, true
	}
	var ok bool
	if req.Port, ok = field(); !ok {
		return req, malformed
	}
	if req.TimeHdr, ok = field(); !ok {
		return req, malformed
	}
	if _, ok = field(); !ok || len(p) != 0 { // padding
		return req, malformed
	}
	if req.Kind == binTunnelKindSync {
		var sl [4]byte
		if _, err := io.ReadFull(r, sl[:]); err != nil {
			return req, err
		}
		size := binary.BigEndian.Uint32(sl[:])
		if size == 0 || size > binTunnelMaxSync {
			return req, errors.New("bad sync length")
		}
		req.SyncRaw = make([]byte, size)
		if _, err := io.ReadFull(r, req.SyncRaw); err != nil {
			return req, err
		}
	}
	return req, nil
}

// closeWriteConn gives any net.Conn (TCP or TLS) the CloseWrite carrierPipe
// needs; conns without half-close just keep their write side open.
type closeWriteConn struct{ net.Conn }

func (c closeWriteConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// handleBinaryTunnelConn serves one request on the shared listener of method
// 06 or 08 (called from handleIncomingTunnelConn, which owns conn and its
// initial deadline).
func handleBinaryTunnelConn(conn net.Conn, peerID string, tc TunnelConfig) {
	remoteHost, _, _ := net.SplitHostPort(conn.RemoteAddr().String())

	req, err := readBinTunnelRequest(conn)
	if err != nil {
		return
	}
	purpose, err := binTunnelPurpose(req.Kind, req.Port, req.SyncRaw)
	if err != nil {
		return
	}
	authHeader := "Basic " + base64.StdEncoding.EncodeToString([]byte(req.Credential))
	authedPeerID, err := verifyTunnelAuthHeader(authHeader, peerID, purpose)
	if err != nil {
		return // no answer to unauthenticated requests
	}
	if req.TimeHdr != "" {
		applyMasterTimeHeader(req.TimeHdr)
	}
	reply := func(status byte) bool {
		_, err := conn.Write([]byte{status})
		return err == nil
	}

	switch req.Kind {
	case binTunnelKindProbe:
		markPeerConnectedInbound(authedPeerID, remoteHost, tc.ID, tc.ListenPort, 1)
		_ = reply(binTunnelStatusOK)

	case binTunnelKindSync:
		var pkt SyncPacket
		if json.Unmarshal(req.SyncRaw, &pkt) != nil {
			_ = reply(binTunnelStatusBadRequest)
			return
		}
		_, peer, ok := lookupPeerSnapshot(authedPeerID)
		if !ok {
			return
		}
		resp, err := carrierHandleSync(peer, remoteHost, pkt)
		if err != nil {
			_ = reply(binTunnelStatusForbidden)
			return
		}
		out, err := json.Marshal(resp)
		if err != nil {
			return
		}
		frame := make([]byte, 0, 5+len(out))
		frame = append(frame, binTunnelStatusOK)
		frame = binary.BigEndian.AppendUint32(frame, uint32(len(out)))
		frame = append(frame, out...)
		_, _ = conn.Write(frame)

	case binTunnelKindForward:
		if !tc.Enabled {
			_ = reply(binTunnelStatusForbidden)
			return
		}
		targetPort, err := authorizeWSSTargetPort(tc, req.Port)
		if err != nil {
			_ = reply(binTunnelStatusForbidden)
			return
		}
		target, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", targetPort), 5*time.Second)
		if err != nil {
			_ = reply(binTunnelStatusBadGateway)
			return
		}
		enableKeepAlive(target)
		if !reply(binTunnelStatusOK) {
			_ = target.Close()
			return
		}
		_ = conn.SetDeadline(time.Time{})
		carrierPipe(closeWriteConn{conn}, target, tc.SpeedLimitMBps)
	}
}

func binTunnelStatusError(s byte) error {
	switch s {
	case binTunnelStatusForbidden:
		return errors.New("tunnel request forbidden")
	case binTunnelStatusBadGateway:
		return errors.New("tunnel target unreachable")
	default:
		return errors.New("tunnel request rejected")
	}
}

// binTunnelRoundTrip sends one request on conn and reads the status byte.
func binTunnelRoundTrip(conn net.Conn, peer ServerPeer, kind byte, port, timeHdr string, syncRaw []byte) error {
	msg, err := encodeBinTunnelRequest(peer, kind, port, timeHdr, syncRaw)
	if err != nil {
		return err
	}
	if _, err := conn.Write(msg); err != nil {
		return err
	}
	var status [1]byte
	if _, err := io.ReadFull(conn, status[:]); err != nil {
		return err
	}
	if status[0] != binTunnelStatusOK {
		return binTunnelStatusError(status[0])
	}
	return nil
}

// binTunnelParitySync runs one parity sync exchange on conn and applies the
// response.
func binTunnelParitySync(conn net.Conn, peer ServerPeer, tc TunnelConfig, latencyMS int64) bool {
	raw, err := json.Marshal(carrierBuildSyncPacket(peer, tc, latencyMS))
	if err != nil {
		return false
	}
	if err := binTunnelRoundTrip(conn, peer, binTunnelKindSync, "", buildMasterTimeHeader(), raw); err != nil {
		return false
	}
	var lb [4]byte
	if _, err := io.ReadFull(conn, lb[:]); err != nil {
		return false
	}
	n := binary.BigEndian.Uint32(lb[:])
	if n == 0 || n > binTunnelMaxSync {
		return false
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(conn, body); err != nil {
		return false
	}
	var resp SyncResponse
	if json.Unmarshal(body, &resp) != nil || !resp.OK {
		return false
	}
	applySyncResponseToPeer(peer.ID, resp)
	return true
}
