package main

// Shared plumbing for the HTTP-family carriers (method 02 gRPC, method 03 HTTP/2,
// method 18 HTTP long polling):
//   - pinned TLS client / localCert TLS server configs (same trust model as the
//     rest of the engine: self-signed carrier cert, authenticity by SHA-256 pin)
//   - peer authentication tokens derived from the pairing secret
//     (derivePeerAuthKey, same root key as wss.go) with a timestamp window and a
//     nonce replay cache
//   - a half-close aware byte pipe between a tunnel stream and a local TCP socket
//   - a listener wrapper so the engine's ln.Close() also tears the server down

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	carrierAuthPrefix      = "sahand-carrier-auth-v1:"
	carrierAuthSkewSec     = tunnelAuthSkewWindowSec // same clock-skew tolerance as WSS / shared listener
	carrierCopyBufferBytes = 32 * 1024
)

// ---------------------------------------------------------------------------
// Authentication
// ---------------------------------------------------------------------------

func carrierPeerAuthKey(peer ServerPeer) ([]byte, error) {
	stateMu.RLock()
	cfgSnapshot := appCfg
	stateMu.RUnlock()
	return derivePeerAuthKey(cfgSnapshot, peer)
}

func carrierMAC(key []byte, label, purpose, ts, nonce string) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(carrierAuthPrefix))
	_, _ = mac.Write([]byte(label + "|" + purpose + "|" + ts + "|" + nonce))
	return hex.EncodeToString(mac.Sum(nil))
}

// carrierSignToken returns "<unix-ts>.<nonce>.<hmac>" binding label+purpose.
func carrierSignToken(key []byte, label, purpose string) (string, error) {
	nonce, err := randomHex(16)
	if err != nil {
		return "", err
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	return ts + "." + nonce + "." + carrierMAC(key, label, purpose, ts, nonce), nil
}

// carrierVerifyToken checks MAC, timestamp window and single use of the nonce.
func carrierVerifyToken(key []byte, label, purpose, token string) error {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 || parts[0] == "" || len(parts[1]) != 32 || parts[2] == "" {
		return errors.New("malformed credentials")
	}
	tsSec, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return errors.New("malformed credentials")
	}
	diff := time.Now().Unix() - tsSec
	if diff < -carrierAuthSkewSec || diff > carrierAuthSkewSec {
		return errors.New("credentials expired")
	}
	expected := carrierMAC(key, label, purpose, parts[0], parts[1])
	if subtle.ConstantTimeCompare([]byte(parts[2]), []byte(expected)) != 1 {
		return errors.New("invalid credentials")
	}
	// Single use of the nonce, shared replay cache with the shared-listener
	// auth (tunnel_auth.go); keys are namespaced by carrier label.
	if !tunnelAuthNonces.checkAndStore("carrier|"+label+"|"+parts[1], time.Now().Unix()) {
		return errors.New("credentials replayed")
	}
	return nil
}

// carrierAuthorizeTarget enforces that the requested target is in ForwardPorts.
func carrierAuthorizeTarget(tc TunnelConfig, requested string) (string, error) {
	return authorizeWSSTargetPort(tc, requested)
}

// ---------------------------------------------------------------------------
// TLS
// ---------------------------------------------------------------------------

func carrierSNI(tc TunnelConfig) string {
	return normalizeWSSSNI(tc.SNI)
}

// Same trust model as the engine's other TLS carriers: self-signed carrier cert,
// authenticity enforced by the SHA-256 leaf pin (tunnel pin, else peer pin).
func carrierClientTLSConfig(peer ServerPeer, tc TunnelConfig, nextProtos []string) *tls.Config {
	return &tls.Config{
		ServerName:         carrierSNI(tc),
		InsecureSkipVerify: true, // pin enforced in VerifyConnection
		MinVersion:         tls.VersionTLS12,
		NextProtos:         nextProtos,
		VerifyConnection:   pinVerifyConnection(peerPin(peer, tc)),
	}
}

func carrierServerTLSConfig(nextProtos []string) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: nextProtos,
		GetCertificate: func(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
			stateMu.RLock()
			c := localCert
			stateMu.RUnlock()
			if len(c.Certificate) == 0 {
				return nil, errors.New("no local certificate")
			}
			return &c, nil
		},
	}
}

func carrierListenAddr(tc TunnelConfig) string {
	return net.JoinHostPort("0.0.0.0", strconv.Itoa(tc.ListenPort))
}

// carrierListener closes the owning server when the engine closes the listener.
type carrierListener struct {
	net.Listener
	once    sync.Once
	onClose func()
}

func (l *carrierListener) Close() error {
	err := l.Listener.Close()
	l.once.Do(func() {
		if l.onClose != nil {
			l.onClose()
		}
	})
	return err
}

// ---------------------------------------------------------------------------
// Byte pipe with half-close
// ---------------------------------------------------------------------------

type carrierStream interface {
	io.ReadWriteCloser
	CloseWrite() error
}

func carrierCloseWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	} else {
		_ = c.Close()
	}
}

// carrierPipe copies tunnel<->local until both directions finished (EOF is
// propagated as a half-close) or either side fails. Closes both on return.
func carrierPipe(tunnel carrierStream, local net.Conn, speedLimitMBps string) {
	mbLimit := parseSpeedLimit(speedLimitMBps)
	toTunnel := newThrottledWriter(tunnel, &appTxBytes, mbLimit)
	toLocal := newThrottledWriter(local, &appRxBytes, mbLimit)

	var abortOnce sync.Once
	abort := func() {
		abortOnce.Do(func() {
			_ = tunnel.Close()
			_ = local.Close()
		})
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		buf := make([]byte, carrierCopyBufferBytes)
		_, err := io.CopyBuffer(toTunnel, local, buf)
		if err != nil && !errors.Is(err, net.ErrClosed) {
			abort()
			return
		}
		if tunnel.CloseWrite() != nil {
			abort()
		}
	}()
	go func() {
		defer wg.Done()
		buf := make([]byte, carrierCopyBufferBytes)
		_, err := io.CopyBuffer(toLocal, tunnel, buf)
		if err != nil {
			abort()
			return
		}
		carrierCloseWrite(local)
	}()
	wg.Wait()
	abort()
}

func carrierClassifyDialError(err error) string {
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "unauthenticated") || strings.Contains(msg, "401") ||
		strings.Contains(msg, "403") || strings.Contains(msg, "rejected"):
		return "Authentication failure"
	case strings.Contains(msg, "pin") || strings.Contains(msg, "tls") || strings.Contains(msg, "certificate") ||
		strings.Contains(msg, "handshake"):
		return "TLS failure"
	case strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline"):
		return "Timeout"
	case strings.Contains(msg, "refused") || strings.Contains(msg, "unreachable") || strings.Contains(msg, "no route"):
		return "Port unreachable"
	default:
		return "Protocol mismatch"
	}
}

func carrierProbeResult(tc TunnelConfig, start time.Time, err error) MethodResult {
	res := MethodResult{
		MethodID:  tc.ID,
		Direction: "outbound",
		TestedAt:  formatMasterClockSec(masterNow()),
	}
	if err != nil {
		res.Success = false
		res.ErrorReason = carrierClassifyDialError(err)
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

// carrierBuildSyncPacket mirrors the packet built by the engine's generic sync path.
func carrierBuildSyncPacket(peer ServerPeer, tc TunnelConfig, latencyMS int64) SyncPacket {
	stateMu.RLock()
	senderID := appCfg.NodeID
	role := appCfg.Role
	certPin := appCfg.CertPin
	mSignPub := appCfg.MasterSigningPublicKey
	mNoisePub := appCfg.MasterNoiseStaticPublicKey
	aSignPub := appCfg.AgentSigningPublicKey
	aNoisePub := appCfg.AgentNoiseStaticPublicKey
	stateMu.RUnlock()

	padHex, _ := randomHex(32 + randomIntN(128))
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
	return pkt
}

// carrierHandleSync validates a sync packet against the bound peer and processes it.
func carrierHandleSync(boundPeer ServerPeer, remoteHost string, pkt SyncPacket) (SyncResponse, error) {
	if strings.TrimSpace(pkt.SenderID) == "" || subtle.ConstantTimeCompare([]byte(pkt.PeerID), []byte(boundPeer.ID)) != 1 {
		return SyncResponse{}, errors.New("forged peer identity in sync payload")
	}
	return processIncomingSync(boundPeer.ID, remoteHost, pkt), nil
}

// handleWebTransportParitySyncStream serves one length-prefixed parity sync
// exchange ([u32 len][JSON SyncPacket] -> [u32 len][JSON SyncResponse]) on a
// stream that the carrier's own handshake has already authenticated as
// boundPeer (methods 10, 24, 25 and 26; despite the historical name it is not
// WebTransport-specific). Like carrierHandleSync, the payload must name the
// authenticated peer: a SyncPacket whose PeerID differs from boundPeer.ID (or
// with no SenderID) is refused, nothing is applied and no response is written.
func handleWebTransportParitySyncStream(rw io.ReadWriter, boundPeer ServerPeer, remoteHost string) error {
	var lenBuf [4]byte
	if _, err := io.ReadFull(rw, lenBuf[:]); err != nil {
		return err
	}
	pktLen := binary.BigEndian.Uint32(lenBuf[:])
	if pktLen == 0 || pktLen > 256*1024 {
		return errors.New("parity sync: bad length")
	}
	rawPkt := make([]byte, pktLen)
	if _, err := io.ReadFull(rw, rawPkt); err != nil {
		return err
	}
	var pkt SyncPacket
	if err := json.Unmarshal(rawPkt, &pkt); err != nil {
		return err
	}

	resp, err := carrierHandleSync(boundPeer, remoteHost, pkt)
	if err != nil {
		return err
	}
	respBytes, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(respBytes)))
	if _, err := rw.Write(lenBuf[:]); err != nil {
		return err
	}
	_, err = rw.Write(respBytes)
	return err
}
