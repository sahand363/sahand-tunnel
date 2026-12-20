package main

// Peer authentication for the per-method tunnel listener started by the
// generic path of syncServerListeners (handleIncomingTunnelConn in engine.go).
// (Methods 04 and 06 were removed on 2026-12-17; only the 08 TCP fallback
// still uses this listener, with binary framing.)
// Only method 04 (HTTP CONNECT) still uses the HTTP text request there; 06 and
// the TCP fallback of 08 send the same credential in the binary request of
// tunnel_binframe.go. 02 gRPC, 03 HTTP/2, 05 ShadowTLS v3 and 07 Trojan run
// their own servers (see carrier_common.go, shadowtls.go, trojan.go).
//
// Every request (parity sync, discovery probe, traffic) must carry a
// credential derived from the pairing secret in the st1. token; method 04
// sends it as:
//
//	Proxy-Authorization: Basic base64("<peerID>:<unixTS>.<nonceHex>.<hmacHex>")
//
// hmac = HMAC-SHA256(derivePeerAuthKey(cfg, peer),
//
//	"sahand-tunnel-listener-auth-v1:" + peerID|purpose|unixTS|nonce)
//
// purpose binds the credential to what it authorises:
//
//	sync:<sha256hex(sync payload)>          parity sync payload
//	probe:<probe port>                      discovery probe
//	forward:<requested target port>         traffic relay ("" = default port)
//
// The timestamp must be within tunnelAuthSkewWindowSec of local time and each
// nonce is accepted only once inside that window (replay cache). The header
// looks like an ordinary proxy credential and carries no product marker.

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	tunnelAuthDomain = "sahand-tunnel-listener-auth-v1:"
	// Same skew tolerance as the WSS peer auth (agents may run with a skewed
	// clock until the first master time sync); replay is prevented by the
	// nonce cache below, not by a tight window.
	tunnelAuthSkewWindowSec int64 = wssAuthSkewWindowSec
	tunnelAuthMaxNonces           = 200000
)

type tunnelNonceCache struct {
	mu   sync.Mutex
	seen map[string]int64 // key -> expiry unix
}

var tunnelAuthNonces = &tunnelNonceCache{seen: make(map[string]int64)}

// checkAndStore returns false when the nonce was already used (replay) or the
// cache is saturated with unexpired entries (fail closed).
func (c *tunnelNonceCache) checkAndStore(key string, now int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if exp, ok := c.seen[key]; ok && exp >= now {
		return false
	}
	if len(c.seen) >= tunnelAuthMaxNonces {
		for k, exp := range c.seen {
			if exp < now {
				delete(c.seen, k)
			}
		}
		if len(c.seen) >= tunnelAuthMaxNonces {
			return false
		}
	}
	c.seen[key] = now + 2*tunnelAuthSkewWindowSec + 1
	return true
}

func computeTunnelAuthMAC(authKey []byte, peerID, purpose, tsStr, nonce string) string {
	mac := hmac.New(sha256.New, authKey)
	_, _ = mac.Write([]byte(tunnelAuthDomain))
	_, _ = mac.Write([]byte(peerID + "|" + purpose + "|" + tsStr + "|" + nonce))
	return hex.EncodeToString(mac.Sum(nil))
}

// tunnelSyncPurpose binds a sync credential to the exact payload it carries.
func tunnelSyncPurpose(syncB64 string) string {
	sum := sha256.Sum256([]byte(syncB64))
	return "sync:" + hex.EncodeToString(sum[:])
}

func tunnelProbePurpose(targetPortField string) string { return "probe:" + targetPortField }

func tunnelForwardPurpose(requestedPort string) string {
	return "forward:" + strings.TrimSpace(requestedPort)
}

// buildTunnelAuthHeaderValue returns the value for the Proxy-Authorization
// header ("Basic …") authenticating this node to peer for purpose.
func buildTunnelAuthHeaderValue(peer ServerPeer, purpose string) (string, error) {
	stateMu.RLock()
	cfgSnapshot := appCfg
	stateMu.RUnlock()
	return buildTunnelAuthHeaderValueWithCfg(cfgSnapshot, peer, purpose, time.Now())
}

func buildTunnelAuthHeaderValueWithCfg(cfg Config, peer ServerPeer, purpose string, now time.Time) (string, error) {
	authKey, err := derivePeerAuthKey(cfg, peer)
	if err != nil {
		return "", err
	}
	nonce, err := randomHex(12)
	if err != nil {
		return "", err
	}
	tsStr := strconv.FormatInt(now.Unix(), 10)
	sig := computeTunnelAuthMAC(authKey, peer.ID, purpose, tsStr, nonce)
	cred := peer.ID + ":" + tsStr + "." + nonce + "." + sig
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(cred)), nil
}

// tunnelAuthHeaderLine is the raw "Proxy-Authorization: …\r\n" line for
// hand-written HTTP/1.1-style request heads.
func tunnelAuthHeaderLine(peer ServerPeer, purpose string) (string, error) {
	v, err := buildTunnelAuthHeaderValue(peer, purpose)
	if err != nil {
		return "", err
	}
	return "Proxy-Authorization: " + v + "\r\n", nil
}

// lookupPeerSnapshot returns a copy of the configured peer with this ID.
func lookupPeerSnapshot(peerID string) (Config, ServerPeer, bool) {
	stateMu.RLock()
	defer stateMu.RUnlock()
	for _, srv := range appCfg.Servers {
		if srv.ID == peerID {
			return appCfg, srv, true
		}
	}
	return appCfg, ServerPeer{}, false
}

// verifyTunnelAuthHeader checks a Proxy-Authorization value against the peer
// the listener is bound to. It returns the authenticated peer ID.
func verifyTunnelAuthHeader(headerValue, boundPeerID, purpose string) (string, error) {
	cfg, peer, ok := lookupPeerSnapshot(boundPeerID)
	if !ok || boundPeerID == "" {
		return "", errors.New("listener is not bound to a known peer")
	}
	return verifyTunnelAuthHeaderWithCfg(cfg, peer, headerValue, purpose, time.Now())
}

func verifyTunnelAuthHeaderWithCfg(cfg Config, peer ServerPeer, headerValue, purpose string, now time.Time) (string, error) {
	v := strings.TrimSpace(headerValue)
	if v == "" {
		return "", errors.New("missing credential")
	}
	if len(v) < 6 || !strings.EqualFold(v[:6], "basic ") {
		return "", errors.New("unsupported credential scheme")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v[6:]))
	if err != nil {
		return "", errors.New("malformed credential")
	}
	cred := string(raw)
	colon := strings.LastIndex(cred, ":")
	if colon <= 0 {
		return "", errors.New("malformed credential")
	}
	peerID := cred[:colon]
	fields := strings.Split(cred[colon+1:], ".")
	if len(fields) != 3 {
		return "", errors.New("malformed credential")
	}
	tsStr, nonce, sig := fields[0], fields[1], fields[2]
	if subtle.ConstantTimeCompare([]byte(peerID), []byte(peer.ID)) != 1 {
		return "", errors.New("peer identity mismatch")
	}
	if len(nonce) < 16 || len(nonce) > 64 {
		return "", errors.New("invalid nonce")
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return "", errors.New("invalid timestamp")
	}
	diff := now.Unix() - ts
	if diff < -tunnelAuthSkewWindowSec || diff > tunnelAuthSkewWindowSec {
		return "", errors.New("timestamp out of window")
	}
	authKey, err := derivePeerAuthKey(cfg, peer)
	if err != nil {
		return "", err
	}
	expected := computeTunnelAuthMAC(authKey, peer.ID, purpose, tsStr, nonce)
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(sig)), []byte(expected)) != 1 {
		return "", errors.New("invalid signature")
	}
	if !tunnelAuthNonces.checkAndStore(peer.ID+"|"+nonce, now.Unix()) {
		return "", errors.New("replayed credential")
	}
	return peer.ID, nil
}

// rejectTunnelRequest answers an unauthenticated/unauthorised request with a
// bland response that does not reveal what the listener is.
func rejectTunnelRequest(w interface{ Write([]byte) (int, error) }) {
	_, _ = w.Write([]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
}
