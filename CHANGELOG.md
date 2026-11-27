# Changelog

## Security + honest method names
- Breaking (wire): Master and Agent must both be updated; old and new nodes cannot sync or carry traffic over methods 02, 03 and 18 (rebuilt protocols, see below), 04–08 (listener auth), 08 (ALPN), 20 (ALPN), 23 (upgrade auth) and 24 (wire v2).
- Security: the shared TLS/TCP listener for methods 04–08 (02 and 03 now run their own servers, see below) now authenticates every request (parity sync, discovery probe, traffic). Credential: `Proxy-Authorization: Basic base64(peerID:ts.nonce.hmac)`, HMAC-SHA256 with the key derived from the st1. pairing secret, bound to the sync payload hash / probe / target port, timestamp window + one-time nonce (replay cache). New file `tunnel_auth.go`.
- Security: parity sync on that listener is rejected unless authenticated; the master-time header is applied only after authentication.
- Security: `processIncomingSync` no longer matches a peer by source IP or "only one server configured"; it matches only the authenticated peer ID and returns OK=false otherwise (affects every transport that calls it).
- Security: relays to 127.0.0.1 from the shared listener and from HTTP Upgrade (23) are limited to the tunnel's configured Forwarding Ports.
- Security: HTTP Upgrade (23) now checks peer identity, timestamp window and a one-time Sec-WebSocket-Key nonce; master time applied after auth.
- Fingerprint: QUIC (08) uses ALPN `h3` only (removed `sahand-quic-v1`); its TCP fallback advertises `h2`/`http/1.1`.
- Fingerprint: mTLS Stream (20) uses ALPN `h2` (removed `sahand-mtls-v1`).
- Fingerprint: SAHAND-RAW (24) wire v2 — the cleartext `SR` magic + version at a fixed offset is gone (random bytes instead); the version is bound into the AEAD associated data and the handshake HMAC domain.
- Fingerprint: SSH Tunnel (13) proposes KEX/cipher/MAC in OpenSSH 9.6 default order (as far as x/crypto/ssh supports), matching its OpenSSH_9.6p1 banner.
- Fingerprint: HTTP CONNECT (04) no longer sends `X-Sahand-Peer`/`X-Sahand-Node`/`X-Target-Port` or answers with `Proxy-Agent: Sahand-Tunnel`; auth is in `Proxy-Authorization`. Methods 05–08 also dropped `X-Sahand-Peer`/`X-Sahand-Node`.
- Fingerprint: WebSocket Multiplex (22) dropped the custom `Sec-WebSocket-Protocol: wsmux.v1`.
- Fingerprint: HTTP Upgrade (23) sends a real `Sec-WebSocket-Key`/`Sec-WebSocket-Version: 13` and answers with `Sec-WebSocket-Accept` (client verifies it), so CDNs accept the upgrade.
- Names: 05 "HTTPS Proxy (legacy, same as HTTP CONNECT)", 07 "TLS Stream (legacy, use TLS over TCP)", 09 "Rathole-style Reverse (Noise NK)", 25 "GRE + TLS Carrier" (FRP can still be installed from the panel but is not started), 06/11/12/14/21 marked "(unencrypted)" — not for cross-border use.
- DNS Transport (16) disabled ("not a real DNS tunnel"): no listeners, no discovery/auto-selection, no parity sync; code kept. Panel shows a DISABLED badge.
- Tests: security_auth_test.go (unauthenticated / wrong-key / payload-mismatch / replayed sync rejected, valid sync accepted, disallowed port and unauthenticated relay rejected, probe auth, no wildcard peer match, real clients of 04–08 authenticate, loopback probes for 13/20/22/23).
- Real protocols: gRPC (02) is now real gRPC (`google.golang.org/grpc` v1.85.0) on its own TLS listener (the method's ListenPort): one bidirectional `/tun.Stream/Tun` stream per forwarded TCP connection, hand-written protowire codec, `authorization: Bearer` HMAC token + `x-target` metadata. New `startGRPCServerListener` / `pushGRPCParitySync`.
- Real protocols: HTTP/2 (03) is now real HTTP/2 (`golang.org/x/net/http2`) on its own TLS listener: one full-duplex `POST /api/v1/stream` per forwarded connection, multiplexed over a shared connection, Bearer HMAC token + `X-Target` header. New `startHTTP2ServerListener` / `pushHTTP2ParitySync`.
- Real protocols: HTTP Long Polling (18) is rebuilt as packet-up style sessions on its own TLS listener: `POST {path}/{sid}` open (single-use token), numbered upstream `POST {path}/{sid}/{seq}` reassembled in order (duplicates dropped), held downstream `GET {path}/{sid}/{n}` with retransmission of a retried poll, per-session request MAC, idle reaper. Every exchange is a complete HTTP request/response, so CDNs and reverse proxies that buffer bodies work.
- 02/03/18 share `carrier_common.go` (pinned TLS, pairing-key tokens with timestamp window + the same one-time nonce cache as the shared listener, ForwardPorts check, half-close aware pipe). Parity sync over 02/03/18 is accepted only for the authenticated peer ID. Methods 02 and 03 no longer use the shared listener (it no longer offers `h2` ALPN except for 07, and drops a raw HTTP/2 preface).
- Breaking (wire): 02 (gRPC), 03 (HTTP/2) and 18 (Long Polling) are not compatible with older nodes in either direction — update Master and Agent together.
- Dependencies: grpc v1.85.0, protobuf v1.36.12, x/net v0.63.0, x/crypto v0.59.0, x/sys v0.50.0, x/text v0.44.0.
- Tests: grpc_test.go, http2_test.go, http_long_polling_test.go (≥64 KB echo both directions incl. concurrent streams, probe, wrong-key / garbage / replayed token rejected, port outside ForwardPorts refused, parity sync accepted and forged peer ID refused, long-polling out-of-order + duplicate upstream reassembly and poll retransmission).

## Logo
- New Sahand Tunnel logo (mountain with a lit tunnel): docs/logo.svg + docs/logo.png, shown at the top of the README, in the panel header, as the browser tab icon, and on the login page.

## Spoof methods cleanup (26 / 27)
- Removed every built-in "is spoofing possible?" test: the two-sided capability check (API /api/v1/tunnels/spoof-capability, "Verify Spoof" button and pre-flight box) and the Spoof IP Tester of both methods (tester_start/stop/clear). Spoof support is checked with the separate tester tool.
- Kept everything needed to run the tunnels: spoof source IPs, peer IP, carriers, bundle exchange, binary install/verify, start/stop, health and Method 27 pipe verification.
- Panel: Quick-start hint at the top of both methods; ports, MTU, WireGuard IPs and keys moved into a collapsible "Advanced settings" section (defaults unchanged).

## Hardening release
- Security: removed deterministic Master key fallback (keys derived from TokenSecret/NodeID or a fixed test seed). Keys are always generated with crypto/rand; missing keys now fail closed.
- Security: certificate pinning added to GRE+FRP, Spoof+WireGuard, spoof capability check and the parity-sync probe (previously unverified TLS).
- Security: panel trusts X-Forwarded-Proto only from a local reverse proxy (loopback).
- Fix: IPv6 peers — replaced 19 "%s:%d" address builds with net.JoinHostPort (go vet clean).
- Panel/README: invented "security %" replaced with STABLE / EXPERIMENTAL status. Stable: WSS, gRPC, QUIC, Noise TCP Stealth, Reverse TCP, mTLS Stream, SAHAND-RAW.
- README: method count corrected to 27 (GRE+FRP, Spoof+WireGuard, Native Spoof documented).
- Tests: hardening_test.go added; QUIC tests now generate real keys.
