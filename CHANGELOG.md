# Changelog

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
