package main

import (
	"bufio"
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/hkdf"
)

const (
	tokenVersionV2   = 2
	tokenPrefixV2    = "st2."
	maxTokenWireSize = 4096
)

type Config struct {
	Role                          string       `json:"role"`
	NodeID                        string       `json:"node_id"`
	ListenAddr                    string       `json:"listen_addr"`
	PanelURL                      string       `json:"panel_url,omitempty"`
	PanelPort                     int          `json:"panel_port"`
	AdminUsername                 string       `json:"admin_username"`
	AdminSalt                     string       `json:"admin_salt"`
	AdminHash                     string       `json:"admin_hash"`
	TokenSecret                   string       `json:"token_secret,omitempty"`
	MasterSigningPrivateKey       string       `json:"master_signing_private_key,omitempty"`
	MasterSigningPublicKey        string       `json:"master_signing_public_key,omitempty"`
	MasterNoiseStaticPrivateKey   string       `json:"master_noise_static_private_key,omitempty"`
	MasterNoiseStaticPublicKey    string       `json:"master_noise_static_public_key,omitempty"`
	AgentSigningPrivateKey        string       `json:"agent_signing_private_key,omitempty"`
	AgentSigningPublicKey         string       `json:"agent_signing_public_key,omitempty"`
	AgentNoiseStaticPrivateKey    string       `json:"agent_noise_static_private_key,omitempty"`
	AgentNoiseStaticPublicKey     string       `json:"agent_noise_static_public_key,omitempty"`
	TrustedMasterSigningPublicKey string       `json:"trusted_master_signing_public_key,omitempty"`
	TLSCertPEM                    string       `json:"tls_cert_pem,omitempty"`
	TLSKeyPEM                     string       `json:"tls_key_pem,omitempty"`
	CertPin                       string       `json:"cert_pin,omitempty"`
	MasterTZName                  string       `json:"master_tz_name,omitempty"`
	MasterTZOffsetSec             int          `json:"master_tz_offset_sec,omitempty"`
	MasterClockDelta              int64        `json:"master_clock_delta,omitempty"`
	Servers                       []ServerPeer `json:"servers,omitempty"`
	CreatedAt                     time.Time    `json:"created_at"`
}

type MethodCatalogueItem struct {
	ID               int      `json:"id"`
	Name             string   `json:"name"`
	Security         int      `json:"security"`
	SupportedTraffic string   `json:"supported_traffic"`
	Implemented      bool     `json:"implemented"`
	DefaultPort      int      `json:"default_port"`
	Fields           []string `json:"fields"`
}

type MethodResult struct {
	MethodID      int    `json:"method_id"`
	Success       bool   `json:"success"`
	Direction     string `json:"direction"`
	LatencyMS     int64  `json:"latency_ms"`
	MinLatencyMS  int64  `json:"min_latency_ms,omitempty"`
	MaxLatencyMS  int64  `json:"max_latency_ms,omitempty"`
	JitterMS      int64  `json:"jitter_ms,omitempty"`
	PacketLossPct int    `json:"packet_loss_pct,omitempty"`
	ErrorReason   string `json:"error_reason,omitempty"`
	TestedAt      string `json:"tested_at,omitempty"`
}

type LifelineEvent struct {
	MethodID    int    `json:"method_id"`
	MethodName  string `json:"method_name"`
	Port        int    `json:"port"`
	Security    int    `json:"security"`
	LatencyMS   int64  `json:"latency_ms"`
	Direction   string `json:"direction"`
	Initiator   string `json:"initiator,omitempty"`
	ConnectedAt string `json:"connected_at"`
}

type GREFRPForwardRule struct {
	Name          string `json:"name"`
	Protocol      string `json:"protocol"`    // "tcp", "udp", or "tcp+udp"
	LocalAddr     string `json:"local_addr"`  // default "127.0.0.1"
	LocalPort     string `json:"local_port"`  // single port "45001" or range "45001-45005"
	RemotePort    string `json:"remote_port"` // single port "45001" or range "45001-45005"
	UseEncryption bool   `json:"use_encryption"`
	UseCompress   bool   `json:"use_compression"`
	ProxyProtoV2  bool   `json:"proxy_proto_v2"`
}

type GREFRPDiagnostics struct {
	EngineName         string   `json:"engine_name"`
	GREInterfaceStatus string   `json:"gre_interface_status"`
	GREPrivatePingOK   bool     `json:"gre_private_ping_ok"`
	GREPacketLossPct   int      `json:"gre_packet_loss_pct"`
	GRERoundTripMS     int64    `json:"gre_rtt_ms"`
	FRPSServiceStatus  string   `json:"frps_service_status"`
	FRPCServiceStatus  string   `json:"frpc_service_status"`
	ActivePath         string   `json:"active_path"` // "GRE" or "PUBLIC_FALLBACK"
	PortForwardStatus  string   `json:"port_forward_status"`
	ServiceUptime      string   `json:"service_uptime"`
	ReconnectCount     int      `json:"reconnect_count"`
	LastFailureReason  string   `json:"last_failure_reason,omitempty"`
	LastRecoveryAt     string   `json:"last_recovery_at,omitempty"`
	RecentLogs         []string `json:"recent_logs,omitempty"`
}

type GREFRPConfig struct {
	InternalEngine     string              `json:"internal_engine"` // "gre-frp"
	LocalPublicIP      string              `json:"local_public_ip"`
	RemotePublicIP     string              `json:"remote_public_ip"`
	GREInterfaceName   string              `json:"gre_interface_name"`
	PrivateSubnetCIDR  string              `json:"private_subnet_cidr"` // e.g. "10.77.25.0/30"
	LocalPrivateIP     string              `json:"local_private_ip"`    // e.g. "10.77.25.1"
	RemotePrivateIP    string              `json:"remote_private_ip"`   // e.g. "10.77.25.2"
	MTU                int                 `json:"mtu"`                 // default 1400
	RouteConfig        string              `json:"route_config"`        // e.g. "auto (/30 point-to-point)"
	HealthCheckSec     int                 `json:"health_check_sec"`    // default 5
	FailureThreshold   int                 `json:"failure_threshold"`   // default 3
	RecoveryThreshold  int                 `json:"recovery_threshold"`  // default 2
	AutoPublicFallback bool                `json:"auto_public_fallback"`
	AutoRestoreGRE     bool                `json:"auto_restore_gre"`
	FRPVersion         string              `json:"frp_version"`     // "0.61.1"
	FRPTransport       string              `json:"frp_transport"`   // "tcp", "kcp", "quic", "websocket", "wss"
	FRPServerPort      int                 `json:"frp_server_port"` // default 28025
	FRPAuthToken       string              `json:"frp_auth_token"`
	FRPEncryption      bool                `json:"frp_encryption"`
	FRPCompression     bool                `json:"frp_compression"`
	FRPTCPMux          bool                `json:"frp_tcp_mux"`
	FRPProxyProtoV2    bool                `json:"frp_proxy_proto_v2"`
	ForwardingRules    []GREFRPForwardRule `json:"forwarding_rules"`
	Diagnostics        GREFRPDiagnostics   `json:"diagnostics"`
}

type SpoofWGHealth struct {
	BinaryInstalled bool   `json:"binary_installed"`
	BinaryVersion   string `json:"binary_version,omitempty"`
	BinarySHA256OK  bool   `json:"binary_sha256_ok"`
	WGToolsPresent  bool   `json:"wg_tools_present"`
	CoreActive      bool   `json:"core_active"`
	WGActive        bool   `json:"wg_active"`
	PeerPing        bool   `json:"peer_ping"`
	RealSpoofActive bool   `json:"real_spoof_active"`
	SpoofModeBadge  string `json:"spoof_mode_badge"` // "REAL SPOOF ACTIVE (wg-spoof)" | "FALLBACK ONLY (NO IP SPOOFING)" | "BINARY MISSING (NOT SPOOFING)"
	WarningBanner   string `json:"warning_banner,omitempty"`
	Handshake       string `json:"handshake,omitempty"`
	ActivePath      string `json:"active_path,omitempty"` // "WIREGUARD_SPOOF" or "DIRECT_CARRIER_FALLBACK"
	LastError       string `json:"last_error,omitempty"`
}

type SpoofWGConfig struct {
	Role             string        `json:"role"`               // "local" (Iran/Master) | "remote" (Foreign/Agent)
	ServiceEnabled   bool          `json:"service_enabled"`    // whether systemd spoof-core + wg-quick@wg-spoof is enabled
	RequireRealSpoof bool          `json:"require_real_spoof"` // if true, refuse unspoofed direct fallback
	PeerPublicIP     string        `json:"peer_public_ip"`     // the other server's real public IPv4
	LocalPublicIP    string        `json:"local_public_ip"`    // this server's real public IPv4 (for bundle generation)
	SpoofListenPort  int           `json:"spoof_listen_port"`  // public port the remote receives on (default 8090)
	RecvPort         int           `json:"recv_port"`          // local recv port / remote client_port (default 5001)
	SpoofPort        int           `json:"spoof_port"`         // source port stamped on outgoing packets (default 443 on local)
	SpoofIPs         []string      `json:"spoof_ips"`          // forged source IPv4 addresses (single inline or round-robin file)
	SendTransport    string        `json:"send_transport"`     // "tcp" | "udp" | "icmp" | "icmpv6"
	RecvTransport    string        `json:"recv_transport"`     // "tcp" | "udp" | "icmp" | "icmpv6"
	WGInterface      string        `json:"wg_interface"`       // default "wg-spoof"
	WGPrivKey        string        `json:"wg_priv_key,omitempty"`
	WGPubKey         string        `json:"wg_pub_key"`
	WGPeerPub        string        `json:"wg_peer_pub"`
	WGPeerPriv       string        `json:"wg_peer_priv,omitempty"`
	WGLocalIP        string        `json:"wg_local_ip"` // 10.20.0.1 (local) / 10.20.0.2 (remote)
	WGPeerIP         string        `json:"wg_peer_ip"`  // 10.20.0.2 (local) / 10.20.0.1 (remote)
	WGListen         int           `json:"wg_listen"`   // foreign WireGuard listen port (default 51820)
	CorePort         int           `json:"core_port"`   // local core UDP listen port (default 5000)
	WGMTU            int           `json:"wg_mtu"`      // default 1280
	LastBundle       string        `json:"last_bundle,omitempty"`
	LastError        string        `json:"last_error,omitempty"`
	UpdatedAt        string        `json:"updated_at,omitempty"`
	Health           SpoofWGHealth `json:"health"`
}

type SpoofNativeHealth struct {
	BinaryInstalled  bool   `json:"binary_installed"`
	BinaryVersion    string `json:"binary_version,omitempty"`
	BinarySHA256OK   bool   `json:"binary_sha256_ok"`
	WGToolsPresent   bool   `json:"wg_tools_present"`
	CoreActive       bool   `json:"core_active"`
	WGActive         bool   `json:"wg_active"`
	EndToEndVerified bool   `json:"end_to_end_verified"`
	RealSpoofActive  bool   `json:"real_spoof_active"`
	ConnectionState  string `json:"connection_state"` // "REAL SPOOF ACTIVE" | "SPOOF CONNECTING" | "SPOOF FAILED" | "DISCONNECTED" | "DIRECT FALLBACK"
	StatusBadge      string `json:"status_badge"`
	ActiveAdapter    string `json:"active_adapter"`
	ActivePath       string `json:"active_path,omitempty"`
	Handshake        string `json:"handshake,omitempty"`
	LastVerifiedAt   string `json:"last_verified_at,omitempty"`
	LastRTTMS        int64  `json:"last_rtt_ms,omitempty"`
	PacketLossPct    int    `json:"packet_loss_pct,omitempty"`
	WarningBanner    string `json:"warning_banner,omitempty"`
	SecurityNote     string `json:"security_note,omitempty"`
	LastError        string `json:"last_error,omitempty"`
}

type SpoofNativeConfig struct {
	Role            string            `json:"role"`              // "local" (Master) | "remote" (Agent)
	Mode            string            `json:"mode"`              // "pure" | "wireguard" | "quic" | "noise"
	ServiceEnabled  bool              `json:"service_enabled"`   // whether spoof-core-m27 (+ wg-spoof27) is enabled
	StrictRealSpoof bool              `json:"strict_real_spoof"` // when true, no direct fallback is permitted
	PeerPublicIP    string            `json:"peer_public_ip"`
	LocalPublicIP   string            `json:"local_public_ip"`
	SpoofListenPort int               `json:"spoof_listen_port"` // default 8091
	RecvPort        int               `json:"recv_port"`         // default 5011
	SpoofPort       int               `json:"spoof_port"`        // default 443 on local
	SpoofIPs        []string          `json:"spoof_ips"`         // user-configured spoof source IPs
	SendTransport   string            `json:"send_transport"`    // "tcp" | "udp" | "icmp" | "icmpv6"
	RecvTransport   string            `json:"recv_transport"`    // "tcp" | "udp" | "icmp" | "icmpv6"
	CorePort        int               `json:"core_port"`         // default 5010 (local spoof UDP listen)
	AdapterPort     int               `json:"adapter_port"`      // default 51827 (remote spoof UDP forward target)
	MTU             int               `json:"mtu"`               // default 1280
	KeepaliveSec    int               `json:"keepalive_sec"`     // default 25
	TimeoutSec      int               `json:"timeout_sec"`       // default 30
	PacketCount     int               `json:"packet_count"`      // default 10
	MaxLossPct      float64           `json:"max_loss_pct"`      // default 20
	WGInterface     string            `json:"wg_interface"`      // default "wg-spoof27"
	WGPrivKey       string            `json:"wg_priv_key,omitempty"`
	WGPubKey        string            `json:"wg_pub_key,omitempty"`
	WGPeerPub       string            `json:"wg_peer_pub,omitempty"`
	WGPeerPriv      string            `json:"wg_peer_priv,omitempty"`
	WGLocalIP       string            `json:"wg_local_ip,omitempty"` // default 10.27.0.1 / 10.27.0.2
	WGPeerIP        string            `json:"wg_peer_ip,omitempty"`  // default 10.27.0.2 / 10.27.0.1
	NoisePrivKey    string            `json:"noise_priv_key,omitempty"`
	NoisePubKey     string            `json:"noise_pub_key,omitempty"`
	NoisePeerPub    string            `json:"noise_peer_pub,omitempty"`
	NoisePeerPriv   string            `json:"noise_peer_priv,omitempty"`
	LastBundle      string            `json:"last_bundle,omitempty"`
	LastError       string            `json:"last_error,omitempty"`
	UpdatedAt       string            `json:"updated_at,omitempty"`
	Health          SpoofNativeHealth `json:"health"`
}

type TunnelConfig struct {
	ID              int                `json:"id"`
	Name            string             `json:"name"`
	Security        int                `json:"security"`
	TrafficType     string             `json:"traffic_type"`
	Implemented     bool               `json:"implemented"`
	Experimental    bool               `json:"experimental"`
	Verified        bool               `json:"verified"` // passed the real two-server test (verifiedMethods); shown as VERIFIED unless STABLE
	Enabled         bool               `json:"enabled"`
	ListenPort      int                `json:"listen_port"`
	ForwardPorts    string             `json:"forward_ports"`
	SNI             string             `json:"sni,omitempty"`
	DNSDomain       string             `json:"dns_domain,omitempty"`
	DNSResolver     string             `json:"dns_resolver,omitempty"`
	WSPath          string             `json:"ws_path,omitempty"`
	CertPin         string             `json:"cert_pin,omitempty"`
	RealityDest     string             `json:"reality_dest,omitempty"`
	RealitySNI      string             `json:"reality_sni,omitempty"`
	RawTransport    string             `json:"raw_transport,omitempty"`
	GREFRP          *GREFRPConfig      `json:"gre_frp,omitempty"`
	SpoofWG         *SpoofWGConfig     `json:"spoof_wg,omitempty"`
	SpoofNative     *SpoofNativeConfig `json:"spoof_native,omitempty"`
	HeartbeatSec    int                `json:"heartbeat_sec,omitempty"`
	StreamLimit     int                `json:"stream_limit,omitempty"`
	SpeedLimitMBps  string             `json:"speed_limit_mbps"`
	Hy2UpMbps       int                `json:"hy2_up_mbps,omitempty"`      // method 29: dialer upload Mbps (0 = unshaped)
	Hy2DownMbps     int                `json:"hy2_down_mbps,omitempty"`    // method 29: dialer download Mbps (0 = unshaped)
	Hy2Obfs         string             `json:"hy2_obfs,omitempty"`         // method 29: "salamander" (default) | "none"
	Hy2PortHop      string             `json:"hy2_port_hop,omitempty"`     // method 29: optional hop ports, e.g. "28100-28200"
	AnyTLSPadding   string             `json:"anytls_padding,omitempty"`   // method 30 padding scheme (AnyTLS syntax)
	TrojanFallback  string             `json:"trojan_fallback,omitempty"`  // method 07: optional fallback web server host:port (empty = built-in nginx-style page)
	KCPFEC          string             `json:"kcp_fec,omitempty"`          // methods 31/33: Reed-Solomon FEC ratio "data:parity" (default 10:3, always on)
	ChameleonCovers string             `json:"chameleon_covers,omitempty"` // method 32: comma list of covers (ndjson, ascii6, noise)
	PCKFlags        string             `json:"pck_flags,omitempty"`        // method 33: TCP flag pattern of the segments (PA, A, PA,A, PA,A,PA,PAU)
	LastDiscovery   MethodResult       `json:"last_discovery"`

	// Method 05 (ShadowTLS v3): real TLS 1.3 handshake server, host:443.
	ShadowTLSHandshake string `json:"shadowtls_handshake,omitempty"`
}

type ServerPeer struct {
	ID                         string          `json:"id"`
	Name                       string          `json:"name"`
	IP                         string          `json:"ip"`
	Token                      string          `json:"token"`
	TokenRevoked               bool            `json:"token_revoked,omitempty"`
	PeerSecret                 string          `json:"peer_secret,omitempty"`
	MasterSigningPublicKey     string          `json:"master_signing_public_key,omitempty"`
	MasterNoiseStaticPublicKey string          `json:"master_noise_static_public_key,omitempty"`
	AgentSigningPublicKey      string          `json:"agent_signing_public_key,omitempty"`
	AgentNoiseStaticPublicKey  string          `json:"agent_noise_static_public_key,omitempty"`
	TrustedFingerprint         string          `json:"trusted_fingerprint,omitempty"`
	ConfigVersion              int             `json:"config_version"`
	SyncState                  string          `json:"sync_state"`
	Status                     string          `json:"status"`
	Running                    bool            `json:"running"`
	ActiveMethodID             int             `json:"active_method_id"`
	ActiveMethod               string          `json:"active_method"`
	ActivePort                 int             `json:"active_port"`
	ActiveSecurity             int             `json:"active_security"`
	ActiveLatencyMS            int64           `json:"active_latency_ms"`
	ActiveDirection            string          `json:"active_direction,omitempty"`
	ActiveInitiator            string          `json:"active_initiator,omitempty"`
	LastInboundAt              int64           `json:"last_inbound_at,omitempty"`
	NextRetryAt                string          `json:"next_retry_at,omitempty"`
	RemoteCertPin              string          `json:"remote_cert_pin,omitempty"`
	RecentLifelines            []LifelineEvent `json:"recent_lifelines"`
	Tunnels                    []TunnelConfig  `json:"tunnels"`
}

type TokenPayload struct {
	V                          int    `json:"v"`
	CV                         int    `json:"cv"`
	MID                        string `json:"mid"`
	AID                        string `json:"aid"`
	MIP                        string `json:"mip,omitempty"`
	Pin                        string `json:"pin,omitempty"`
	MasterSigningPublicKey     string `json:"master_signing_public_key"`
	MasterNoiseStaticPublicKey string `json:"master_noise_static_public_key"`
	TS                         int64  `json:"ts"`
	Exp                        int64  `json:"exp"`
	TZName                     string `json:"tzn,omitempty"`
	TZOff                      int    `json:"tzo,omitempty"`
	Ports                      []int  `json:"ports"`
	Key                        string `json:"key"`
	Sig                        string `json:"sig"`
}

type SyncPacket struct {
	Type                       string         `json:"type"`
	SenderID                   string         `json:"sender_id"`
	PeerID                     string         `json:"peer_id"`
	MethodID                   int            `json:"method_id"`
	Port                       int            `json:"port"`
	LatencyMS                  int64          `json:"latency_ms"`
	ConfigVersion              int            `json:"config_version"`
	MasterUnix                 int64          `json:"m_unix,omitempty"`
	MasterTZName               string         `json:"m_tzn,omitempty"`
	MasterTZOff                int            `json:"m_tzo,omitempty"`
	Tunnels                    []TunnelConfig `json:"tunnels,omitempty"`
	CertPin                    string         `json:"cert_pin,omitempty"`
	MasterSigningPublicKey     string         `json:"master_signing_public_key,omitempty"`
	MasterNoiseStaticPublicKey string         `json:"master_noise_static_public_key,omitempty"`
	AgentSigningPublicKey      string         `json:"agent_signing_public_key,omitempty"`
	AgentNoiseStaticPublicKey  string         `json:"agent_noise_static_public_key,omitempty"`
	Padding                    string         `json:"pad,omitempty"`
}

type SyncResponse struct {
	OK                         bool           `json:"ok"`
	NodeID                     string         `json:"node_id"`
	ConfigVersion              int            `json:"config_version"`
	MasterUnix                 int64          `json:"m_unix,omitempty"`
	MasterTZName               string         `json:"m_tzn,omitempty"`
	MasterTZOff                int            `json:"m_tzo,omitempty"`
	Tunnels                    []TunnelConfig `json:"tunnels,omitempty"`
	CertPin                    string         `json:"cert_pin,omitempty"`
	MasterSigningPublicKey     string         `json:"master_signing_public_key,omitempty"`
	MasterNoiseStaticPublicKey string         `json:"master_noise_static_public_key,omitempty"`
	AgentSigningPublicKey      string         `json:"agent_signing_public_key,omitempty"`
	AgentNoiseStaticPublicKey  string         `json:"agent_noise_static_public_key,omitempty"`
}

type DailyUsage struct {
	Date    string `json:"date"`
	RxBytes uint64 `json:"rx_bytes"`
	TxBytes uint64 `json:"tx_bytes"`
}

type AnalyticsStore struct {
	LastRawRx uint64       `json:"last_raw_rx"`
	LastRawTx uint64       `json:"last_raw_tx"`
	Days      []DailyUsage `json:"days"`
}

type NodeInfo struct {
	AppVersion                  string `json:"app_version"`
	Role                        string `json:"role"`
	NodeID                      string `json:"node_id"`
	Status                      string `json:"status"`
	PanelURL                    string `json:"panel_url"`
	MasterSigningPublicKey      string `json:"master_signing_public_key,omitempty"`
	MasterNoiseStaticPublicKey  string `json:"master_noise_static_public_key,omitempty"`
	MasterSigningKeyFingerprint string `json:"master_signing_key_fingerprint,omitempty"`
	AgentSigningPublicKey       string `json:"agent_signing_public_key,omitempty"`
	AgentNoiseStaticPublicKey   string `json:"agent_noise_static_public_key,omitempty"`
}

type Session struct {
	ExpiresAt time.Time
	// CredFP is the admin credential fingerprint at login; a session whose
	// fingerprint no longer matches (username/password changed) is invalid.
	CredFP string
}

// stableMethods are the transports considered production-ready: they have
// automated tests and/or follow well-understood, widely deployed designs.
// Everything else is shown as EXPERIMENTAL in the panel until it has been
// validated on real Iranian networks.
var stableMethods = map[int]bool{
	1:  true, // WSS
	2:  true, // gRPC
	8:  true, // QUIC
	10: true, // Noise TCP Stealth
	20: true, // mTLS Stream
	24: true, // SAHAND-RAW
}

func isExperimentalMethod(id int) bool { return !stableMethods[id] }

// manualOnlyMethods are never chosen by automatic method selection, rotation
// or "Next method" (sortedTunnelIndices), even when their Traffic Tunnel is
// enabled: they still carry the traffic of their own Forwarding Ports. Slots
// 31–33 (BackPack-style transports, added 2026-12) stay here until they have
// been tested on a real server pair.
var manualOnlyMethods = map[int]bool{
	31: true, // UDP + KCP + FEC
	32: true, // Chameleon
	33: true, // TCP + PCK
}

func isManualOnlyMethod(id int) bool { return manualOnlyMethods[id] }

// removedMethods are slot IDs whose transports were removed (2026-12-17).
// Entries for them in an old config.json (or in a tunnel list synced by an
// older Master) are skipped with a log warning by normalizeTunnels; the IDs
// are reserved and never reused.
var removedMethods = map[int]string{
	4:  "HTTP CONNECT",
	6:  "TCP Relay (unencrypted)",
	11: "Reverse TCP (unencrypted)",
	12: "SOCKS5 (unencrypted)",
	13: "SSH Tunnel",
	14: "Raw TCP (unencrypted)",
	15: "UDP Relay",
	17: "TLS over TCP",
	21: "TCP Multiplex (unencrypted)",
	23: "HTTP Upgrade",
}

// tokenPortSlots is the fixed number of listen ports in a pairing token
// (the canonical signed layout requires exactly 30). Port i belongs to method
// ID i+1; removed and newer (>30) slots are not taken from the token.
const tokenPortSlots = 30

// verifiedMethods passed a real two-server test (2026-12-02, Master in France,
// Agent in Finland, both outside Iran): the method connected, a 50 MB file went
// through it with a matching SHA-256, and periodic transfers ran without a single
// failure for one hour (all methods active at once). See CHANGELOG.md for the
// results table. VERIFIED sits between EXPERIMENTAL and STABLE in the panel:
// it is NOT a substitute for STABLE, which still requires a test from inside
// Iran, so stableMethods is unchanged and a stable method is never shown as
// VERIFIED.
var verifiedMethods = map[int]bool{
	1:  true, // WSS
	2:  true, // gRPC
	3:  true, // HTTP/2
	5:  true, // ShadowTLS v3
	7:  true, // Trojan (TLS + fallback)
	8:  true, // QUIC
	9:  true, // Rathole-style Reverse (Noise NK)
	10: true, // Noise TCP Stealth
	18: true, // HTTP Long Polling
	19: true, // WebTransport
	20: true, // mTLS Stream
	22: true, // WebSocket Multiplex
	// 24 SAHAND-RAW is not listed: 3 truncated transfers in the last minutes of
	// the 1-hour run (it recovered afterwards). It stays STABLE regardless.
	25: true, // GRE + TLS Carrier
	28: true, // REALITY
	29: true, // Hysteria2-style QUIC
	30: true, // AnyTLS-style (padded TLS)
	// 31–33 (BackPack-style, 2026-12) have not been through the two-server test.
}

func isVerifiedMethod(id int) bool { return verifiedMethods[id] && !stableMethods[id] }

// Method names are deliberately honest about what each driver does:
//   - 05 is ShadowTLS v3 (shadowtls.go): the TLS handshake is relayed to a
//     real TLS 1.3 site (shadowtls_handshake), authenticated with HMACs.
//   - 07 is a Trojan transport (trojan-gfw wire format, TLS 1.3, fallback to
//     a web page or trojan_fallback); it replaced the old "TLS Stream" driver.
//   - 04, 06, 11, 12, 13, 14, 15, 17, 21 and 23 were removed on 2026-12-17
//     (removedMethods); their IDs stay reserved and are never reused.
//   - 16 is a real dnstt-style DNS tunnel (KCP+smux over TXT queries through a
//     recursive resolver). It is slow, so it is a last resort: excluded from
//     automatic selection unless the operator enables it (isDNSLastResort).
//   - 25 runs its own GRE + TLS carrier; no FRP binary is downloaded or run
//     (the frp_* config fields are kept only for config compatibility).
//
// Method IDs are stable (config compatibility) and must never be renumbered
// or reused; the catalogue has gaps where methods were removed.
var methodCatalogue = []MethodCatalogueItem{
	{1, "WSS", 95, "tcp", true, 28001, []string{"listen_port", "forward_ports", "sni", "ws_path", "speed_limit_mbps"}},
	{2, "gRPC", 95, "tcp", true, 28002, []string{"listen_port", "forward_ports", "sni", "cert_pin", "stream_limit", "speed_limit_mbps"}},
	{3, "HTTP/2", 90, "tcp", true, 28003, []string{"listen_port", "forward_ports", "sni", "heartbeat_sec", "speed_limit_mbps"}},
	{5, "ShadowTLS v3", 88, "tcp", true, 28005, []string{"listen_port", "forward_ports", "sni", "shadowtls_handshake", "speed_limit_mbps"}},
	{7, "Trojan (TLS + fallback)", 88, "tcp", true, 28007, []string{"listen_port", "forward_ports", "sni", "cert_pin", "trojan_fallback", "speed_limit_mbps"}},
	{8, "QUIC", 92, "tcp+udp", true, 28008, []string{"listen_port", "forward_ports", "sni", "cert_pin", "heartbeat_sec", "stream_limit", "speed_limit_mbps"}},
	{9, "Rathole-style Reverse (Noise NK)", 94, "tcp+udp", true, 28009, []string{"listen_port", "forward_ports", "heartbeat_sec", "speed_limit_mbps"}},
	{10, "Noise TCP Stealth", 97, "tcp+udp", true, 28010, []string{"listen_port", "forward_ports", "heartbeat_sec", "speed_limit_mbps"}},
	{16, "DNS Tunnel (dnstt-style, slow)", 70, "tcp", true, 28016, []string{"listen_port", "forward_ports", "dns_domain", "dns_resolver", "speed_limit_mbps"}},
	{18, "HTTP Long Polling", 72, "tcp", true, 28018, []string{"listen_port", "forward_ports", "sni", "ws_path", "speed_limit_mbps"}},
	{19, "WebTransport", 93, "tcp+udp", true, 28019, []string{"listen_port", "forward_ports", "sni", "ws_path", "speed_limit_mbps"}},
	{20, "mTLS Stream", 99, "tcp", true, 28020, []string{"listen_port", "forward_ports", "sni", "cert_pin", "speed_limit_mbps"}},
	{22, "WebSocket Multiplex", 89, "tcp", true, 28022, []string{"listen_port", "forward_ports", "sni", "ws_path", "stream_limit", "speed_limit_mbps"}},
	{24, "SAHAND-RAW", 96, "tcp+udp", true, 28024, []string{"listen_port", "forward_ports", "raw_transport", "heartbeat_sec", "stream_limit", "speed_limit_mbps"}},
	{25, "GRE + TLS Carrier", 91, "tcp+udp", true, 28025, []string{"listen_port", "forward_ports", "gre_frp", "heartbeat_sec", "stream_limit", "speed_limit_mbps"}},
	{26, "Spoof + WireGuard", 94, "tcp+udp", true, 28026, []string{"listen_port", "forward_ports", "spoof_wg", "heartbeat_sec", "stream_limit", "speed_limit_mbps"}},
	{27, "Spoof Pipe (external spoof-tunnel core)", 96, "tcp+udp", true, 28027, []string{"listen_port", "forward_ports", "spoof_native", "heartbeat_sec", "stream_limit", "speed_limit_mbps"}},
	{28, "REALITY", 91, "tcp", true, 28028, []string{"listen_port", "forward_ports", "reality_dest", "reality_sni", "speed_limit_mbps"}},
	{29, "Hysteria2-style QUIC", 90, "tcp", true, 28029, []string{"listen_port", "forward_ports", "sni", "cert_pin", "hy2_up_mbps", "hy2_down_mbps", "hy2_obfs", "hy2_port_hop", "speed_limit_mbps"}},
	{30, "AnyTLS-style (padded TLS)", 88, "tcp", true, 28030, []string{"listen_port", "forward_ports", "sni", "cert_pin", "anytls_padding", "speed_limit_mbps"}},
	// 31–33: BackPack-style transports (clean-room). Experimental, off by
	// default and manual-only (manualOnlyMethods). 31 listens on UDP, 32 on
	// TCP, 33 sends/receives TCP-looking segments through raw sockets (Linux, root).
	{31, "UDP + KCP + FEC", 87, "tcp", true, 28031, []string{"listen_port", "forward_ports", "kcp_fec", "stream_limit", "speed_limit_mbps"}},
	{32, "Chameleon (rotating covers)", 89, "tcp", true, 28032, []string{"listen_port", "forward_ports", "sni", "chameleon_covers", "stream_limit", "speed_limit_mbps"}},
	{33, "TCP + PCK (raw segments)", 88, "tcp", true, 28033, []string{"listen_port", "forward_ports", "kcp_fec", "pck_flags", "stream_limit", "speed_limit_mbps"}},
}

var (
	stateMu   sync.RWMutex
	appCfg    Config
	localCert tls.Certificate

	atomicIsAgent          atomic.Bool
	atomicMasterTZOffset   atomic.Int64
	atomicMasterClockDelta atomic.Int64
	atomicMasterTZName     atomic.Value
)

func syncMasterClockAtomics(cfg Config) {
	atomicIsAgent.Store(cfg.Role == "agent")
	atomicMasterTZOffset.Store(int64(cfg.MasterTZOffsetSec))
	atomicMasterClockDelta.Store(cfg.MasterClockDelta)
	atomicMasterTZName.Store(cfg.MasterTZName)
}

func masterNow() time.Time {
	if !atomicIsAgent.Load() {
		return time.Now()
	}
	delta := atomicMasterClockDelta.Load()
	tzOff := int(atomicMasterTZOffset.Load())
	tzName, _ := atomicMasterTZName.Load().(string)

	now := time.Now().Add(time.Duration(delta) * time.Second)
	if tzName != "" || tzOff != 0 {
		if tzName == "" {
			tzName = "MASTER"
		}
		loc := time.FixedZone(tzName, tzOff)
		return now.In(loc)
	}
	return now
}

func formatMasterTimestamp(t time.Time) string {
	zone, _ := t.Zone()
	if zone == "" {
		return t.Format("2006-01-02 15:04")
	}
	return fmt.Sprintf("%s %s", t.Format("2006-01-02 15:04"), zone)
}

func formatMasterClock(t time.Time) string {
	zone, _ := t.Zone()
	if zone == "" {
		return t.Format("15:04")
	}
	return fmt.Sprintf("%s %s", t.Format("15:04"), zone)
}

func formatMasterClockSec(t time.Time) string {
	zone, _ := t.Zone()
	if zone == "" {
		return t.Format("15:04:05")
	}
	return fmt.Sprintf("%s %s", t.Format("15:04:05"), zone)
}

func buildMasterTimeHeader() string {
	if atomicIsAgent.Load() {
		return ""
	}
	now := time.Now()
	zName, zOff := now.Zone()
	return fmt.Sprintf("%d|%d|%s", now.Unix(), zOff, zName)
}

func applyMasterTimeHeader(hdr string) {
	parts := strings.SplitN(strings.TrimSpace(hdr), "|", 3)
	if len(parts) < 2 {
		return
	}
	unixSec, err1 := strconv.ParseInt(parts[0], 10, 64)
	tzOff, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || unixSec <= 0 {
		return
	}
	var tzName string
	if len(parts) == 3 {
		tzName = parts[2]
	}
	stateMu.Lock()
	if appCfg.Role == "agent" {
		appCfg.MasterClockDelta = unixSec - time.Now().Unix()
		appCfg.MasterTZOffsetSec = tzOff
		if tzName != "" {
			appCfg.MasterTZName = tzName
		}
		syncMasterClockAtomics(appCfg)
	}
	stateMu.Unlock()
}

func configPath() string {
	if p := os.Getenv("SAHAND_CONFIG"); p != "" {
		return p
	}
	return "./data/config.json"
}

func analyticsPath() string {
	return filepath.Join(filepath.Dir(configPath()), "analytics.json")
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func randomIntN(max int) int {
	if max <= 0 {
		return 0
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max)))
	if err != nil {
		return 0
	}
	return int(n.Int64())
}

// pbkdf2SHA256 is PBKDF2-HMAC-SHA256 (RFC 8018). It uses the standard
// library implementation, which reuses the HMAC state instead of allocating a
// new HMAC per iteration: same output, ~3x faster (the 310k-round login check
// took ~12 s of CPU on the 1 vCPU test VPS).
func pbkdf2SHA256(password, salt []byte, iterations, keyLen int) []byte {
	key, err := pbkdf2.Key(sha256.New, string(password), salt, iterations, keyLen)
	if err != nil {
		return make([]byte, keyLen) // never matches a stored hash
	}
	return key
}

func hashPassword(password string) (string, string, error) {
	salt, err := randomHex(16)
	if err != nil {
		return "", "", err
	}
	saltBytes, _ := hex.DecodeString(salt)
	hash := pbkdf2SHA256([]byte(password), saltBytes, passwordRounds, 32)
	return salt, hex.EncodeToString(hash), nil
}

func verifyPassword(password, saltHex, hashHex string) bool {
	salt, err := hex.DecodeString(saltHex)
	if err != nil {
		return false
	}
	expected, err := hex.DecodeString(hashHex)
	if err != nil || len(expected) != 32 {
		return false
	}
	actual := pbkdf2SHA256([]byte(password), salt, passwordRounds, 32)
	return subtle.ConstantTimeCompare(actual, expected) == 1
}

func readPasswordFromStdin() (string, error) {
	reader := bufio.NewReader(os.Stdin)
	password, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	password = strings.TrimRight(password, "\r\n")
	if err := validateAdminPassword(password); err != nil {
		return "", err
	}
	return password, nil
}

func generateSelfSignedCert() (string, string, string, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", "", "", err
	}
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: "www.speedtest.net",
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"www.speedtest.net", "localhost", "127.0.0.1", "::1"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return "", "", "", err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	privBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return "", "", "", err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privBytes})
	sum := sha256.Sum256(derBytes)
	pin := hex.EncodeToString(sum[:])
	return string(certPEM), string(keyPEM), pin, nil
}

// ============================================================================
// STAGE 1: INDEPENDENT KEYPAIR GENERATION, FINGERPRINTS & STRICT JSON VALIDATION
// ============================================================================

func generateEd25519KeypairHex() (privHex string, pubHex string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return hex.EncodeToString(priv), hex.EncodeToString(pub), nil
}

func validateEd25519KeypairHex(privHex, pubHex string) bool {
	privBytes, err1 := hex.DecodeString(strings.TrimSpace(privHex))
	pubBytes, err2 := hex.DecodeString(strings.TrimSpace(pubHex))
	if err1 != nil || err2 != nil || len(privBytes) != ed25519.PrivateKeySize || len(pubBytes) != ed25519.PublicKeySize {
		return false
	}
	derivedPub := ed25519.PrivateKey(privBytes).Public().(ed25519.PublicKey)
	return subtle.ConstantTimeCompare(derivedPub, pubBytes) == 1
}

func generateX25519KeypairHex() (privHex string, pubHex string, err error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return hex.EncodeToString(priv.Bytes()), hex.EncodeToString(priv.PublicKey().Bytes()), nil
}

func validateX25519KeypairHex(privHex, pubHex string) bool {
	privBytes, err1 := hex.DecodeString(strings.TrimSpace(privHex))
	pubBytes, err2 := hex.DecodeString(strings.TrimSpace(pubHex))
	if err1 != nil || err2 != nil || len(privBytes) != 32 || len(pubBytes) != 32 {
		return false
	}
	privKey, err := ecdh.X25519().NewPrivateKey(privBytes)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(privKey.PublicKey().Bytes(), pubBytes) == 1
}

func decodeHexExact(raw string, expectedBytes int) ([]byte, error) {
	clean := strings.ToLower(strings.TrimSpace(raw))
	if len(clean) != expectedBytes*2 {
		return nil, fmt.Errorf("expected %d hex characters, got %d", expectedBytes*2, len(clean))
	}
	out, err := hex.DecodeString(clean)
	if err != nil || len(out) != expectedBytes {
		return nil, fmt.Errorf("invalid hex encoding: %w", err)
	}
	return out, nil
}

func ComputeSigningKeyFingerprint(pubKeyHex string) (string, error) {
	pubBytes, err := decodeHexExact(pubKeyHex, ed25519.PublicKeySize)
	if err != nil {
		return "", fmt.Errorf("invalid signing public key: %w", err)
	}
	sum := sha256.Sum256(pubBytes)
	return hex.EncodeToString(sum[:]), nil
}

func normalizeFingerprintHex(raw string) (string, error) {
	clean := strings.ToLower(strings.TrimSpace(raw))
	clean = strings.TrimPrefix(clean, "sha256:")
	clean = strings.ReplaceAll(clean, ":", "")
	clean = strings.ReplaceAll(clean, "-", "")
	clean = strings.ReplaceAll(clean, " ", "")
	if len(clean) != sha256.Size*2 {
		return "", fmt.Errorf("invalid fingerprint length (expected 64 hex characters / 32-byte SHA-256 digest)")
	}
	if _, err := hex.DecodeString(clean); err != nil {
		return "", fmt.Errorf("invalid fingerprint hex format: %w", err)
	}
	return clean, nil
}

func checkNoDuplicateJSONKeys(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			keyStr, ok := keyTok.(string)
			if !ok {
				return errors.New("expected string key in JSON object")
			}
			if _, dup := seen[keyStr]; dup {
				return fmt.Errorf("duplicate JSON key %q is not allowed", keyStr)
			}
			seen[keyStr] = struct{}{}
			if err := checkNoDuplicateJSONKeys(dec); err != nil {
				return err
			}
		}
		endTok, err := dec.Token()
		if err != nil {
			return err
		}
		if endTok != json.Delim('}') {
			return errors.New("malformed JSON object closing delimiter")
		}
	case '[':
		for dec.More() {
			if err := checkNoDuplicateJSONKeys(dec); err != nil {
				return err
			}
		}
		endTok, err := dec.Token()
		if err != nil {
			return err
		}
		if endTok != json.Delim(']') {
			return errors.New("malformed JSON array closing delimiter")
		}
	}
	return nil
}

func unmarshalStrictJSON(data []byte, dst any) error {
	dupScanner := json.NewDecoder(bytes.NewReader(data))
	if err := checkNoDuplicateJSONKeys(dupScanner); err != nil {
		return err
	}
	var extraCheck any
	if err := dupScanner.Decode(&extraCheck); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing data after JSON document")
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing data after JSON document")
	}
	return nil
}

func defaultGREFRPConfig(listenPort int, forwardPorts string) *GREFRPConfig {
	if listenPort <= 0 {
		listenPort = 28025
	}
	if strings.TrimSpace(forwardPorts) == "" {
		forwardPorts = "32025"
	}
	return &GREFRPConfig{
		InternalEngine:     "gre-frp",
		GREInterfaceName:   "sahand-gre0",
		PrivateSubnetCIDR:  "10.77.25.0/30",
		LocalPrivateIP:     "10.77.25.1",
		RemotePrivateIP:    "10.77.25.2",
		MTU:                1400,
		RouteConfig:        "10.77.25.0/30 via sahand-gre0",
		HealthCheckSec:     5,
		FailureThreshold:   3,
		RecoveryThreshold:  2,
		AutoPublicFallback: true,
		AutoRestoreGRE:     true,
		FRPVersion:         "0.61.1",
		FRPTransport:       "tcp",
		FRPServerPort:      listenPort,
		FRPEncryption:      true,
		FRPCompression:     false,
		FRPTCPMux:          true,
		FRPProxyProtoV2:    false,
		ForwardingRules:    buildGREFRPRulesFromCSV(forwardPorts, true, false, false),
		Diagnostics: GREFRPDiagnostics{
			EngineName:         "gre-frp",
			GREInterfaceStatus: "STANDBY",
			FRPSServiceStatus:  "BUILT-IN READY",
			FRPCServiceStatus:  "BUILT-IN READY",
			ActivePath:         "GRE",
			PortForwardStatus:  "READY",
		},
	}
}

func buildGREFRPRulesFromCSV(csvPorts string, enc, comp, ppv2 bool) []GREFRPForwardRule {
	var rules []GREFRPForwardRule
	parts := strings.Split(csvPorts, ",")
	for idx, raw := range parts {
		token := strings.TrimSpace(raw)
		if token == "" {
			continue
		}
		localPort := token
		remotePort := token
		if strings.Contains(token, ":") {
			segs := strings.SplitN(token, ":", 2)
			remotePort = strings.TrimSpace(segs[0])
			localPort = strings.TrimSpace(segs[1])
		}
		rules = append(rules, GREFRPForwardRule{
			Name:          fmt.Sprintf("rule-%02d", idx+1),
			Protocol:      "tcp+udp",
			LocalAddr:     "127.0.0.1",
			LocalPort:     localPort,
			RemotePort:    remotePort,
			UseEncryption: enc,
			UseCompress:   comp,
			ProxyProtoV2:  ppv2,
		})
	}
	if len(rules) == 0 {
		rules = append(rules, GREFRPForwardRule{
			Name:          "rule-01",
			Protocol:      "tcp+udp",
			LocalAddr:     "127.0.0.1",
			LocalPort:     "32025",
			RemotePort:    "32025",
			UseEncryption: enc,
			UseCompress:   comp,
			ProxyProtoV2:  ppv2,
		})
	}
	return rules
}

func defaultSpoofWGConfig() *SpoofWGConfig {
	role := "local"
	if atomicIsAgent.Load() {
		role = "remote"
	}
	cfg := &SpoofWGConfig{
		Role:             role,
		ServiceEnabled:   false,
		RequireRealSpoof: false,
		SpoofListenPort:  defaultSpoofPort,
		RecvPort:         defaultRecvPort,
		SpoofPort:        443,
		SpoofIPs:         []string{"8.8.8.8"},
		SendTransport:    "tcp",
		RecvTransport:    "udp",
		WGInterface:      spoofIface,
		WGLocalIP:        "10.20.0.1",
		WGPeerIP:         "10.20.0.2",
		WGListen:         defaultWGListen,
		CorePort:         defaultCorePort,
		WGMTU:            defaultWGMTU,
		Health: SpoofWGHealth{
			SpoofModeBadge: "FALLBACK ONLY (NO IP SPOOFING)",
			ActivePath:     "DIRECT_CARRIER_FALLBACK",
		},
	}
	applySpoofWGRoleDefaults(cfg)
	return cfg
}

func defaultTunnelsForServer() []TunnelConfig {
	list := make([]TunnelConfig, 0, len(methodCatalogue))
	for _, item := range methodCatalogue {
		tc := TunnelConfig{
			ID:             item.ID,
			Name:           item.Name,
			Security:       item.Security,
			TrafficType:    item.SupportedTraffic,
			Implemented:    item.Implemented,
			Experimental:   isExperimentalMethod(item.ID),
			Verified:       isVerifiedMethod(item.ID),
			Enabled:        item.ID == 1,
			ListenPort:     item.DefaultPort,
			ForwardPorts:   strconv.Itoa(32000 + item.ID),
			SpeedLimitMBps: "0",
			LastDiscovery: MethodResult{
				MethodID: item.ID,
			},
		}
		for _, f := range item.Fields {
			switch f {
			case "sni":
				tc.SNI = "www.speedtest.net"
			case "ws_path":
				tc.WSPath = "/ws"
				if item.ID == 19 {
					tc.WSPath = "/wt" // WebTransport default path (webtransport.go also falls back to /wt when empty)
				}
			case "dns_domain":
				tc.DNSDomain = dnsDefaultTTDom
			case "dns_resolver":
				tc.DNSResolver = "direct"
			case "raw_transport":
				tc.RawTransport = "auto"
			case "reality_dest":
				tc.RealityDest = realityDefaultDest
			case "reality_sni":
				tc.RealitySNI = realityDefaultSNI
			case "shadowtls_handshake":
				tc.ShadowTLSHandshake = shadowtlsDefaultHandshake
				tc.SNI = shadowtlsDefaultSNI
			case "gre_frp":
				tc.GREFRP = defaultGREFRPConfig(tc.ListenPort, tc.ForwardPorts)
			case "spoof_wg":
				tc.SpoofWG = defaultSpoofWGConfig()
			case "spoof_native":
				tc.SpoofNative = defaultSpoofNativeConfig()
			case "heartbeat_sec":
				tc.HeartbeatSec = 30
			case "stream_limit":
				tc.StreamLimit = 64
			case "speed_limit_mbps":
				tc.SpeedLimitMBps = "0"
			case "anytls_padding":
				tc.AnyTLSPadding = anytlsDefaultPaddingScheme
			case "kcp_fec":
				tc.KCPFEC = kcpfecDefaultFEC
			case "chameleon_covers":
				tc.ChameleonCovers = chameleonDefaultCovers
			case "pck_flags":
				tc.PCKFlags = pckDefaultFlags
			}
		}
		list = append(list, tc)
	}
	return list
}

func normalizeTunnels(existing []TunnelConfig) []TunnelConfig {
	defaults := defaultTunnelsForServer()
	byID := make(map[int]TunnelConfig, len(existing))
	known := make(map[int]bool, len(defaults))
	for _, d := range defaults {
		known[d.ID] = true
	}
	for _, t := range existing {
		if !known[t.ID] {
			if name, ok := removedMethods[t.ID]; ok {
				warnRemovedMethodOnce(t.ID, fmt.Sprintf("config: method %02d (%s) was removed in this version; its saved settings are ignored", t.ID, name))
			} else {
				warnRemovedMethodOnce(t.ID, fmt.Sprintf("config: unknown method ID %d ignored", t.ID))
			}
			continue
		}
		byID[t.ID] = t
	}
	out := make([]TunnelConfig, 0, len(defaults))
	for _, def := range defaults {
		if cur, ok := byID[def.ID]; ok {
			cur.Name = def.Name
			cur.Security = def.Security
			cur.TrafficType = def.TrafficType
			cur.Implemented = def.Implemented
			cur.Experimental = def.Experimental
			cur.Verified = def.Verified
			if cur.ListenPort < 1024 ||
				cur.ListenPort > 65535 ||
				cur.ListenPort == 10200+def.ID ||
				cur.ListenPort == 11300+def.ID ||
				cur.ListenPort == 11400+def.ID {
				cur.ListenPort = def.ListenPort
			}
			trimmedFwd := strings.TrimSpace(cur.ForwardPorts)
			if trimmedFwd == "" || trimmedFwd == "2053" {
				cur.ForwardPorts = def.ForwardPorts
			}
			if cur.SNI == "" {
				cur.SNI = def.SNI
			}
			if def.ID == 28 {
				// REALITY (28) has no "sni" field (it uses reality_sni); drop the
				// value left over from the old "Custom TLS" placeholder slot.
				cur.SNI = ""
			}
			if cur.WSPath == "" {
				cur.WSPath = def.WSPath
			}
			if cur.DNSDomain == "" {
				cur.DNSDomain = def.DNSDomain
			}
			if cur.DNSResolver == "" {
				cur.DNSResolver = def.DNSResolver
			}
			if strings.TrimSpace(cur.RealityDest) == "" {
				cur.RealityDest = def.RealityDest
			}
			if strings.TrimSpace(cur.RealitySNI) == "" {
				cur.RealitySNI = def.RealitySNI
			}
			if def.ShadowTLSHandshake != "" && strings.TrimSpace(cur.ShadowTLSHandshake) == "" {
				// First load after 05 became ShadowTLS v3: the old HTTPS-proxy
				// slot's default SNI does not match the handshake server.
				if strings.TrimSpace(cur.SNI) == "" || strings.EqualFold(strings.TrimSpace(cur.SNI), shadowtlsLegacySNI) {
					cur.SNI = def.SNI
				}
				cur.ShadowTLSHandshake = def.ShadowTLSHandshake
			}
			if def.RawTransport != "" {
				rt := strings.ToLower(strings.TrimSpace(cur.RawTransport))
				if rt != "raw_ip" && rt != "udp" && rt != "auto" {
					cur.RawTransport = def.RawTransport
				} else {
					cur.RawTransport = rt
				}
			}
			if def.ID == 25 {
				cur.GREFRP = normalizeGREFRPConfig(cur.GREFRP, cur.ListenPort, cur.ForwardPorts)
			}
			if def.ID == 26 {
				cur.SpoofWG = normalizeSpoofWGConfig(cur.SpoofWG)
			}
			if def.ID == 27 {
				cur.SpoofNative = normalizeSpoofNativeConfig(cur.SpoofNative)
			}
			if cur.HeartbeatSec <= 0 {
				cur.HeartbeatSec = def.HeartbeatSec
			}
			if cur.StreamLimit <= 0 {
				cur.StreamLimit = def.StreamLimit
			}
			if strings.TrimSpace(cur.SpeedLimitMBps) == "" {
				cur.SpeedLimitMBps = "0"
			}
			if def.AnyTLSPadding != "" && strings.TrimSpace(cur.AnyTLSPadding) == "" {
				cur.AnyTLSPadding = def.AnyTLSPadding
			}
			if def.KCPFEC != "" {
				if _, _, err := parseKCPFEC(cur.KCPFEC); err != nil {
					cur.KCPFEC = def.KCPFEC
				}
			} else {
				cur.KCPFEC = ""
			}
			if def.ChameleonCovers != "" {
				if _, err := parseChameleonCovers(cur.ChameleonCovers); err != nil {
					cur.ChameleonCovers = def.ChameleonCovers
				}
			} else {
				cur.ChameleonCovers = ""
			}
			if def.PCKFlags != "" {
				if _, err := parsePCKFlags(cur.PCKFlags); err != nil {
					cur.PCKFlags = def.PCKFlags
				}
			} else {
				cur.PCKFlags = ""
			}
			if def.ID == trojanMethodID {
				cur.TrojanFallback = strings.TrimSpace(cur.TrojanFallback)
			} else {
				cur.TrojanFallback = ""
			}
			out = append(out, cur)
		} else {
			out = append(out, def)
		}
	}
	return out
}

func loadExistingConfig(path string) (Config, bool, error) {
	var cfg Config
	info, statErr := os.Stat(path)
	if errors.Is(statErr, os.ErrNotExist) {
		return cfg, false, nil
	}
	if statErr != nil {
		return cfg, false, statErr
	}
	if info.Mode().Perm()&0077 != 0 {
		_ = os.Chmod(path, 0600)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, false, err
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, true, fmt.Errorf("cannot read existing configuration: %w", err)
	}
	syncMasterClockAtomics(cfg)
	return cfg, true, nil
}

func saveConfig(path string, cfg Config) error {
	syncMasterClockAtomics(cfg)
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if existing, err := os.ReadFile(path); err == nil && len(existing) > 0 {
		_ = os.WriteFile(path+".bak", existing, 0600)
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	_ = os.Chmod(tmp, 0600)
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func ensureCryptoMaterial(cfg *Config) (bool, error) {
	changed := false
	if cfg.TokenSecret == "" {
		sec, err := randomHex(32)
		if err != nil {
			return false, err
		}
		cfg.TokenSecret = sec
		changed = true
	}

	if cfg.Role != "agent" {
		if !validateEd25519KeypairHex(cfg.MasterSigningPrivateKey, cfg.MasterSigningPublicKey) {
			privHex, pubHex, err := generateEd25519KeypairHex()
			if err != nil {
				return false, err
			}
			cfg.MasterSigningPrivateKey = privHex
			cfg.MasterSigningPublicKey = pubHex
			changed = true
		}
		if !validateX25519KeypairHex(cfg.MasterNoiseStaticPrivateKey, cfg.MasterNoiseStaticPublicKey) {
			privHex, pubHex, err := generateX25519KeypairHex()
			if err != nil {
				return false, err
			}
			cfg.MasterNoiseStaticPrivateKey = privHex
			cfg.MasterNoiseStaticPublicKey = pubHex
			changed = true
		}
	}

	if !validateEd25519KeypairHex(cfg.AgentSigningPrivateKey, cfg.AgentSigningPublicKey) {
		privHex, pubHex, err := generateEd25519KeypairHex()
		if err != nil {
			return false, err
		}
		cfg.AgentSigningPrivateKey = privHex
		cfg.AgentSigningPublicKey = pubHex
		changed = true
	}
	if !validateX25519KeypairHex(cfg.AgentNoiseStaticPrivateKey, cfg.AgentNoiseStaticPublicKey) {
		privHex, pubHex, err := generateX25519KeypairHex()
		if err != nil {
			return false, err
		}
		cfg.AgentNoiseStaticPrivateKey = privHex
		cfg.AgentNoiseStaticPublicKey = pubHex
		changed = true
	}

	if cfg.TLSCertPEM == "" || cfg.TLSKeyPEM == "" || cfg.CertPin == "" {
		cPEM, kPEM, pin, err := generateSelfSignedCert()
		if err != nil {
			return false, err
		}
		cfg.TLSCertPEM = cPEM
		cfg.TLSKeyPEM = kPEM
		cfg.CertPin = pin
		changed = true
	}
	cert, err := tls.X509KeyPair([]byte(cfg.TLSCertPEM), []byte(cfg.TLSKeyPEM))
	if err != nil {
		cPEM, kPEM, pin, genErr := generateSelfSignedCert()
		if genErr != nil {
			return false, genErr
		}
		cfg.TLSCertPEM = cPEM
		cfg.TLSKeyPEM = kPEM
		cfg.CertPin = pin
		changed = true
		cert, err = tls.X509KeyPair([]byte(cfg.TLSCertPEM), []byte(cfg.TLSKeyPEM))
		if err != nil {
			return false, err
		}
	}
	localCert = cert

	for i := range cfg.Servers {
		srv := &cfg.Servers[i]
		srv.Tunnels = normalizeTunnels(srv.Tunnels)
		if srv.ConfigVersion <= 0 {
			srv.ConfigVersion = 1
		}
		if srv.Status == "" {
			srv.Status = "WAITING"
		}
		if srv.SyncState == "" {
			srv.SyncState = "synced"
		}
		if srv.RecentLifelines == nil {
			srv.RecentLifelines = []LifelineEvent{}
		}
		if cfg.Role == "master" {
			if _, err := decodeHexExact(srv.PeerSecret, 32); err != nil {
				sec, sErr := randomHex(32)
				if sErr != nil {
					return false, sErr
				}
				srv.PeerSecret = sec
				changed = true
			}
			if srv.MasterSigningPublicKey != cfg.MasterSigningPublicKey {
				srv.MasterSigningPublicKey = cfg.MasterSigningPublicKey
				changed = true
			}
			if srv.MasterNoiseStaticPublicKey != cfg.MasterNoiseStaticPublicKey {
				srv.MasterNoiseStaticPublicKey = cfg.MasterNoiseStaticPublicKey
				changed = true
			}
			if tok, err := generatePeerToken(*cfg, *srv); err == nil && tok != srv.Token {
				srv.Token = tok
				changed = true
			}
		} else if cfg.Role == "agent" {
			if srv.AgentSigningPublicKey != cfg.AgentSigningPublicKey {
				srv.AgentSigningPublicKey = cfg.AgentSigningPublicKey
				changed = true
			}
			if srv.AgentNoiseStaticPublicKey != cfg.AgentNoiseStaticPublicKey {
				srv.AgentNoiseStaticPublicKey = cfg.AgentNoiseStaticPublicKey
				changed = true
			}
			if strings.HasPrefix(strings.TrimSpace(srv.Token), "st1.") {
				srv.Running = false
				srv.Status = "TOKEN UPGRADE REQUIRED"
				srv.SyncState = "reauth_required"
				changed = true
			}
		}
	}
	syncMasterClockAtomics(*cfg)
	return changed, nil
}

// ============================================================================
// STAGE 1: CANONICAL BINARY SERIALIZATION, ED25519 SIGNING & TRUST ESTABLISHMENT
// ============================================================================

func resolveMasterKeyMaterial(cfg Config) (signPrivHex, signPubHex, noisePrivHex, noisePubHex string, err error) {
	signPrivHex = strings.ToLower(strings.TrimSpace(cfg.MasterSigningPrivateKey))
	signPubHex = strings.ToLower(strings.TrimSpace(cfg.MasterSigningPublicKey))
	noisePrivHex = strings.ToLower(strings.TrimSpace(cfg.MasterNoiseStaticPrivateKey))
	noisePubHex = strings.ToLower(strings.TrimSpace(cfg.MasterNoiseStaticPublicKey))

	if validateEd25519KeypairHex(signPrivHex, signPubHex) && validateX25519KeypairHex(noisePrivHex, noisePubHex) {
		return signPrivHex, signPubHex, noisePrivHex, noisePubHex, nil
	}

	// Security: never derive long-term Master keys from config strings or fixed
	// test seeds. ensureCryptoMaterial() generates them with crypto/rand and
	// persists them; if they are still missing here, fail closed.
	return "", "", "", "", errors.New("master key material is missing or invalid; restart the service so it can generate fresh keys")
}

func encodeCanonicalTokenPayload(tp TokenPayload) ([]byte, error) {
	if tp.V != tokenVersionV2 {
		return nil, fmt.Errorf("unsupported token version %d (expected %d)", tp.V, tokenVersionV2)
	}
	if tp.CV < 1 || tp.CV > 1_000_000_000 {
		return nil, fmt.Errorf("invalid token config version %d", tp.CV)
	}
	mid := strings.ToLower(strings.TrimSpace(tp.MID))
	aid := strings.ToLower(strings.TrimSpace(tp.AID))
	if mid == "" || aid == "" {
		return nil, errors.New("missing MID or AID in token payload")
	}
	if mid == aid {
		return nil, errors.New("token MID and AID must be distinct")
	}
	if len(mid) > 128 || len(aid) > 128 {
		return nil, errors.New("token MID or AID exceeds maximum length")
	}

	mpkBytes, err := decodeHexExact(tp.MasterSigningPublicKey, ed25519.PublicKeySize)
	if err != nil {
		return nil, fmt.Errorf("invalid master_signing_public_key: %w", err)
	}
	mnpkBytes, err := decodeHexExact(tp.MasterNoiseStaticPublicKey, 32)
	if err != nil {
		return nil, fmt.Errorf("invalid master_noise_static_public_key: %w", err)
	}

	var pinBytes []byte
	if strings.TrimSpace(tp.Pin) == "" {
		pinBytes = make([]byte, sha256.Size)
	} else {
		pinBytes, err = decodeHexExact(tp.Pin, sha256.Size)
		if err != nil {
			return nil, fmt.Errorf("invalid certificate pin in token: %w", err)
		}
	}

	keyBytes, err := decodeHexExact(tp.Key, 32)
	if err != nil {
		return nil, fmt.Errorf("invalid 256-bit peer key in token: %w", err)
	}

	mip := strings.TrimSpace(tp.MIP)
	if mip != "" {
		if len(mip) > 45 || net.ParseIP(mip) == nil {
			return nil, fmt.Errorf("invalid master IP %q in token", mip)
		}
	}
	if tp.TS <= 0 || tp.Exp <= tp.TS {
		return nil, errors.New("invalid token timestamps")
	}
	if tp.TZOff < -50400 || tp.TZOff > 50400 {
		return nil, errors.New("invalid token timezone offset")
	}
	if len(tp.TZName) > 32 {
		return nil, errors.New("token timezone name too long")
	}
	for i := 0; i < len(tp.TZName); i++ {
		if tp.TZName[i] < 0x20 || tp.TZName[i] > 0x7E {
			return nil, errors.New("invalid character in token timezone name")
		}
	}
	if len(tp.Ports) != 30 {
		return nil, fmt.Errorf("expected exactly 30 ports in token, got %d", len(tp.Ports))
	}
	for _, p := range tp.Ports {
		if p < 1024 || p > 65535 {
			return nil, fmt.Errorf("invalid port %d in token", p)
		}
	}

	var buf bytes.Buffer
	buf.WriteString("SAHAND-TOKEN-ED25519-V2\x00")

	var u32 [4]byte
	var u64 [8]byte
	var u16 [2]byte

	binary.BigEndian.PutUint32(u32[:], uint32(tp.V))
	buf.Write(u32[:])
	binary.BigEndian.PutUint32(u32[:], uint32(tp.CV))
	buf.Write(u32[:])

	binary.BigEndian.PutUint16(u16[:], uint16(len(mid)))
	buf.Write(u16[:])
	buf.WriteString(mid)

	binary.BigEndian.PutUint16(u16[:], uint16(len(aid)))
	buf.Write(u16[:])
	buf.WriteString(aid)

	buf.Write(mpkBytes)
	buf.Write(mnpkBytes)
	buf.Write(pinBytes)
	buf.Write(keyBytes)

	binary.BigEndian.PutUint64(u64[:], uint64(tp.TS))
	buf.Write(u64[:])
	binary.BigEndian.PutUint64(u64[:], uint64(tp.Exp))
	buf.Write(u64[:])
	binary.BigEndian.PutUint32(u32[:], uint32(int32(tp.TZOff)))
	buf.Write(u32[:])

	binary.BigEndian.PutUint16(u16[:], uint16(len(mip)))
	buf.Write(u16[:])
	buf.WriteString(mip)

	binary.BigEndian.PutUint16(u16[:], uint16(len(tp.TZName)))
	buf.Write(u16[:])
	buf.WriteString(tp.TZName)

	binary.BigEndian.PutUint16(u16[:], uint16(len(tp.Ports)))
	buf.Write(u16[:])
	for _, p := range tp.Ports {
		binary.BigEndian.PutUint16(u16[:], uint16(p))
		buf.Write(u16[:])
	}

	return buf.Bytes(), nil
}

func signTokenPayloadEd25519(tp TokenPayload, masterSigningPrivKeyHex string) (string, error) {
	privBytes, err := decodeHexExact(masterSigningPrivKeyHex, ed25519.PrivateKeySize)
	if err != nil {
		return "", fmt.Errorf("invalid master Ed25519 signing private key: %w", err)
	}
	canonical, err := encodeCanonicalTokenPayload(tp)
	if err != nil {
		return "", err
	}
	sig := ed25519.Sign(ed25519.PrivateKey(privBytes), canonical)
	return hex.EncodeToString(sig), nil
}

// tokenClock is the clock used to stamp new pairing tokens (tests move it).
var tokenClock = time.Now

func generatePeerToken(cfg Config, peer ServerPeer) (string, error) {
	signPrivHex, signPubHex, _, noisePubHex, err := resolveMasterKeyMaterial(cfg)
	if err != nil {
		return "", err
	}

	// The token keeps its fixed 30-port layout, indexed by method ID
	// (ports[id-1]); removed slots carry their historical default port.
	// Slots above 30 get their ports from the first config sync.
	ports := make([]int, tokenPortSlots)
	for i := range ports {
		ports[i] = 28001 + i
	}
	tunnels := normalizeTunnels(peer.Tunnels)
	for _, t := range tunnels {
		if t.ID >= 1 && t.ID <= tokenPortSlots {
			ports[t.ID-1] = t.ListenPort
		}
	}

	peerSecretHex := strings.ToLower(strings.TrimSpace(peer.PeerSecret))
	if _, err := decodeHexExact(peerSecretHex, 32); err != nil {
		mac := hmac.New(sha256.New, []byte(cfg.TokenSecret))
		_, _ = mac.Write([]byte("sahand-peer-random-secret-v2|" + peer.ID + "|" + strconv.Itoa(peer.ConfigVersion)))
		peerSecretHex = hex.EncodeToString(mac.Sum(nil))
	}

	cv := peer.ConfigVersion
	if cv <= 0 {
		cv = 1
	}

	now := tokenClock()
	zName, zOff := now.Zone()

	tp := TokenPayload{
		V:                          tokenVersionV2,
		CV:                         cv,
		MID:                        strings.ToLower(strings.TrimSpace(cfg.NodeID)),
		AID:                        strings.ToLower(strings.TrimSpace(peer.ID)),
		Pin:                        strings.ToLower(strings.TrimSpace(cfg.CertPin)),
		MasterSigningPublicKey:     signPubHex,
		MasterNoiseStaticPublicKey: noisePubHex,
		TS:                         now.Unix(),
		Exp:                        now.Add(365 * 24 * time.Hour).Unix(),
		TZName:                     zName,
		TZOff:                      zOff,
		Ports:                      ports,
		Key:                        peerSecretHex,
	}

	sigHex, err := signTokenPayloadEd25519(tp, signPrivHex)
	if err != nil {
		return "", err
	}
	tp.Sig = sigHex

	raw, err := json.Marshal(tp)
	if err != nil {
		return "", err
	}
	return tokenPrefixV2 + base64.RawURLEncoding.EncodeToString(raw), nil
}

// parseAndValidateToken verifies a pairing token as presented for a NEW
// pairing: signature, structure and expiry. The expiry only limits how long a
// generated token can be used to pair; it is not re-checked for a peer that is
// already paired (see parseStoredToken).
func parseAndValidateToken(rawToken string) (TokenPayload, error) {
	return parseTokenCore(rawToken, true)
}

// storedTokenCache keeps the verified payload of tokens of established peers,
// so the Ed25519 check and JSON parse do not run on every connection.
var (
	storedTokenMu    sync.Mutex
	storedTokenCache = make(map[string]TokenPayload)
)

// parseStoredToken verifies the token of an already paired peer: signature and
// structure, but NOT expiry, so a pairing keeps working after the token's
// one-year pairing window has passed. Results are cached by token string.
func parseStoredToken(rawToken string) (TokenPayload, error) {
	key := strings.TrimSpace(rawToken)
	storedTokenMu.Lock()
	if tp, ok := storedTokenCache[key]; ok {
		storedTokenMu.Unlock()
		return tp, nil
	}
	storedTokenMu.Unlock()
	tp, err := parseTokenCore(key, false)
	if err != nil {
		return tp, err
	}
	storedTokenMu.Lock()
	if len(storedTokenCache) > 1024 {
		storedTokenCache = make(map[string]TokenPayload)
	}
	storedTokenCache[key] = tp
	storedTokenMu.Unlock()
	return tp, nil
}

func parseTokenCore(rawToken string, checkExpiry bool) (TokenPayload, error) {
	var tp TokenPayload
	trimmed := strings.TrimSpace(rawToken)
	if len(trimmed) > maxTokenWireSize {
		return tp, errors.New("token exceeds maximum allowed size")
	}
	if strings.HasPrefix(trimmed, "st1.") {
		return tp, errors.New("legacy st1. token is rejected; use an Ed25519-signed st2. token")
	}
	if !strings.HasPrefix(trimmed, tokenPrefixV2) {
		return tp, errors.New("invalid token prefix (expected st2.)")
	}

	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(trimmed, tokenPrefixV2))
	if err != nil {
		return tp, errors.New("invalid token base64url encoding")
	}

	if err := unmarshalStrictJSON(decoded, &tp); err != nil {
		return tp, fmt.Errorf("invalid token JSON payload: %w", err)
	}

	if checkExpiry && time.Now().Unix() > tp.Exp {
		return tp, errors.New("token has expired")
	}

	canonical, err := encodeCanonicalTokenPayload(tp)
	if err != nil {
		return tp, err
	}
	pubBytes, err := decodeHexExact(tp.MasterSigningPublicKey, ed25519.PublicKeySize)
	if err != nil {
		return tp, errors.New("invalid master signing public key in token")
	}
	sigBytes, err := decodeHexExact(tp.Sig, ed25519.SignatureSize)
	if err != nil {
		return tp, errors.New("invalid Ed25519 signature encoding in token")
	}

	if !ed25519.Verify(ed25519.PublicKey(pubBytes), canonical, sigBytes) {
		return tp, errors.New("token Ed25519 signature verification failed")
	}

	return tp, nil
}

func VerifyAndEstablishInitialTrust(cfg *Config, masterIP, rawToken, expectedFingerprint string) (ServerPeer, error) {
	var empty ServerPeer
	if cfg == nil {
		return empty, errors.New("configuration is nil")
	}
	ip := strings.TrimSpace(masterIP)
	if ip == "" || net.ParseIP(ip) == nil {
		return empty, errors.New("valid master IP address is required")
	}

	tp, err := parseAndValidateToken(rawToken)
	if err != nil {
		return empty, err
	}

	actualFP, err := ComputeSigningKeyFingerprint(tp.MasterSigningPublicKey)
	if err != nil {
		return empty, err
	}

	normExpectedFP := ""
	if strings.TrimSpace(expectedFingerprint) != "" {
		normExpectedFP, err = normalizeFingerprintHex(expectedFingerprint)
		if err != nil {
			return empty, err
		}
	} else if strings.TrimSpace(cfg.TrustedMasterSigningPublicKey) != "" {
		pinnedFP, fpErr := ComputeSigningKeyFingerprint(cfg.TrustedMasterSigningPublicKey)
		if fpErr != nil {
			return empty, errors.New("master signing key fingerprint is required for initial trust verification")
		}
		normExpectedFP = pinnedFP
	} else {
		return empty, errors.New("master signing key fingerprint is required for initial trust verification")
	}

	if subtle.ConstantTimeCompare([]byte(actualFP), []byte(normExpectedFP)) != 1 {
		return empty, errors.New("master signing key fingerprint mismatch: refusing to establish initial trust")
	}

	if cfg.TrustedMasterSigningPublicKey != "" &&
		subtle.ConstantTimeCompare(
			[]byte(strings.ToLower(strings.TrimSpace(cfg.TrustedMasterSigningPublicKey))),
			[]byte(strings.ToLower(strings.TrimSpace(tp.MasterSigningPublicKey))),
		) != 1 {
		return empty, errors.New("token signing key does not match previously pinned master signing public key")
	}

	if !validateEd25519KeypairHex(cfg.AgentSigningPrivateKey, cfg.AgentSigningPublicKey) {
		privHex, pubHex, gErr := generateEd25519KeypairHex()
		if gErr != nil {
			return empty, gErr
		}
		cfg.AgentSigningPrivateKey = privHex
		cfg.AgentSigningPublicKey = pubHex
	}
	if !validateX25519KeypairHex(cfg.AgentNoiseStaticPrivateKey, cfg.AgentNoiseStaticPublicKey) {
		privHex, pubHex, gErr := generateX25519KeypairHex()
		if gErr != nil {
			return empty, gErr
		}
		cfg.AgentNoiseStaticPrivateKey = privHex
		cfg.AgentNoiseStaticPublicKey = pubHex
	}

	tunnels := defaultTunnelsForServer()
	cidr, mIP, aIP := deriveDefaultSlash30ForPeer(tp.AID)
	// Token ports are indexed by method ID (ports[id-1]). Slots above 30 are
	// placed on the same base as the token's method 01 port (28000+id for the
	// first peer, 29000+id for the second, ...) until the first config sync.
	tokenBase := 0
	if len(tp.Ports) > 0 && tp.Ports[0] >= 1025 && (tp.Ports[0]-1)%1000 == 0 {
		tokenBase = tp.Ports[0] - 1
	}
	for i := range tunnels {
		id := tunnels[i].ID
		if id >= 1 && id <= len(tp.Ports) && tp.Ports[id-1] >= 1024 && tp.Ports[id-1] <= 65535 {
			tunnels[i].ListenPort = tp.Ports[id-1]
		} else if id > len(tp.Ports) && tokenBase > 0 && tokenBase+id <= 65535 {
			tunnels[i].ListenPort = tokenBase + id
		}
		if tunnels[i].ID == 25 && tunnels[i].GREFRP != nil {
			tunnels[i].GREFRP.PrivateSubnetCIDR = cidr
			tunnels[i].GREFRP.LocalPrivateIP = aIP
			tunnels[i].GREFRP.RemotePrivateIP = mIP
			tunnels[i].GREFRP.RemotePublicIP = ip
			if len(tp.AID) >= 6 {
				tunnels[i].GREFRP.GREInterfaceName = "gre-" + tp.AID[:6]
			}
			tunnels[i].GREFRP.FRPServerPort = tunnels[i].ListenPort
		}
		if tunnels[i].ID == 26 && tunnels[i].SpoofWG != nil {
			tunnels[i].SpoofWG.Role = "remote"
			tunnels[i].SpoofWG.PeerPublicIP = ip
			applySpoofWGRoleDefaults(tunnels[i].SpoofWG)
		}
		if tunnels[i].ID == 27 && tunnels[i].SpoofNative != nil {
			tunnels[i].SpoofNative.Role = "remote"
			tunnels[i].SpoofNative.PeerPublicIP = ip
			applySpoofNativeRoleDefaults(tunnels[i].SpoofNative)
		}
	}

	peer := ServerPeer{
		ID:                         tp.AID,
		Name:                       "Master (" + ip + ")",
		IP:                         ip,
		Token:                      strings.TrimSpace(rawToken),
		PeerSecret:                 tp.Key,
		MasterSigningPublicKey:     tp.MasterSigningPublicKey,
		MasterNoiseStaticPublicKey: tp.MasterNoiseStaticPublicKey,
		AgentSigningPublicKey:      cfg.AgentSigningPublicKey,
		AgentNoiseStaticPublicKey:  cfg.AgentNoiseStaticPublicKey,
		TrustedFingerprint:         actualFP,
		ConfigVersion:              tp.CV,
		SyncState:                  "synced",
		Status:                     "TESTING",
		Running:                    true,
		RemoteCertPin:              tp.Pin,
		RecentLifelines:            []LifelineEvent{},
		Tunnels:                    tunnels,
	}

	cfg.TrustedMasterSigningPublicKey = tp.MasterSigningPublicKey
	if tp.TZName != "" || tp.TZOff != 0 {
		cfg.MasterTZName = tp.TZName
		cfg.MasterTZOffsetSec = tp.TZOff
	}
	cfg.Servers = []ServerPeer{peer}

	if err := saveConfig(configPath(), *cfg); err != nil {
		return empty, err
	}
	return peer, nil
}

func derivePeerAuthKey(cfg Config, peer ServerPeer) ([]byte, error) {
	if peer.TokenRevoked {
		return nil, errors.New("peer token has been revoked")
	}
	if strings.TrimSpace(peer.Token) == "" {
		return nil, errors.New("peer token is missing")
	}

	tp, err := parseStoredToken(peer.Token)
	if err != nil {
		return nil, err
	}

	if peer.ID != "" && subtle.ConstantTimeCompare([]byte(strings.ToLower(strings.TrimSpace(peer.ID))), []byte(tp.AID)) != 1 {
		return nil, errors.New("peer ID mismatch with token AID")
	}

	expectedMasterSignPub := strings.ToLower(strings.TrimSpace(peer.MasterSigningPublicKey))
	if expectedMasterSignPub == "" {
		if cfg.Role == "agent" {
			expectedMasterSignPub = strings.ToLower(strings.TrimSpace(cfg.TrustedMasterSigningPublicKey))
			if expectedMasterSignPub == "" {
				return nil, errors.New("initial trust not established: master signing public key is not verified")
			}
		} else if cfg.MasterSigningPublicKey != "" {
			expectedMasterSignPub = strings.ToLower(strings.TrimSpace(cfg.MasterSigningPublicKey))
		} else {
			_, signPubHex, _, _, rErr := resolveMasterKeyMaterial(cfg)
			if rErr == nil {
				expectedMasterSignPub = signPubHex
			}
		}
	}
	if expectedMasterSignPub == "" {
		return nil, errors.New("master signing public key trust anchor is missing")
	}
	if subtle.ConstantTimeCompare([]byte(tp.MasterSigningPublicKey), []byte(expectedMasterSignPub)) != 1 {
		return nil, errors.New("token master signing public key does not match trusted master key")
	}

	if peer.PeerSecret != "" {
		if subtle.ConstantTimeCompare([]byte(strings.ToLower(strings.TrimSpace(peer.PeerSecret))), []byte(tp.Key)) != 1 {
			return nil, errors.New("token peer secret does not match stored peer secret")
		}
	}

	pskBytes, err := decodeHexExact(tp.Key, 32)
	if err != nil {
		return nil, errors.New("invalid 256-bit peer secret in token")
	}

	salt := []byte("sahand-hkdf-salt-v2|" + tp.MID + "|" + tp.AID)
	info := []byte("sahand-peer-root-auth-key-v2")
	r := hkdf.New(sha256.New, pskBytes, salt, info)
	rootKey := make([]byte, 32)
	if _, err := io.ReadFull(r, rootKey); err != nil {
		return nil, err
	}
	return rootKey, nil
}

func derivePeerSubKey(cfg Config, peer ServerPeer, domainLabel string) ([]byte, error) {
	if strings.TrimSpace(domainLabel) == "" {
		return nil, errors.New("subkey domain label is required")
	}
	rootKey, err := derivePeerAuthKey(cfg, peer)
	if err != nil {
		return nil, err
	}
	r := hkdf.Expand(sha256.New, rootKey, []byte("sahand-subkey-v2|"+domainLabel))
	subKey := make([]byte, 32)
	if _, err := io.ReadFull(r, subKey); err != nil {
		return nil, err
	}
	return subKey, nil
}

// acceptSyncedTunnelCount reports whether an Agent should apply a tunnel
// list received from its Master. Since slots were removed and added, lists
// of any plausible size are accepted (an older Master still sends 30
// entries, including removed slots); normalizeTunnels maps them onto this
// build's catalogue.
func acceptSyncedTunnelCount(n int) bool {
	return n >= 1 && n <= 64
}

var (
	removedWarnMu   sync.Mutex
	removedWarnSeen = map[int]bool{}
)

// warnRemovedMethodOnce logs a skipped config entry once per method ID.
func warnRemovedMethodOnce(id int, msg string) {
	removedWarnMu.Lock()
	seen := removedWarnSeen[id]
	removedWarnSeen[id] = true
	removedWarnMu.Unlock()
	if !seen {
		log.Print(msg)
	}
}
