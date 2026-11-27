package main

// Method 02 — gRPC.
//
// Real gRPC (google.golang.org/grpc) over TLS on the method's own port:
// HTTP/2 frames, HPACK, content-type application/grpc+proto and 5-byte
// length-prefixed messages. One bidirectional streaming RPC
// "/tun.Stream/Tun" carries one forwarded TCP connection; each message is a
// protobuf-compatible `message Chunk { bytes data = 1; }` encoded by a
// hand-written codec (no protoc). An empty Chunk is an explicit half-close.
// Peers authenticate per stream with an HMAC token (pairing-secret derived key)
// in the "authorization" metadata; the server only dials ports in ForwardPorts.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
)

const (
	grpcServiceName   = "tun.Stream"
	grpcMethodName    = "Tun"
	grpcFullMethod    = "/" + grpcServiceName + "/" + grpcMethodName
	grpcAuthLabel     = "grpc-tun"
	grpcRouteKey      = "x-target"
	grpcRouteProbe    = "probe"
	grpcRouteSync     = "sync"
	grpcRouteTCP      = "tcp:"
	grpcChunkMax      = 32 * 1024
	grpcMaxMsgBytes   = 1 << 20
	grpcDefaultStream = 256
)

// ---------------------------------------------------------------------------
// Codec: []byte <-> protobuf `message Chunk { bytes data = 1; }`
// ---------------------------------------------------------------------------

type grpcChunkCodec struct{}

func (grpcChunkCodec) Name() string { return "proto" }

func (grpcChunkCodec) Marshal(v any) ([]byte, error) {
	p, ok := v.(*[]byte)
	if !ok {
		return nil, fmt.Errorf("grpc chunk codec: unsupported type %T", v)
	}
	if len(*p) == 0 {
		return []byte{}, nil
	}
	out := make([]byte, 0, len(*p)+protowire.SizeTag(1)+protowire.SizeVarint(uint64(len(*p))))
	out = protowire.AppendTag(out, 1, protowire.BytesType)
	out = protowire.AppendBytes(out, *p)
	return out, nil
}

func (grpcChunkCodec) Unmarshal(data []byte, v any) error {
	p, ok := v.(*[]byte)
	if !ok {
		return fmt.Errorf("grpc chunk codec: unsupported type %T", v)
	}
	var payload []byte
	for len(data) > 0 {
		num, typ, n := protowire.ConsumeTag(data)
		if n < 0 {
			return protowire.ParseError(n)
		}
		data = data[n:]
		if num == 1 && typ == protowire.BytesType {
			b, m := protowire.ConsumeBytes(data)
			if m < 0 {
				return protowire.ParseError(m)
			}
			payload = append(payload, b...) // proto3 last-wins for scalars; concatenation is harmless here
			data = data[m:]
			continue
		}
		m := protowire.ConsumeFieldValue(num, typ, data)
		if m < 0 {
			return protowire.ParseError(m)
		}
		data = data[m:]
	}
	*p = payload
	return nil
}

var grpcTunStreamDesc = grpc.StreamDesc{
	StreamName:    grpcMethodName,
	ServerStreams: true,
	ClientStreams: true,
}

// ---------------------------------------------------------------------------
// Stream adapter (net-style byte stream over chunk messages)
// ---------------------------------------------------------------------------

type grpcMsgStream interface {
	SendMsg(m any) error
	RecvMsg(m any) error
}

type grpcChunkConn struct {
	s         grpcMsgStream
	closeSend func() error // FIN towards the peer
	closeFn   func()       // abort
	rbuf      []byte
	rEOF      bool
	wmu       sync.Mutex
	finSent   bool
	closeOnce sync.Once
}

func (c *grpcChunkConn) Read(p []byte) (int, error) {
	for len(c.rbuf) == 0 {
		if c.rEOF {
			return 0, io.EOF
		}
		var m []byte
		if err := c.s.RecvMsg(&m); err != nil {
			if errors.Is(err, io.EOF) {
				c.rEOF = true
				return 0, io.EOF
			}
			return 0, err
		}
		if len(m) == 0 {
			c.rEOF = true
			return 0, io.EOF
		}
		c.rbuf = m
	}
	n := copy(p, c.rbuf)
	c.rbuf = c.rbuf[n:]
	return n, nil
}

func (c *grpcChunkConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.finSent {
		return 0, io.ErrClosedPipe
	}
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > grpcChunkMax {
			n = grpcChunkMax
		}
		chunk := p[:n]
		if err := c.s.SendMsg(&chunk); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (c *grpcChunkConn) CloseWrite() error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.finSent {
		return nil
	}
	c.finSent = true
	return c.closeSend()
}

func (c *grpcChunkConn) Close() error {
	c.closeOnce.Do(c.closeFn)
	return nil
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

type grpcTunServer struct {
	peer ServerPeer
	tc   TunnelConfig
}

func startGRPCServerListener(boundPeer ServerPeer, tc TunnelConfig) (net.Listener, error) {
	ln, err := net.Listen("tcp", carrierListenAddr(tc))
	if err != nil {
		return nil, err
	}
	srv := newGRPCTunServer(boundPeer, tc)
	go func() { _ = srv.Serve(ln) }()
	return &carrierListener{Listener: ln, onClose: srv.Stop}, nil
}

func newGRPCTunServer(boundPeer ServerPeer, tc TunnelConfig) *grpc.Server {
	maxStreams := uint32(grpcDefaultStream)
	if tc.StreamLimit > 0 {
		maxStreams = uint32(tc.StreamLimit)
	}
	srv := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(carrierServerTLSConfig([]string{"h2"}))),
		grpc.ForceServerCodec(grpcChunkCodec{}),
		grpc.MaxConcurrentStreams(maxStreams),
		grpc.MaxRecvMsgSize(grpcMaxMsgBytes),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: 10 * time.Second, PermitWithoutStream: true}),
		grpc.KeepaliveParams(keepalive.ServerParameters{Time: 60 * time.Second, Timeout: 20 * time.Second}),
		grpc.ConnectionTimeout(10*time.Second),
	)
	h := &grpcTunServer{peer: boundPeer, tc: tc}
	srv.RegisterService(&grpc.ServiceDesc{
		ServiceName: grpcServiceName,
		HandlerType: (*any)(nil),
		Streams: []grpc.StreamDesc{{
			StreamName:    grpcMethodName,
			Handler:       func(_ any, ss grpc.ServerStream) error { return h.handle(ss) },
			ServerStreams: true,
			ClientStreams: true,
		}},
	}, h)
	return srv
}

func grpcFirstMD(md metadata.MD, key string) string {
	if v := md.Get(key); len(v) > 0 {
		return strings.TrimSpace(v[0])
	}
	return ""
}

func (h *grpcTunServer) handle(ss grpc.ServerStream) error {
	ctx := ss.Context()
	md, _ := metadata.FromIncomingContext(ctx)
	route := grpcFirstMD(md, grpcRouteKey)
	token := strings.TrimPrefix(grpcFirstMD(md, "authorization"), "Bearer ")

	key, err := carrierPeerAuthKey(h.peer)
	if err != nil || route == "" || carrierVerifyToken(key, grpcAuthLabel, route, token) != nil {
		return status.Error(codes.Unauthenticated, "unauthenticated")
	}

	remoteHost := ""
	if p, ok := peer.FromContext(ctx); ok && p.Addr != nil {
		remoteHost, _, _ = net.SplitHostPort(p.Addr.String())
	}

	switch {
	case route == grpcRouteProbe:
		var ping []byte
		if err := ss.RecvMsg(&ping); err != nil {
			return err
		}
		if err := ss.SendMsg(&ping); err != nil {
			return err
		}
		markPeerConnectedInbound(h.peer.ID, remoteHost, h.tc.ID, h.tc.ListenPort, 1)
		return nil

	case route == grpcRouteSync:
		var raw []byte
		if err := ss.RecvMsg(&raw); err != nil {
			return err
		}
		var pkt SyncPacket
		if json.Unmarshal(raw, &pkt) != nil {
			return status.Error(codes.InvalidArgument, "bad request")
		}
		resp, err := carrierHandleSync(h.peer, remoteHost, pkt)
		if err != nil {
			return status.Error(codes.PermissionDenied, "forbidden")
		}
		out, _ := json.Marshal(resp)
		return ss.SendMsg(&out)

	case strings.HasPrefix(route, grpcRouteTCP):
		if !h.tc.Enabled {
			return status.Error(codes.PermissionDenied, "forbidden")
		}
		port, err := carrierAuthorizeTarget(h.tc, strings.TrimPrefix(route, grpcRouteTCP))
		if err != nil {
			return status.Error(codes.PermissionDenied, "forbidden")
		}
		target, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), 5*time.Second)
		if err != nil {
			return status.Error(codes.Unavailable, "upstream unavailable")
		}
		enableKeepAlive(target)
		// Accept: send response headers now (a non-empty MD is required for the
		// client to distinguish them from a trailers-only rejection).
		if err := ss.SendHeader(metadata.Pairs("server-timing", "app;dur=0")); err != nil {
			_ = target.Close()
			return err
		}

		aborted := make(chan struct{})
		conn := &grpcChunkConn{
			s: ss,
			closeSend: func() error {
				var empty []byte
				return ss.SendMsg(&empty)
			},
			closeFn: func() { close(aborted) },
		}
		done := make(chan struct{})
		go func() {
			carrierPipe(conn, target, h.tc.SpeedLimitMBps)
			close(done)
		}()
		select {
		case <-done:
			return nil
		case <-aborted:
			// carrierPipe always aborts on exit; prefer a clean finish when the
			// pipe is merely winding down. Otherwise returning cancels the stream
			// context, which unblocks pending Recv/Send.
			select {
			case <-done:
				return nil
			case <-time.After(100 * time.Millisecond):
			}
			_ = target.Close()
			return status.Error(codes.Aborted, "stream aborted")
		}

	default:
		return status.Error(codes.InvalidArgument, "bad request")
	}
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

var (
	grpcClientConnsMu sync.Mutex
	grpcClientConns   = make(map[string]*grpc.ClientConn)
)

func grpcNewClientConn(p ServerPeer, tc TunnelConfig) (*grpc.ClientConn, error) {
	hb := 30 * time.Second
	if tc.HeartbeatSec >= 10 {
		hb = time.Duration(tc.HeartbeatSec) * time.Second
	}
	target := "passthrough:///" + net.JoinHostPort(strings.TrimSpace(p.IP), strconv.Itoa(tc.ListenPort))
	return grpc.NewClient(target,
		grpc.WithTransportCredentials(credentials.NewTLS(carrierClientTLSConfig(p, tc, []string{"h2"}))),
		grpc.WithAuthority(carrierSNI(tc)),
		grpc.WithUserAgent("grpc-go/1.85.0"),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: hb, Timeout: 15 * time.Second}),
		grpc.WithDefaultCallOptions(grpc.ForceCodec(grpcChunkCodec{}), grpc.MaxCallRecvMsgSize(grpcMaxMsgBytes)),
	)
}

// Forwarded connections share one HTTP/2 connection per (peer, endpoint, pin).
func grpcSharedClientConn(p ServerPeer, tc TunnelConfig) (*grpc.ClientConn, error) {
	key := strings.Join([]string{p.ID, strings.TrimSpace(p.IP), strconv.Itoa(tc.ListenPort), carrierSNI(tc), peerPin(p, tc)}, "|")
	grpcClientConnsMu.Lock()
	defer grpcClientConnsMu.Unlock()
	if cc, ok := grpcClientConns[key]; ok {
		return cc, nil
	}
	cc, err := grpcNewClientConn(p, tc)
	if err != nil {
		return nil, err
	}
	grpcClientConns[key] = cc
	return cc, nil
}

// grpcOpenStream opens /tun.Stream/Tun for route and waits for the server's
// response headers (accept) or its error status (reject).
func grpcOpenStream(parent context.Context, cc *grpc.ClientConn, p ServerPeer, route string, waitHeader bool) (grpc.ClientStream, context.CancelFunc, error) {
	key, err := carrierPeerAuthKey(p)
	if err != nil {
		return nil, nil, err
	}
	tok, err := carrierSignToken(key, grpcAuthLabel, route)
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	ctx = metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer "+tok, grpcRouteKey, route))
	cs, err := cc.NewStream(ctx, &grpcTunStreamDesc, grpcFullMethod)
	if err != nil {
		cancel()
		return nil, nil, err
	}
	if waitHeader {
		md, err := cs.Header()
		if err != nil {
			cancel()
			return nil, nil, err
		}
		if md == nil {
			// Trailers-only response: the server rejected the stream.
			var m []byte
			err := cs.RecvMsg(&m)
			cancel()
			if err == nil || errors.Is(err, io.EOF) {
				err = errors.New("grpc stream rejected")
			}
			return nil, nil, err
		}
	}
	return cs, cancel, nil
}

func probeGRPC(p ServerPeer, tc TunnelConfig, _ string) MethodResult {
	start := time.Now()
	err := func() error {
		cc, err := grpcNewClientConn(p, tc)
		if err != nil {
			return err
		}
		defer cc.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cs, scancel, err := grpcOpenStream(ctx, cc, p, grpcRouteProbe, false)
		if err != nil {
			return err
		}
		defer scancel()
		ping := []byte(strconv.FormatInt(time.Now().UnixNano(), 10))
		if err := cs.SendMsg(&ping); err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		_ = cs.CloseSend()
		var pong []byte
		if err := cs.RecvMsg(&pong); err != nil {
			return err
		}
		if string(pong) != string(ping) {
			return errors.New("probe echo mismatch")
		}
		return nil
	}()
	return carrierProbeResult(tc, start, err)
}

func pushGRPCParitySync(p ServerPeer, tc TunnelConfig, latencyMS int64) bool {
	cc, err := grpcNewClientConn(p, tc)
	if err != nil {
		return false
	}
	defer cc.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	cs, scancel, err := grpcOpenStream(ctx, cc, p, grpcRouteSync, false)
	if err != nil {
		return false
	}
	defer scancel()
	raw, err := json.Marshal(carrierBuildSyncPacket(p, tc, latencyMS))
	if err != nil {
		return false
	}
	if err := cs.SendMsg(&raw); err != nil {
		return false
	}
	_ = cs.CloseSend()
	var respRaw []byte
	if err := cs.RecvMsg(&respRaw); err != nil {
		return false
	}
	var resp SyncResponse
	if json.Unmarshal(respRaw, &resp) != nil || !resp.OK {
		return false
	}
	applySyncResponseToPeer(p.ID, resp)
	return true
}

func forwardGRPCTraffic(client net.Conn, p ServerPeer, tc TunnelConfig, targetPort string) {
	defer client.Close()
	cc, err := grpcSharedClientConn(p, tc)
	if err != nil {
		return
	}
	openCtx, openCancel := context.WithTimeout(context.Background(), 10*time.Second)
	// The open timeout must not bound the stream's lifetime: detach after accept.
	streamCtx, streamCancel := context.WithCancel(context.Background())
	stop := context.AfterFunc(openCtx, func() {
		if openCtx.Err() == context.DeadlineExceeded {
			streamCancel()
		}
	})
	cs, cancel, err := grpcOpenStream(streamCtx, cc, p, grpcRouteTCP+targetPort, true)
	stop()
	openCancel()
	if err != nil {
		streamCancel()
		return
	}
	defer streamCancel()
	conn := &grpcChunkConn{s: cs, closeSend: cs.CloseSend, closeFn: cancel}
	carrierPipe(conn, client, tc.SpeedLimitMBps)
}
