//go:build linux

package main

import (
	"errors"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/bpf"
)

// pckSystemLink: receive on an AF_PACKET/SOCK_DGRAM socket (IPv4 packets,
// taken from the driver before conntrack/netfilter), filtered in the kernel by
// a classic BPF program to "IPv4, TCP, not a fragment, destination port P";
// send on an IPPROTO_RAW socket with our own IPv4 header.
type pckSystemLink struct {
	recvFD, sendFD int
	closeOnce      sync.Once
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

func pckBPFProgram(port uint16) ([]syscall.SockFilter, error) {
	prog := []bpf.Instruction{
		bpf.LoadAbsolute{Off: 9, Size: 1},                           // ip proto
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: 6, SkipTrue: 6},     // != TCP -> drop
		bpf.LoadAbsolute{Off: 6, Size: 2},                           // flags + frag offset
		bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: 0x1fff, SkipTrue: 4}, // fragment -> drop
		bpf.LoadMemShift{Off: 0},                                    // X = IHL*4
		bpf.LoadIndirect{Off: 2, Size: 2},                           // tcp dst port
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: uint32(port), SkipTrue: 1},
		bpf.RetConstant{Val: 0xffff},
		bpf.RetConstant{Val: 0},
	}
	raw, err := bpf.Assemble(prog)
	if err != nil {
		return nil, err
	}
	out := make([]syscall.SockFilter, len(raw))
	for i, r := range raw {
		out[i] = syscall.SockFilter{Code: r.Op, Jt: r.Jt, Jf: r.Jf, K: r.K}
	}
	return out, nil
}

func openPCKSystemLink(port uint16) (pckLink, error) {
	recvFD, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM, int(htons(syscall.ETH_P_IP)))
	if err != nil {
		return nil, errors.New("pck: AF_PACKET socket needs root / CAP_NET_RAW: " + err.Error())
	}
	filter, err := pckBPFProgram(port)
	if err == nil {
		err = syscall.AttachLsf(recvFD, filter)
	}
	if err != nil {
		syscall.Close(recvFD)
		return nil, errors.New("pck: attach BPF filter: " + err.Error())
	}
	_ = syscall.SetsockoptInt(recvFD, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 8<<20)
	tv := syscall.NsecToTimeval(int64(500 * time.Millisecond))
	_ = syscall.SetsockoptTimeval(recvFD, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)

	sendFD, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_RAW)
	if err != nil {
		syscall.Close(recvFD)
		return nil, errors.New("pck: raw IP socket needs root / CAP_NET_RAW: " + err.Error())
	}
	_ = syscall.SetsockoptInt(sendFD, syscall.SOL_SOCKET, syscall.SO_SNDBUF, 8<<20)
	return &pckSystemLink{recvFD: recvFD, sendFD: sendFD}, nil
}

func (l *pckSystemLink) Send(pkt []byte, dst net.IP) error {
	ip4 := dst.To4()
	if ip4 == nil {
		return errors.New("pck: IPv4 destination required")
	}
	var sa syscall.SockaddrInet4
	copy(sa.Addr[:], ip4)
	return syscall.Sendto(l.sendFD, pkt, 0, &sa)
}

type pckTimeout struct{}

func (pckTimeout) Error() string   { return "pck: receive timeout" }
func (pckTimeout) Timeout() bool   { return true }
func (pckTimeout) Temporary() bool { return true }

func (l *pckSystemLink) Recv(buf []byte) (int, error) {
	for {
		n, from, err := syscall.Recvfrom(l.recvFD, buf, 0)
		if err != nil {
			if err == syscall.EAGAIN || err == syscall.EINTR {
				return 0, pckTimeout{}
			}
			return 0, err
		}
		if ll, ok := from.(*syscall.SockaddrLinklayer); ok && ll.Pkttype == 4 /* PACKET_OUTGOING */ {
			continue // our own transmissions, seen by the tap
		}
		return n, nil
	}
}

func (l *pckSystemLink) Close() error {
	l.closeOnce.Do(func() {
		_ = syscall.Close(l.sendFD)
		_ = syscall.Close(l.recvFD) // a blocked Recvfrom returns within SO_RCVTIMEO
	})
	return nil
}

// pckInstallSignalCleanup runs cleanup on SIGINT/SIGTERM, then lets the
// signal terminate the process as it would have without the handler.
func pckInstallSignalCleanup(cleanup func()) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		sig := <-ch
		cleanup()
		signal.Reset(syscall.SIGINT, syscall.SIGTERM)
		if s, ok := sig.(syscall.Signal); ok {
			_ = syscall.Kill(os.Getpid(), s)
		}
	}()
}
