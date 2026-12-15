package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"sync"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const (
	packetNIC   = 1
	packetQueue = 128
	maxMTU      = 9000
)

type packetStack struct {
	stack  *stack.Stack
	link   *channel.Endpoint
	mtu    int
	v4, v6 bool
}

func newPacketStack(mtu int, addresses []netip.Addr) (*packetStack, error) {
	if mtu < 576 || mtu > maxMTU || len(addresses) == 0 {
		return nil, errors.New("unsupported VPN address or MTU")
	}
	p := &packetStack{
		mtu:  mtu,
		link: channel.New(packetQueue, uint32(mtu), ""),
		stack: stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
			HandleLocal:        true,
		}),
	}
	if err := p.stack.CreateNIC(packetNIC, p.link); err != nil {
		p.close()
		return nil, fmt.Errorf("configure VPN NIC: %v", err)
	}
	for _, ip := range addresses {
		if !usableVPNAddress(ip) || (ip.Is6() && mtu < 1280) {
			p.close()
			return nil, errors.New("invalid pushed VPN address or MTU")
		}
		addr := tcpip.AddrFromSlice(ip.AsSlice())
		if err := p.stack.AddProtocolAddress(packetNIC, tcpip.ProtocolAddress{
			Protocol: protocolFor(ip), AddressWithPrefix: addr.WithPrefix(),
		}, stack.AddressProperties{}); err != nil {
			p.close()
			return nil, fmt.Errorf("configure VPN address: %v", err)
		}
		p.v4 = p.v4 || ip.Is4()
		p.v6 = p.v6 || ip.Is6()
	}
	if p.v4 {
		p.stack.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: packetNIC})
	}
	if p.v6 {
		p.stack.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: packetNIC})
	}
	return p, nil
}

func usableVPNAddress(ip netip.Addr) bool {
	return ip.IsGlobalUnicast() && !ip.Is4In6() && ip.Zone() == ""
}

func protocolFor(ip netip.Addr) tcpip.NetworkProtocolNumber {
	if ip.Is4() {
		return ipv4.ProtocolNumber
	}
	return ipv6.ProtocolNumber
}

func endpoint(ip netip.Addr, port uint16) tcpip.FullAddress {
	return tcpip.FullAddress{NIC: packetNIC, Addr: tcpip.AddrFromSlice(ip.AsSlice()), Port: port}
}

func (p *packetStack) canRoute(ip netip.Addr) bool {
	return usableVPNAddress(ip) && ((ip.Is4() && p.v4) || (ip.Is6() && p.v6))
}

func (p *packetStack) close() {
	p.stack.Destroy()
	p.link.Close()
}

func packetSocketpair() (int, *os.File, error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		return -1, nil, err
	}
	for _, fd := range fds {
		unix.CloseOnExec(fd)
		// The default UNIX datagram buffer on Darwin may not fit a jumbo MTU.
		if err = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUF, 4*maxMTU); err != nil {
			break
		}
		if err = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 4*maxMTU); err != nil {
			break
		}
	}
	if err == nil {
		err = unix.SetNonblock(fds[1], true)
	}
	if err != nil {
		unix.Close(fds[0])
		unix.Close(fds[1])
		return -1, nil, err
	}
	// os.NewFile registers a nonblocking socket with Go's poller, so Close
	// interrupts both blocked packet pumps without closing the OpenConnect fd.
	return fds[0], os.NewFile(uintptr(fds[1]), "tattoo-vpn-packets"), nil
}

// OpenConnect 9.21 tun.c adds/removes a network-order AF_INET/AF_INET6 int
// on Apple and OpenBSD with setup_tun_fd (but not on Linux). No utun is used.
func packetPrefixSize() int {
	switch runtime.GOOS {
	case "darwin", "ios", "openbsd":
		return 4
	default:
		return 0
	}
}

func packetProtocol(frame []byte, prefix int) tcpip.NetworkProtocolNumber {
	if len(frame) <= prefix {
		return 0
	}
	var family uint32
	var protocol tcpip.NetworkProtocolNumber
	switch frame[prefix] >> 4 {
	case 4:
		family, protocol = unix.AF_INET, ipv4.ProtocolNumber
	case 6:
		family, protocol = unix.AF_INET6, ipv6.ProtocolNumber
	default:
		return 0
	}
	if prefix != 0 && binary.BigEndian.Uint32(frame) != family {
		return 0
	}
	return protocol
}

func (p *packetStack) bridge(ctx context.Context, cancel context.CancelFunc, fd *os.File) func() {
	prefix := packetPrefixSize()
	var wg sync.WaitGroup
	stop := context.AfterFunc(ctx, func() { fd.Close() })
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer cancel()
		p.receivePackets(fd, prefix)
	}()
	go func() {
		defer wg.Done()
		defer cancel()
		p.sendPackets(ctx, fd, prefix)
	}()
	return func() {
		fd.Close()
		wg.Wait()
		stop()
	}
}

func (p *packetStack) receivePackets(fd *os.File, prefix int) {
	// The extra byte distinguishes a truncated oversized datagram from one
	// whose size is exactly the pushed MTU.
	frame := make([]byte, prefix+p.mtu+1)
	for {
		n, err := fd.Read(frame)
		if err != nil {
			return
		}
		if n == len(frame) {
			continue
		}
		protocol := packetProtocol(frame[:n], prefix)
		if protocol == 0 {
			continue
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(frame[prefix:n])})
		p.link.InjectInbound(protocol, pkt)
		pkt.DecRef()
	}
}

func (p *packetStack) sendPackets(ctx context.Context, fd *os.File, prefix int) {
	frame := make([]byte, prefix+p.mtu)
	for {
		pkt := p.link.ReadContext(ctx)
		if pkt == nil {
			return
		}
		if pkt.Size() > p.mtu || pkt.Size() == 0 {
			pkt.DecRef()
			continue
		}
		views, skip := pkt.AsViewList()
		pos := prefix
		for view := views.Front(); view != nil; view = view.Next() {
			data := view.AsSlice()
			if skip >= len(data) {
				skip -= len(data)
				continue
			}
			pos += copy(frame[pos:], data[skip:])
			skip = 0
		}
		pkt.DecRef()
		if prefix != 0 {
			switch frame[prefix] >> 4 {
			case 4:
				binary.BigEndian.PutUint32(frame, unix.AF_INET)
			case 6:
				binary.BigEndian.PutUint32(frame, unix.AF_INET6)
			default:
				continue
			}
		}
		if _, err := fd.Write(frame[:pos]); err != nil {
			return
		}
	}
}
