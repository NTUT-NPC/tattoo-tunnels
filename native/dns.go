package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

const (
	dialTimeout = 10 * time.Second
	dnsTimeout  = 2 * time.Second
)

var errVPNLookup = errors.New("campus name not resolved through VPN DNS")

// NTUT publishes these IPv4 campus resolvers. They are only dialed through
// the userspace tunnel, never over the device's local network.
// https://cnc.ntut.edu.tw/p/404-1004-69345.php?Lang=zh-tw
func (p *packetStack) campusFallbackDNS() []netip.Addr {
	if !p.v4 {
		return nil
	}
	return []netip.Addr{
		netip.AddrFrom4([4]byte{140, 124, 13, 1}),
		netip.AddrFrom4([4]byte{140, 124, 13, 2}),
	}
}

func (p *packetStack) dialHTTPS(ctx context.Context, dns []netip.Addr, host string) (net.Conn, error) {
	// The proxy has already validated this host. Query its absolute name
	// through VPN DNS only; never consult host files or the platform resolver.
	name := dnsmessage.MustNewName(host + ".")
	for _, family := range [...]dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		if (family == dnsmessage.TypeA && !p.v4) || (family == dnsmessage.TypeAAAA && !p.v6) {
			continue
		}
		for _, ip := range p.lookup(ctx, dns, name, family) {
			if !p.canRoute(ip) || ctx.Err() != nil {
				continue
			}
			attempt, cancel := context.WithTimeout(ctx, dnsTimeout)
			conn, err := gonet.DialContextTCP(attempt, p.stack, endpoint(ip, 443), protocolFor(ip))
			cancel()
			if err == nil {
				return conn, nil
			}
		}
	}
	return nil, errVPNLookup
}

func (p *packetStack) lookup(ctx context.Context, dns []netip.Addr, name dnsmessage.Name, family dnsmessage.Type) []netip.Addr {
	for range 8 {
		if ctx.Err() != nil {
			break
		}
		question := dnsmessage.Question{Name: name, Type: family, Class: dnsmessage.ClassINET}
		var canonical dnsmessage.Name
		for _, server := range dns {
			if ctx.Err() != nil {
				return nil
			}
			resp, err := p.query(ctx, server, question, false)
			if err == nil && resp.Truncated {
				resp, err = p.query(ctx, server, question, true)
			}
			if err != nil || resp.Truncated || resp.RCode != dnsmessage.RCodeSuccess {
				continue
			}
			var ips []netip.Addr
			ips, canonical = dnsAnswers(resp.Answers, question)
			if len(ips) != 0 {
				return ips
			}
			if canonical.Length != 0 {
				break
			}
		}
		if canonical.Length == 0 || sameDNSName(canonical, name) {
			break
		}
		name = canonical
	}
	return nil
}

func sameDNSName(a, b dnsmessage.Name) bool {
	return strings.EqualFold(a.String(), b.String())
}

func dnsAnswers(answers []dnsmessage.Resource, q dnsmessage.Question) ([]netip.Addr, dnsmessage.Name) {
	name := q.Name
	for range 8 {
		var ips []netip.Addr
		var alias dnsmessage.Name
		for _, a := range answers {
			if a.Header.Class != q.Class || !sameDNSName(a.Header.Name, name) {
				continue
			}
			switch rr := a.Body.(type) {
			case *dnsmessage.AResource:
				if q.Type == dnsmessage.TypeA {
					ips = append(ips, netip.AddrFrom4(rr.A))
				}
			case *dnsmessage.AAAAResource:
				if q.Type == dnsmessage.TypeAAAA {
					ips = append(ips, netip.AddrFrom16(rr.AAAA))
				}
			case *dnsmessage.CNAMEResource:
				alias = rr.CNAME
			}
		}
		if len(ips) != 0 {
			return ips, dnsmessage.Name{}
		}
		if alias.Length == 0 {
			if !sameDNSName(name, q.Name) {
				return nil, name
			}
			break
		}
		name = alias
	}
	return nil, dnsmessage.Name{}
}

func (p *packetStack) query(ctx context.Context, server netip.Addr, q dnsmessage.Question, tcp bool) (dnsmessage.Message, error) {
	var response dnsmessage.Message
	var id [2]byte
	if _, err := rand.Read(id[:]); err != nil {
		return response, err
	}
	request := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: true},
		Questions: []dnsmessage.Question{q},
	}
	// Reserve the wire length once, even for TCP fallback.
	wire, err := request.AppendPack(make([]byte, 2, 512))
	if err != nil {
		return response, err
	}
	ctx, cancel := context.WithTimeout(ctx, dnsTimeout)
	defer cancel()
	addr := endpoint(server, 53)
	proto := protocolFor(server)
	var conn net.Conn
	if tcp {
		conn, err = gonet.DialContextTCP(ctx, p.stack, addr, proto)
		binary.BigEndian.PutUint16(wire, uint16(len(wire)-2))
	} else {
		conn, err = gonet.DialUDP(p.stack, nil, &addr, proto)
		wire = wire[2:]
	}
	if err != nil {
		return response, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline)
	if _, err = conn.Write(wire); err != nil {
		return response, err
	}
	if tcp {
		if _, err = io.ReadFull(conn, id[:]); err != nil {
			return response, err
		}
		wire = make([]byte, binary.BigEndian.Uint16(id[:]))
		_, err = io.ReadFull(conn, wire)
	} else {
		// No EDNS option was offered; the server can set TC and use TCP.
		wire = wire[:cap(wire)]
		var n int
		n, err = conn.Read(wire)
		wire = wire[:n]
	}
	if err == nil {
		err = response.Unpack(wire)
	}
	if err != nil {
		return response, err
	}
	if !response.Response || response.OpCode != 0 || response.ID != request.ID || len(response.Questions) != 1 {
		return response, errVPNLookup
	}
	got := response.Questions[0]
	if got.Class != q.Class || got.Type != q.Type || !sameDNSName(got.Name, q.Name) {
		return response, errVPNLookup
	}
	return response, nil
}
