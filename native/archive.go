package main

/*
#cgo pkg-config: openconnect
#cgo darwin LDFLAGS: -framework Security -framework CoreFoundation
#include <stdlib.h>
#include <string.h>
#include "openconnect_bridge.h"
*/
import "C"

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	statusTransport = -1
	statusAuth      = -2
	statusBusy      = -3
	startTimeout    = 15 * time.Second
)

var sessions tunnelSessions
var openConnectInit = sync.OnceValue(func() bool { return C.tattoo_vpn_init() == 0 })

//export TattooCampusStartV2
func TattooCampusStartV2(user, password, proxySecret, osRelease, allowedHostsWire *C.char) C.int32_t {
	s := sessions.reserve()
	if s == nil {
		return statusBusy
	}
	result := startTunnel(s, user, password, proxySecret, osRelease, allowedHostsWire)
	if result <= 0 {
		if s.Err() != nil {
			result = statusBusy
		}
		sessions.release(s)
	}
	return C.int32_t(result)
}

//export TattooCampusStop
func TattooCampusStop() { sessions.stop() }

func main() {}

func startTunnel(s *tunnelSession, user, password, proxySecret, osRelease, allowedHostsWire *C.char) int {
	if user == nil || *user == 0 || password == nil || *password == 0 {
		return statusAuth
	}
	if proxySecret == nil || allowedHostsWire == nil {
		return statusTransport
	}
	wireLen := C.strnlen(allowedHostsWire, maxAllowedHostsWireBytes+1)
	if wireLen == 0 || wireLen > maxAllowedHostsWireBytes {
		return statusTransport
	}
	allowedHosts := parseAllowedHosts(C.GoStringN(allowedHostsWire, C.int(wireLen)))
	secretLen := int(C.strnlen(proxySecret, 1025))
	if allowedHosts == nil || secretLen < 16 || secretLen > 1024 || !openConnectInit() {
		C.tattoo_vpn_diagnose(C.VPN_INIT_FAILED)
		return statusTransport
	}
	ctx, cancel := context.WithTimeout(s, startTimeout)
	defer cancel()
	// Resolve only the VPN control endpoint on the host network. The data
	// plane below never uses this resolver or the host's routes.
	controlAddresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", C.VPN_HOST+".")
	if err != nil {
		C.tattoo_vpn_diagnose(C.VPN_DNS_FAILED)
		return statusTransport
	}
	var controlIP netip.Addr
	for _, ip := range controlAddresses {
		if ip = ip.Unmap(); usableVPNAddress(ip) {
			controlIP = ip
			break
		}
	}
	if !controlIP.IsValid() || ctx.Err() != nil {
		C.tattoo_vpn_diagnose(C.VPN_DNS_FAILED)
		return statusTransport
	}
	ip := C.CString(controlIP.String())
	vpn := C.tattoo_vpn_new(ip)
	C.free(unsafe.Pointer(ip))
	if vpn == nil {
		C.tattoo_vpn_diagnose(C.VPN_INIT_FAILED)
		return statusTransport
	}
	ready := false
	defer func() {
		if !ready {
			C.tattoo_vpn_free(vpn)
		}
	}()
	stopInterrupt := interruptOnCancel(ctx, vpn)
	result := C.tattoo_vpn_connect(vpn, user, password, osRelease)
	stopInterrupt()
	if ctx.Err() != nil {
		C.tattoo_vpn_diagnose(C.VPN_START_TIMEOUT)
		return statusTransport
	}
	if result != 0 {
		return int(result)
	}
	packets, dns, ok := pushedNetwork(vpn)
	if !ok {
		return statusTransport
	}
	defer func() {
		if !ready {
			packets.close()
		}
	}()
	fd, packetFile, err := packetSocketpair()
	if err != nil {
		C.tattoo_vpn_diagnose(C.VPN_LOCAL_SETUP_FAILED)
		return statusTransport
	}
	defer func() {
		if !ready {
			packetFile.Close()
			unix.Close(fd)
		}
	}()
	if C.tattoo_vpn_attach(vpn, C.int(fd)) != 0 {
		C.tattoo_vpn_diagnose(C.VPN_LOCAL_SETUP_FAILED)
		return statusTransport
	}
	listener, err := startProxy()
	if err != nil {
		C.tattoo_vpn_diagnose(C.VPN_LOCAL_SETUP_FAILED)
		return statusTransport
	}
	if ctx.Err() != nil {
		listener.Close()
		C.tattoo_vpn_diagnose(C.VPN_START_TIMEOUT)
		return statusTransport
	}
	C.tattoo_vpn_diagnose(C.VPN_PROXY_READY)
	port := listener.Addr().(*net.TCPAddr).Port
	secret := unsafe.Slice((*byte)(unsafe.Pointer(proxySecret)), secretLen)
	digest := proxyPasswordDigest(secret)
	finishBridge := packets.bridge(s, s.cancel, packetFile)
	proxyDone := make(chan struct{})
	go func() {
		defer close(proxyDone)
		serveProxy(s, s.cancel, listener, digest, allowedHosts, func(ctx context.Context, host string) (net.Conn, error) {
			conn, err := packets.dialHTTPS(ctx, dns, host)
			if err != nil {
				C.tattoo_vpn_diagnose(C.VPN_PROXY_DIAL_FAILED)
			} else {
				C.tattoo_vpn_diagnose(C.VPN_PROXY_DIAL_OK)
			}
			return conn, err
		})
	}()
	go func() {
		stopInterrupt := interruptOnCancel(s, vpn)
		C.tattoo_vpn_run(vpn)
		C.tattoo_vpn_diagnose(C.VPN_STOPPED)
		s.cancel()
		stopInterrupt()
		<-proxyDone
		finishBridge()
		packets.close()
		// With a caller-provided fd and no vpnc script, OpenConnect 9.21
		// forgets the descriptor on exit without closing it.
		unix.Close(fd)
		C.tattoo_vpn_free(vpn)
		sessions.release(s)
	}()
	ready = true
	return port
}

func interruptOnCancel(ctx context.Context, vpn *C.struct_tattoo_vpn) func() {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		C.tattoo_vpn_interrupt(vpn)
		close(done)
	})
	return func() {
		if !stop() {
			<-done
		}
	}
}

func pushedNetwork(vpn *C.struct_tattoo_vpn) (*packetStack, []netip.Addr, bool) {
	info := C.tattoo_vpn_ip_info(vpn)
	if info == nil {
		C.tattoo_vpn_diagnose(C.VPN_MISSING_NETWORK)
		return nil, nil, false
	}
	var familyMask, dnsCount C.int
	if info.addr != nil {
		familyMask |= 1
	}
	if info.addr6 != nil {
		familyMask |= 2
	}
	for _, value := range info.dns {
		if value != nil {
			dnsCount++
		}
	}
	C.tattoo_vpn_diagnose_network(info.mtu, familyMask, dnsCount)
	var addresses []netip.Addr
	for i, value := range [2]*C.char{info.addr, info.addr6} {
		if value == nil {
			continue
		}
		a, err := netip.ParseAddr(C.GoString(value))
		if err != nil || !usableVPNAddress(a) || (i == 0 && !a.Is4()) || (i == 1 && !a.Is6()) {
			C.tattoo_vpn_diagnose(C.VPN_INVALID_TUNNEL_ADDRESS)
			return nil, nil, false
		}
		addresses = append(addresses, a)
	}
	packets, err := newPacketStack(int(info.mtu), addresses)
	if err != nil {
		C.tattoo_vpn_diagnose(C.VPN_PACKET_STACK_FAILED)
		return nil, nil, false
	}
	var dns []netip.Addr
	for _, value := range info.dns {
		if value != nil {
			if ip, err := netip.ParseAddr(C.GoString(value)); err == nil && packets.canRoute(ip) {
				dns = append(dns, ip)
			}
		}
	}
	if dnsCount == 0 {
		dns = packets.campusFallbackDNS()
		if len(dns) != 0 {
			C.tattoo_vpn_diagnose(C.VPN_CAMPUS_FALLBACK_DNS)
		}
	}
	if len(dns) == 0 {
		C.tattoo_vpn_diagnose(C.VPN_MISSING_TUNNEL_DNS)
		packets.close()
		return nil, nil, false
	}
	return packets, dns, true
}
