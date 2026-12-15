package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

const (
	testSecret    = "offline-proxy-only-test-secret"
	testHost      = "vpn-allowlist-fixture.ntut.edu.tw"
	testAuthority = testHost + ":443"
)

func proxyFixture(t *testing.T, allowedHosts string, dial func(context.Context, string) (net.Conn, error)) (*net.TCPAddr, context.CancelFunc, <-chan struct{}) {
	t.Helper()
	listener, err := startProxy()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		serveProxy(ctx, cancel, listener, proxyPasswordDigest([]byte(testSecret)), parseAllowedHosts(allowedHosts), dial)
	}()
	t.Cleanup(func() {
		cancel()
		awaitDone(t, done)
	})
	return listener.Addr().(*net.TCPAddr), cancel, done
}

func awaitDone(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Error("cancellation did not finish")
	}
}

func dialProxyFixture(t *testing.T, addr *net.TCPAddr, request string) *net.TCPConn {
	t.Helper()
	conn, err := net.DialTimeout("tcp4", addr.String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err = io.WriteString(conn, request); err != nil {
		t.Fatal(err)
	}
	return conn.(*net.TCPConn)
}

func encoded(user, secret string) string {
	return base64.StdEncoding.EncodeToString([]byte(user + ":" + secret))
}

func TestCampusAllowedHosts(t *testing.T) {
	const defaultHost = "istudy.ntut.edu.tw"
	maxHost := strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("b", 49) + ".ntut.edu.tw"
	maxHosts := make([]string, maxAllowedHosts)
	for i := range maxHosts {
		maxHosts[i] = fmt.Sprintf("%02d%s", i, maxHost[2:])
	}
	maxWire := strings.Join(maxHosts, "\n")
	if got := parseAllowedHosts(maxWire); len(got) != maxAllowedHosts {
		t.Fatalf("rejected %d valid hosts at the wire size limit", maxAllowedHosts)
	}

	got := parseAllowedHosts(defaultHost + "\n" + testHost + "\n" + defaultHost)
	_, defaultAllowed := got[defaultHost]
	_, customAllowed := got[testHost]
	if len(got) != 2 || !defaultAllowed || !customAllowed {
		t.Fatalf("wrong set for two valid hosts and a duplicate: %v", got)
	}

	var tooMany []string
	for i := range maxAllowedHosts + 1 {
		tooMany = append(tooMany, fmt.Sprintf("host%d.ntut.edu.tw", i))
	}
	for _, tc := range []struct{ name, wire string }{
		{"empty", ""},
		{"too many distinct hosts", strings.Join(tooMany, "\n")},
		{"wire too long", maxWire + "\n" + maxHosts[0]},
		{"host too long", strings.Replace(maxHost, ".b", ".bb", 1)},
		{"label too long", strings.Repeat("a", 64) + ".ntut.edu.tw"},
		{"apex domain", "ntut.edu.tw"},
		{"wrong suffix", "campus.ntut.edu.tw.example"},
		{"no suffix boundary", "notntut.edu.tw"},
		{"empty label", "campus..ntut.edu.tw"},
		{"trailing dot", "campus.ntut.edu.tw."},
		{"leading hyphen", "-campus.ntut.edu.tw"},
		{"trailing hyphen", "campus-.ntut.edu.tw"},
		{"wildcard", "*.ntut.edu.tw"},
		{"uppercase", "CAMPUS.ntut.edu.tw"},
		{"non-ASCII", "校園.ntut.edu.tw"},
		{"underscore", "_campus.ntut.edu.tw"},
		{"origin instead of hostname", "https://" + defaultHost},
		{"port", defaultHost + ":443"},
		{"path", defaultHost + "/path"},
		{"userinfo", "user@" + defaultHost},
		{"IP literal", "192.0.2.1"},
		{"terminal separator", defaultHost + "\n"},
		{"CRLF separator", defaultHost + "\r\n" + testHost},
		{"invalid second host", defaultHost + "\nforbidden.example"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if parseAllowedHosts(tc.wire) != nil {
				t.Fatal("accepted invalid wire input")
			}
		})
	}
}

func TestCampusConnectAuthorization(t *testing.T) {
	const secondHost = "vpn-secondary-fixture.ntut.edu.tw"
	var dials atomic.Int32
	addr, _, _ := proxyFixture(t, testHost+"\n"+secondHost, func(context.Context, string) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("offline upstream")
	})
	correctAuth := "Proxy-Authorization: Basic " + encoded("tattoo", testSecret) + "\r\n"
	for _, tc := range []struct {
		name, method, authority, host, headers string
		status                                 int
	}{
		{"missing auth", "CONNECT", testAuthority, testAuthority, "", 407},
		{"wrong secret", "CONNECT", testAuthority, testAuthority, "Proxy-Authorization: Basic " + encoded("tattoo", "bad") + "\r\n", 407},
		{"wrong user", "CONNECT", testAuthority, testAuthority, "Proxy-Authorization: Basic " + encoded("other", testSecret) + "\r\n", 407},
		{"duplicate auth", "CONNECT", testAuthority, testAuthority, correctAuth + correctAuth, 407},
		{"wrong port", "CONNECT", testHost + ":80", testHost + ":80", correctAuth, 403},
		{"noncanonical port", "CONNECT", testHost + ":0443", testHost + ":0443", correctAuth, 403},
		{"wrong host", "CONNECT", "not-allowed.ntut.edu.tw:443", "not-allowed.ntut.edu.tw:443", correctAuth, 403},
		{"default host not configured", "CONNECT", "istudy.ntut.edu.tw:443", "istudy.ntut.edu.tw:443", correctAuth, 403},
		{"subdomain not configured", "CONNECT", "sub." + testAuthority, "sub." + testAuthority, correctAuth, 403},
		{"IP authority", "CONNECT", "127.0.0.1:443", "127.0.0.1:443", correctAuth, 403},
		{"absolute target", "CONNECT", "https://" + testAuthority, testAuthority, correctAuth, 403},
		{"missing Host", "CONNECT", testAuthority, "", correctAuth, 403},
		{"mismatched allowed Host", "CONNECT", testAuthority, secondHost + ":443", correctAuth, 403},
		{"mismatched Host port", "CONNECT", testAuthority, testHost + ":80", correctAuth, 403},
		{"duplicate Host", "CONNECT", testAuthority, testAuthority, "host: " + testAuthority + "\r\n" + correctAuth, 400},
		{"wrong method", "GET", "/", testAuthority, correctAuth, 405},
		{"framed body", "CONNECT", testAuthority, testAuthority, "Content-Length: 1\r\n" + correctAuth, 400},
		{"transfer encoding", "CONNECT", testAuthority, testAuthority, "Transfer-Encoding: chunked\r\n" + correctAuth, 400},
		{"oversized header", "CONNECT", testAuthority, testAuthority, "X-Large: " + strings.Repeat("x", proxyHeaderLimit) + "\r\n" + correctAuth, 400},
		{"authenticated", "CONNECT", testAuthority, testAuthority, correctAuth, 502},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := tc.method + " " + tc.authority + " HTTP/1.1\r\n"
			if tc.host != "" {
				request += "Host: " + tc.host + "\r\n"
			}
			conn := dialProxyFixture(t, addr, request+tc.headers+"\r\n")
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != tc.status {
				t.Fatalf("got %d, want %d", resp.StatusCode, tc.status)
			}
			if tc.status == 407 && resp.Header.Get("Proxy-Authenticate") != `Basic realm="Tattoo campus tunnel"` {
				t.Fatalf("unexpected proxy auth challenge: %q", resp.Header.Get("Proxy-Authenticate"))
			}
		})
	}
	if got := dials.Load(); got != 1 {
		t.Fatalf("unauthorized CONNECT reached VPN dialer: %d calls", got)
	}
}

func connectPacketPeers(t *testing.T, a, b *packetStack) {
	t.Helper()
	fd, bFile, err := packetSocketpair()
	if err != nil {
		t.Fatal(err)
	}
	if err = unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		bFile.Close()
		t.Fatal(err)
	}
	aFile := os.NewFile(uintptr(fd), "offline packet peer")
	ctx, cancel := context.WithCancel(context.Background())
	waitA, waitB := a.bridge(ctx, cancel, aFile), b.bridge(ctx, cancel, bFile)
	t.Cleanup(func() {
		cancel()
		waitA()
		waitB()
	})
}

func respondDNS(query []byte, trunc bool, ip netip.Addr) ([]byte, error) {
	var req dnsmessage.Message
	if err := req.Unpack(query); err != nil {
		return nil, err
	}
	if len(req.Questions) != 1 || req.Questions[0].Name.String() != testHost+"." {
		return nil, fmt.Errorf("wrong VPN DNS question: %v", req.Questions)
	}
	resp := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: req.ID, Response: true, Truncated: trunc},
		Questions: req.Questions,
	}
	if !trunc {
		resp.Answers = []dnsmessage.Resource{
			{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("unrelated.example."), Class: dnsmessage.ClassINET}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 6}}},
			{Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Class: dnsmessage.ClassINET}, Body: &dnsmessage.AResource{A: ip.As4()}},
		}
	}
	return resp.Pack()
}

func handleDNSUDP(conn *gonet.UDPConn, address netip.Addr) error {
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	var wire [512]byte
	n, client, err := conn.ReadFrom(wire[:])
	if err != nil {
		return err
	}
	reply, err := respondDNS(wire[:n], true, address)
	if err != nil {
		return err
	}
	_, err = conn.WriteTo(reply, client)
	return err
}

func handleDNSTCP(l net.Listener, address netip.Addr) error {
	conn, err := l.Accept()
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	var length [2]byte
	if _, err = io.ReadFull(conn, length[:]); err != nil {
		return err
	}
	query := make([]byte, binary.BigEndian.Uint16(length[:]))
	if _, err = io.ReadFull(conn, query); err != nil {
		return err
	}
	reply, err := respondDNS(query, false, address)
	if err != nil {
		return err
	}
	binary.BigEndian.PutUint16(length[:], uint16(len(reply)))
	_, err = conn.Write(append(length[:], reply...))
	return err
}

func TestCampusConnectDataPlane(t *testing.T) {
	clientIP := netip.MustParseAddr("192.0.2.2")
	// Bind the published fallback address to an isolated netstack; the test
	// never sends packets to NTUT or touches the host resolver.
	peerIP := netip.MustParseAddr("140.124.13.1")
	client, err := newPacketStack(1350, []netip.Addr{clientIP})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.close)
	peer, err := newPacketStack(1350, []netip.Addr{peerIP})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(peer.close)
	connectPacketPeers(t, client, peer)

	dnsEP := endpoint(peerIP, 53)
	udp, err := gonet.DialUDP(peer.stack, &dnsEP, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udp.Close() })
	dnsTCP, err := gonet.ListenTCP(peer.stack, dnsEP, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dnsTCP.Close() })
	https, err := gonet.ListenTCP(peer.stack, endpoint(peerIP, 443), ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { https.Close() })
	errCh := make(chan error, 3)
	go func() { errCh <- handleDNSUDP(udp, peerIP) }()
	go func() { errCh <- handleDNSTCP(dnsTCP, peerIP) }()
	const sent = "opaque bytes pipelined behind the CONNECT headers"
	const received = "campus TLS stream"
	go func() {
		conn, err := https.Accept()
		if err != nil {
			errCh <- err
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		data, err := io.ReadAll(conn)
		if err == nil && string(data) != sent {
			err = fmt.Errorf("received %q, want buffered bytes %q from CONNECT", data, sent)
		}
		if err == nil {
			_, err = io.WriteString(conn, received)
		}
		errCh <- err
	}()

	dns := client.campusFallbackDNS()
	addr, stop, done := proxyFixture(t, "istudy.ntut.edu.tw\n"+testHost, func(ctx context.Context, host string) (net.Conn, error) {
		return client.dialHTTPS(ctx, dns, host)
	})
	authHeader := "Proxy-Authorization: Basic " + encoded("tattoo", testSecret) + "\r\n"
	conn := dialProxyFixture(t, addr, "CONNECT "+testAuthority+" HTTP/1.1\r\nHost: "+testAuthority+"\r\n"+authHeader+"\r\n"+sent)
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	buffered := bufio.NewReader(conn)
	response, err := http.ReadResponse(buffered, &http.Request{Method: "CONNECT"})
	if err != nil || response.StatusCode != 200 {
		t.Fatalf("CONNECT failed: %v, %v", response, err)
	}
	if got := response.Header.Get("Proxy-Agent"); got != "TattooTunnel/19fe5d654ca4750e" {
		t.Fatalf("unexpected loopback proxy provenance: %q", got)
	}
	actual, err := io.ReadAll(buffered)
	if err != nil || string(actual) != received {
		t.Fatalf("VPN reply: got %q, %v; want %q", actual, err, received)
	}
	for range 3 {
		select {
		case err := <-errCh:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(time.Second):
			t.Fatal("fake VPN peer did not finish")
		}
	}
	// An accepted connection which has not sent headers must also close on stop.
	pending := dialProxyFixture(t, addr, "CONNECT ")
	stop()
	awaitDone(t, done)
	var b [1]byte
	if _, err := pending.Read(b[:]); err == nil {
		t.Fatal("client socket survived stopping the proxy")
	} else if e, ok := err.(net.Error); ok && e.Timeout() {
		t.Fatal("client socket timed out instead of closing on stop")
	}
}

func TestCampusSessionReservation(t *testing.T) {
	var m tunnelSessions
	first := m.reserve()
	if first == nil {
		t.Fatal("could not reserve session")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.stop()
	}()
	awaitDone(t, first.Done())
	if m.reserve() != nil {
		t.Fatal("new session acquired while cancellation was still cleaning up")
	}
	m.release(first)
	awaitDone(t, done)
	second := m.reserve()
	if second == nil {
		t.Fatal("completed cancellation did not release session")
	}
	m.release(second)
}

func TestCampusPacketFamilyFraming(t *testing.T) {
	frame := []byte{0, 0, 0, unix.AF_INET, 0x45}
	if got := packetProtocol(frame, 4); got != ipv4.ProtocolNumber {
		t.Fatalf("IPv4 frame decoded as %d", got)
	}
	frame[3] = unix.AF_INET6
	if got := packetProtocol(frame, 4); got != 0 {
		t.Fatalf("packet with mismatched family decoded as %d", got)
	}
	if got := packetProtocol(frame[4:], 0); got != ipv4.ProtocolNumber {
		t.Fatalf("raw IPv4 packet decoded as %d", got)
	}
}
