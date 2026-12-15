package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"io"
	"math"
	"net"
	"net/http"
	"net/textproto"
	"strings"
	"sync"
	"time"
)

const (
	proxyUser          = "tattoo"
	proxyRealm         = "Tattoo campus tunnel"
	proxyHeaderLimit   = 8 << 10
	proxyConcurrency   = 16
	proxyHeaderTimeout = 3 * time.Second
	proxyIdleTimeout   = 90 * time.Second
)

func proxyPasswordDigest(secret []byte) [sha256.Size]byte {
	h := sha256.New()
	h.Write([]byte(proxyUser + ":"))
	h.Write(secret)
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return sum
}

func authenticateProxy(values []string, password [sha256.Size]byte) bool {
	if len(values) != 1 {
		return false
	}
	scheme, encoded, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return false
	}
	credentials, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return false
	}
	sum := sha256.Sum256(credentials)
	clear(credentials)
	return subtle.ConstantTimeCompare(sum[:], password[:]) == 1
}

func startProxy() (*net.TCPListener, error) {
	return net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
}

func serveProxy(ctx context.Context, cancel context.CancelFunc, listener *net.TCPListener, password [sha256.Size]byte, allowedHosts map[string]struct{}, dial func(context.Context, string) (net.Conn, error)) {
	var wg sync.WaitGroup
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	defer func() {
		listener.Close()
		cancel()
		wg.Wait()
		stop()
	}()
	slots := make(chan struct{}, proxyConcurrency)
	for {
		conn, err := listener.AcceptTCP()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-slots }()
				proxyConnect(ctx, conn, password, allowedHosts, dial)
			}()
		default:
			conn.Close()
		}
	}
}

func proxyConnect(ctx context.Context, client net.Conn, password [sha256.Size]byte, allowedHosts map[string]struct{}, dial func(context.Context, string) (net.Conn, error)) {
	stopClient := context.AfterFunc(ctx, func() { client.Close() })
	defer stopClient()
	defer client.Close()
	client.SetDeadline(time.Now().Add(proxyHeaderTimeout))

	limited := &io.LimitedReader{R: client, N: proxyHeaderLimit}
	buffered := bufio.NewReader(limited)
	// http.ReadRequest replaces Host with the CONNECT authority. Parse the
	// headers separately so a missing or conflicting Host cannot be hidden.
	reader := textproto.NewReader(buffered)
	line, err := reader.ReadLine()
	method, rest, _ := strings.Cut(line, " ")
	authority, version, _ := strings.Cut(rest, " ")
	if err != nil || method == "" || authority == "" || (version != "HTTP/1.0" && version != "HTTP/1.1") {
		proxyReply(client, "400 Bad Request", "")
		return
	}
	headers, err := reader.ReadMIMEHeader()
	length, hosts := headers["Content-Length"], headers["Host"]
	if err != nil || len(hosts) > 1 || len(headers["Transfer-Encoding"]) != 0 ||
		(len(length) != 0 && (len(length) != 1 || length[0] != "0")) {
		proxyReply(client, "400 Bad Request", "")
		return
	}
	if method != http.MethodConnect {
		proxyReply(client, "405 Method Not Allowed", "Allow: CONNECT\r\n")
		return
	}
	host, https := strings.CutSuffix(authority, ":443")
	_, allowed := allowedHosts[host]
	if !https || !allowed || len(hosts) != 1 || hosts[0] != authority {
		proxyReply(client, "403 Forbidden", "")
		return
	}
	if !authenticateProxy(headers["Proxy-Authorization"], password) {
		proxyReply(client, "407 Proxy Authentication Required", "Proxy-Authenticate: Basic realm=\""+proxyRealm+"\"\r\n")
		return
	}
	attempt, cancel := context.WithTimeout(ctx, dialTimeout)
	upstream, err := dial(attempt, host)
	cancel()
	client.SetWriteDeadline(time.Now().Add(proxyHeaderTimeout))
	if err != nil {
		proxyReply(client, "502 Bad Gateway", "")
		return
	}
	stopUpstream := context.AfterFunc(ctx, func() { upstream.Close() })
	defer stopUpstream()
	defer upstream.Close()
	// Fixed source provenance (initial repository revision), only on loopback.
	const connected = "HTTP/1.1 200 Connection Established\r\nProxy-Agent: TattooTunnel/19fe5d654ca4750e\r\n\r\n"
	if _, err := io.WriteString(client, connected); err != nil {
		return
	}
	// Keep any TLS bytes already buffered while reading the headers, but
	// remove the HTTP header limit for subsequent opaque bytes.
	limited.N = math.MaxInt64
	relay(client, upstream, buffered)
}

func proxyReply(client net.Conn, status, extraHeaders string) {
	io.WriteString(client, "HTTP/1.1 "+status+"\r\n"+extraHeaders+"Content-Length: 0\r\nConnection: close\r\n\r\n")
}

type boundedReader struct {
	conn   net.Conn
	reader io.Reader
}

func (b boundedReader) Read(p []byte) (int, error) {
	b.conn.SetReadDeadline(time.Now().Add(proxyIdleTimeout))
	return b.reader.Read(p)
}

type boundedWriter struct{ net.Conn }

func (b boundedWriter) Write(p []byte) (int, error) {
	b.SetWriteDeadline(time.Now().Add(proxyIdleTimeout))
	return b.Conn.Write(p)
}

func relay(client, upstream net.Conn, buffered io.Reader) {
	copyHalf := func(dst, src net.Conn, reader io.Reader) {
		_, err := io.Copy(boundedWriter{dst}, boundedReader{src, reader})
		if half, ok := dst.(interface{ CloseWrite() error }); err == nil && ok && half.CloseWrite() == nil {
			return
		}
		dst.Close()
		src.Close()
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		copyHalf(upstream, client, buffered)
	}()
	copyHalf(client, upstream, upstream)
	<-done
}
