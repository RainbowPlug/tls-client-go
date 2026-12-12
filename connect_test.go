package tls_client

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestConnectDialerWithZeroTimeoutSucceedsViaHTTPProxy(t *testing.T) {
	// Target echo server
	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetLn.Close()
	go func() {
		conn, err := targetLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "HELLO-PROXY\n")
	}()

	// Local HTTP CONNECT proxy
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()
	go func() {
		clientConn, err := proxyLn.Accept()
		if err != nil {
			return
		}
		defer clientConn.Close()
		br := bufio.NewReader(clientConn)
		reqLine, err := br.ReadString('\n')
		if err != nil {
			return
		}
		for {
			line, err := br.ReadString('\n')
			if err != nil || line == "\r\n" {
				break
			}
		}
		parts := strings.Fields(reqLine)
		if len(parts) < 2 || parts[0] != "CONNECT" {
			return
		}
		dst, err := net.Dial("tcp", parts[1])
		if err != nil {
			return
		}
		defer dst.Close()
		_, _ = io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		go io.Copy(dst, br)
		_, _ = io.Copy(clientConn, dst)
	}()

	// Timeout == 0 (the exact configuration CFFI passes with per-request context timeout)
	dialer, err := newConnectDialer(
		fmt.Sprintf("http://%s", proxyLn.Addr().String()),
		0,
		nil,
		net.Dialer{},
		nil,
		NewNoopLogger(),
	)
	if err != nil {
		t.Fatalf("newConnectDialer failed: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := dialer.DialContext(ctx, "tcp", targetLn.Addr().String())
	if err != nil {
		t.Fatalf("CONNECT via HTTP proxy with timeout=0 failed: %v", err)
	}
	defer conn.Close()

	buf := make([]byte, 32)
	n, err := conn.Read(buf)
	if err != nil && err != io.EOF {
		t.Fatalf("read through tunnel failed: %v", err)
	}
	if got := string(buf[:n]); got != "HELLO-PROXY\n" {
		t.Fatalf("unexpected tunnel payload: %q", got)
	}
}

func TestConnectDialerHonorsContextCancelOnStalledProxy(t *testing.T) {
	// Proxy that accepts TCP and never replies to CONNECT
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()
	go func() {
		conn, err := proxyLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		time.Sleep(5 * time.Second)
	}()

	dialer, err := newConnectDialer(
		fmt.Sprintf("http://%s", proxyLn.Addr().String()),
		0,
		nil,
		net.Dialer{},
		nil,
		NewNoopLogger(),
	)
	if err != nil {
		t.Fatalf("newConnectDialer failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(250*time.Millisecond, cancel)

	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", "example.com:443")
	elapsed := time.Since(start)
	if err == nil {
		conn.Close()
		t.Fatalf("expected error from stalled proxy, got nil")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("stalled CONNECT did not abort promptly on ctx cancel (took %v)", elapsed)
	}
}
