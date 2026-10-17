package tests

import (
	"crypto/tls"
	"fmt"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/bogdanfinn/fhttp/http2"
	tls_client "github.com/bogdanfinn/tls-client"
	"github.com/bogdanfinn/tls-client/profiles"
	"github.com/stretchr/testify/assert"
)

// TestClient_HTTP2RedialTimeoutKeepsTheDialError covers an HTTP/2 redial whose
// TCP connect to the proxy is still pending when the redial bound expires.
//
// The error must still carry the dial's own text. Callers read "dial tcp" or
// "proxyconnect" in it as proof that a request never left the machine; with
// only the bound's message, a bet that was never sent reads as possibly placed.
func TestClient_HTTP2RedialTimeoutKeepsTheDialError(t *testing.T) {
	cert := selfSignedCert(t)
	origin, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{http2.NextProtoTLS},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()

	go serveChangingProtocol(origin)

	proxyListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyListener.Close()

	release := make(chan struct{})
	defer close(release)

	// stall 0: the proxy tunnels every connection.
	go serveStallingProxy(proxyListener, origin.Addr().String(), 0, release)

	// Every TCP connect after the first takes longer than the client timeout.
	var dials int64
	dialer := net.Dialer{Control: func(string, string, syscall.RawConn) error {
		if atomic.AddInt64(&dials, 1) > 1 {
			time.Sleep(2 * time.Second)
		}

		return nil
	}}

	client, err := tls_client.NewHttpClient(tls_client.NewNoopLogger(),
		tls_client.WithClientProfile(profiles.Chrome_133),
		tls_client.WithInsecureSkipVerify(),
		tls_client.WithTimeoutSeconds(1),
		tls_client.WithProxyUrl("http://"+proxyListener.Addr().String()),
		tls_client.WithDialer(dialer),
	)
	if err != nil {
		t.Fatal(err)
	}

	endpoint := fmt.Sprintf("https://%s/", origin.Addr().String())
	limit := 5 * time.Second

	resp, err := getWithin(t, client, endpoint, limit)
	if err != nil {
		t.Fatalf("first request: %v", err)
	}
	_ = resp.Body.Close()

	// The next request dials again from inside the HTTP/2 transport.
	client.CloseIdleConnections()

	resp, err = getWithin(t, client, endpoint, limit)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("expected the slow redial to fail")
	}

	assert.Contains(t, err.Error(), "did not finish within")
	assert.Contains(t, err.Error(), "dial tcp")
}
