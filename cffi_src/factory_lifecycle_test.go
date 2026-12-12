package tls_client_cffi_src

import (
	"bytes"
	"encoding/base64"
	"io"
	"testing"
	"time"

	http "github.com/bogdanfinn/fhttp"
)

func strPtr(s string) *string { return &s }

func TestPoisonedSessionDoesNotStoreNilOrPanic(t *testing.T) {
	sid := "test-poison-nil-session"
	defer RemoveSession(sid)

	badProxy := "://not-a-valid-proxy-url"
	_, _, _, release, err := AcquireClient(RequestInput{
		SessionId:           strPtr(sid),
		TLSClientIdentifier: "chrome_158",
		ProxyUrl:            &badProxy,
	})
	if err == nil {
		if release != nil {
			release()
		}
		t.Fatalf("expected error for invalid proxy URL, got nil")
	}
	if release != nil {
		t.Fatalf("expected nil release func on error")
	}

	// Must not panic when RemoveSession or GetClient is called on failed sessionId.
	RemoveSession(sid)
	if c, gerr := GetClient(sid); gerr == nil || c != nil {
		t.Fatalf("expected no client for failed sessionId, got client=%v err=%v", c, gerr)
	}
}

func TestRemoveSessionDefersCloseWhileInFlight(t *testing.T) {
	sid := "test-refcount-session"
	defer RemoveSession(sid)

	dialT := 3 * time.Second
	tlsT := 4 * time.Second
	client, gotSid, withSession, release, err := AcquireClient(RequestInput{
		SessionId:           strPtr(sid),
		TLSClientIdentifier: "chrome_158",
		TransportOptions: &TransportOptions{
			DialTimeout:         &dialT,
			TLSHandshakeTimeout: &tlsT,
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if client == nil || gotSid != sid || !withSession || release == nil {
		t.Fatalf("unexpected return values: client=%v sid=%q withSession=%v hasRelease=%t", client, gotSid, withSession, release != nil)
	}

	// Remove while in-flight: must not panic and must remove from map.
	RemoveSession(sid)
	if _, gerr := GetClient(sid); gerr == nil {
		t.Fatalf("expected session to be removed from map immediately")
	}

	// Releasing the last in-flight request triggers deferred CloseIdleConnections cleanly.
	release()
}

func TestBuildResponseBase64Encoding(t *testing.T) {
	payload := []byte(`{"ok":true,"price":2.5}`)
	resp := &http.Response{
		StatusCode:   200,
		Proto:        "HTTP/1.1",
		Header:       http.Header{"Content-Type": []string{"application/json"}},
		Body:         io.NopCloser(bytes.NewReader(payload)),
		Uncompressed: true,
	}
	out, err := BuildResponse("s1", true, resp, nil, RequestInput{IsByteResponse: true})
	if err != nil {
		t.Fatalf("unexpected BuildResponse error: %v", err)
	}
	wantPrefix := "data:text/plain; charset=utf-8;base64,"
	wantFull := wantPrefix + base64.StdEncoding.EncodeToString(payload)
	if out.Body != wantFull {
		t.Fatalf("unexpected base64 body: got %q want %q", out.Body, wantFull)
	}
}
