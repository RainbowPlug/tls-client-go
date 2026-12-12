package tls_client_cffi_src

import (
	"testing"
	"time"

	tls_client "github.com/bogdanfinn/tls-client"
)

// closeWaitsClient stands in for a client whose CloseIdleConnections waits on
// its own locks, as it does behind a dial that is still running.
type closeWaitsClient struct {
	tls_client.HttpClient
	entered chan struct{}
	release chan struct{}
}

func (c *closeWaitsClient) CloseIdleConnections() {
	close(c.entered)
	<-c.release
}

// Closing one session must not hold every other session in the process: each
// request looks its client up under clientsLock.
func TestClosingASessionDoesNotHoldTheOthers(t *testing.T) {
	for name, closeOp := range map[string]func(){
		"RemoveSession":     func() { RemoveSession("closing") },
		"ClearSessionCache": ClearSessionCache,
	} {
		t.Run(name, func(t *testing.T) {
			release := make(chan struct{})
			closing := &closeWaitsClient{entered: make(chan struct{}), release: release}
			other := &closeWaitsClient{entered: make(chan struct{}), release: release}

			clientsLock.Lock()
			clients = map[string]*sessionEntry{
				"closing": {client: closing},
				"other":   {client: other},
			}
			clientsLock.Unlock()
			defer ClearSessionCache()
			defer close(release)

			go closeOp()

			// ClearSessionCache closes both; either one waiting is the case under test.
			select {
			case <-closing.entered:
			case <-other.entered:
			case <-time.After(2 * time.Second):
				t.Fatal("close never started")
			}

			looked := make(chan struct{})
			go func() {
				_, _ = GetClient("other")
				close(looked)
			}()

			select {
			case <-looked:
			case <-time.After(2 * time.Second):
				t.Fatal("a lookup for another session waited on this close")
			}
		})
	}
}
