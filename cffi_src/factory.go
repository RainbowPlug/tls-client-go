// tls_client_cffi_src provides and manages a CFFI (C Foreign Function Interface) which allows code in other languages to interact with the module.
package tls_client_cffi_src

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"

	"github.com/bogdanfinn/tls-client/profiles"
	"golang.org/x/net/html/charset"

	http "github.com/bogdanfinn/fhttp"
	"github.com/bogdanfinn/fhttp/cookiejar"
	"github.com/bogdanfinn/fhttp/http2"
	tls_client "github.com/bogdanfinn/tls-client"
	tls "github.com/bogdanfinn/utls"
	"github.com/google/uuid"
)

type sessionEntry struct {
	client   tls_client.HttpClient
	inFlight int
	closing  bool
}

var clientsLock = sync.Mutex{}

// clients contains all registered clients, mapped by their individual IDs
var clients = make(map[string]*sessionEntry)

// RemoveSession deletes the client with the given sessionId from the client session storage.
//
// If requests are currently in flight on this session, CloseIdleConnections is
// deferred until the last in-flight request calls ReleaseClient, avoiding a
// race between destroySession and an active execute_request.
func RemoveSession(sessionId string) {
	clientsLock.Lock()
	entry, ok := clients[sessionId]
	delete(clients, sessionId)
	var toClose tls_client.HttpClient
	if ok && entry != nil {
		entry.closing = true
		if entry.inFlight == 0 {
			toClose = entry.client
		}
	}
	clientsLock.Unlock()

	if toClose != nil {
		toClose.CloseIdleConnections()
	}
}

// ReleaseSession decrements the in-flight counter for a session entry acquired
// by AcquireClient and closes its idle connections if RemoveSession ran while
// the request was in flight.
func ReleaseSession(entry *sessionEntry) {
	if entry == nil {
		return
	}
	clientsLock.Lock()
	entry.inFlight--
	var toClose tls_client.HttpClient
	if entry.closing && entry.inFlight <= 0 {
		toClose = entry.client
	}
	clientsLock.Unlock()

	if toClose != nil {
		toClose.CloseIdleConnections()
	}
}

// ClearSessionCache empties the client session storage. Like RemoveSession, it
// closes idle clients after clientsLock is released and defers closing any
// session with in-flight requests.
func ClearSessionCache() {
	clientsLock.Lock()
	old := clients
	clients = make(map[string]*sessionEntry)
	var toClose []tls_client.HttpClient
	for _, entry := range old {
		if entry == nil {
			continue
		}
		entry.closing = true
		if entry.inFlight == 0 && entry.client != nil {
			toClose = append(toClose, entry.client)
		}
	}
	clientsLock.Unlock()

	for _, client := range toClose {
		client.CloseIdleConnections()
	}
}

// GetClient returns the client with the given sessionId from the client session storage.
// If there is no client with the given sessionId, it returns an error.
func GetClient(sessionId string) (tls_client.HttpClient, error) {
	clientsLock.Lock()
	defer clientsLock.Unlock()

	entry, ok := clients[sessionId]

	if !ok || entry == nil || entry.client == nil {
		return nil, fmt.Errorf("no client found for sessionId: %s", sessionId)
	}

	return entry.client, nil
}

// AcquireClient creates or fetches the client for requestInput and increments
// its in-flight refcount when withSession is true. Callers MUST invoke the
// returned release function (safe to call even if nil).
func AcquireClient(requestInput RequestInput) (client tls_client.HttpClient, sessionID string, withSession bool, release func(), clientErr *TLSClientError) {
	useSession := true
	sessionId := requestInput.SessionId

	newSessionId := uuid.New().String()
	if sessionId != nil && *sessionId != "" {
		newSessionId = *sessionId
	} else {
		useSession = false
	}

	if requestInput.TLSClientIdentifier != "" && requestInput.CustomTlsClient != nil {
		clientErr := NewTLSClientError(fmt.Errorf("cannot build client out of client identifier and custom tls client information. Please provide only one of them"))

		return nil, newSessionId, useSession, nil, clientErr
	}

	if requestInput.TimeoutSeconds != 0 && requestInput.TimeoutMilliseconds != 0 {
		clientErr := NewTLSClientError(fmt.Errorf("cannot build client with both defined timeout in seconds and timeout in milliseconds. Please provide only one of them"))

		return nil, newSessionId, useSession, nil, clientErr
	}

	tlsClient, entry, err := getTlsClient(requestInput, newSessionId, useSession, true)
	if err != nil {
		clientErr := NewTLSClientError(fmt.Errorf("failed to build client out of request input: %w", err))

		return nil, newSessionId, useSession, nil, clientErr
	}

	var rel func()
	if entry != nil {
		rel = func() { ReleaseSession(entry) }
	}
	return tlsClient, newSessionId, useSession, rel, nil
}

// CreateClient creates a new client from a given RequestInput (legacy wrapper).
func CreateClient(requestInput RequestInput) (client tls_client.HttpClient, sessionID string, withSession bool, clientErr *TLSClientError) {
	useSession := true
	sessionId := requestInput.SessionId

	newSessionId := uuid.New().String()
	if sessionId != nil && *sessionId != "" {
		newSessionId = *sessionId
	} else {
		useSession = false
	}

	if requestInput.TLSClientIdentifier != "" && requestInput.CustomTlsClient != nil {
		clientErr := NewTLSClientError(fmt.Errorf("cannot build client out of client identifier and custom tls client information. Please provide only one of them"))

		return nil, newSessionId, useSession, clientErr
	}

	if requestInput.TimeoutSeconds != 0 && requestInput.TimeoutMilliseconds != 0 {
		clientErr := NewTLSClientError(fmt.Errorf("cannot build client with both defined timeout in seconds and timeout in milliseconds. Please provide only one of them"))

		return nil, newSessionId, useSession, clientErr
	}

	tlsClient, _, err := getTlsClient(requestInput, newSessionId, useSession, false)
	if err != nil {
		clientErr := NewTLSClientError(fmt.Errorf("failed to build client out of request input: %w", err))

		return nil, newSessionId, useSession, clientErr
	}

	return tlsClient, newSessionId, useSession, nil
}

// BuildRequest constructs a HTTP request from a given RequestInput.
func BuildRequest(input RequestInput) (*http.Request, *TLSClientError) {
	var tlsReq *http.Request
	var err error

	if input.RequestMethod == "" || input.RequestUrl == "" {
		return nil, NewTLSClientError(fmt.Errorf("no request url or request method provided"))
	}

	if input.RequestBody != nil && *input.RequestBody != "" {
		requestBodyString := []byte(*input.RequestBody)
		if input.IsByteRequest {
			requestBodyString, err = base64.StdEncoding.DecodeString(*input.RequestBody)

			if err != nil {
				return nil, NewTLSClientError(fmt.Errorf("failed to base64 decode request body: %w", err))
			}
		}

		requestBody := bytes.NewBuffer(requestBodyString)
		tlsReq, err = http.NewRequest(input.RequestMethod, input.RequestUrl, requestBody)
	} else {
		tlsReq, err = http.NewRequest(input.RequestMethod, input.RequestUrl, nil)
	}

	if input.RequestHostOverride != nil {
		tlsReq.Host = *input.RequestHostOverride
	}

	if err != nil {
		return nil, NewTLSClientError(fmt.Errorf("failed to create request object: %w", err))
	}

	headers := http.Header{}

	for key, value := range input.Headers {
		headers[key] = []string{value}
	}

	headers[http.HeaderOrderKey] = input.HeaderOrder

	tlsReq.Header = headers

	return tlsReq, nil
}

func readAllBodyWithStreamToFile(respBody io.Reader, input RequestInput) ([]byte, error) {
	var respBodyBytes []byte
	var err error
	bodyLen := 0
	f, err := os.OpenFile(*input.StreamOutputPath, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil {
			fmt.Printf("failed to close file: %v\n", closeErr)
		}
	}()

	blockSize := 1024 // 1 KB
	if input.StreamOutputBlockSize != nil {
		blockSize = *input.StreamOutputBlockSize
	}
	buf := make([]byte, blockSize)
	// Read the response body
	for {
		n, readErr := respBody.Read(buf)
		bodyLen += n
		if input.WithDebug {
			fmt.Printf("Reading at: %d\n", bodyLen)
		}
		if _, err = f.Write(buf[:n]); err != nil {
			if input.WithDebug {
				fmt.Printf("Append stream output error: %+v\n", err)
			}

			return nil, err
		}

		if readErr == io.EOF {

			if input.StreamOutputEOFSymbol != nil {
				f.Write([]byte(*input.StreamOutputEOFSymbol))
			}

			break
		} else if readErr != nil {
			if input.WithDebug {
				fmt.Printf("Reading Response Body error: %+v\n", readErr)
			}
			return nil, readErr
		}
	}

	return respBodyBytes, nil
}

// BuildResponse constructs a client response from a given HTTP response. The client response can then be sent to the interface consumer.
func BuildResponse(sessionId string, withSession bool, resp *http.Response, cookies []*http.Cookie, input RequestInput) (Response, *TLSClientError) {
	defer resp.Body.Close()

	isByteResponse := input.IsByteResponse

	ce := resp.Header.Get("Content-Encoding")
	ct := resp.Header.Get("Content-Type")

	var respBodyBytes []byte
	var bodyReader io.Reader

	if !resp.Uncompressed {
		resp.Body = http.DecompressBodyByType(resp.Body, ce)
	}

	bodyReader = resp.Body

	if !isByteResponse {
		// Try to preview a single byte of the body reader to prevent EOF caused by empty bodies.
		// This is probably the best way of reliably detecting empty response bodies,
		// especially when the content-length response header is not present.
		firstByte := make([]byte, 1)
		n, err := io.ReadFull(resp.Body, firstByte)
		if err != nil && !errors.Is(err, io.EOF) {
			return Response{}, NewTLSClientError(err)
		}

		if n == 0 {
			respBodyBytes = nil
		} else {
			bodyReader = io.MultiReader(bytes.NewReader(firstByte[:n]), resp.Body)
			// Automatically detect the charset for non-byte responses
			bodyReader, err = charset.NewReader(bodyReader, ct)
			if err != nil {
				return Response{}, NewTLSClientError(err)
			}

			if input.StreamOutputPath != nil {
				respBodyBytes, err = readAllBodyWithStreamToFile(bodyReader, input)
			} else {
				respBodyBytes, err = io.ReadAll(bodyReader)
			}
			if err != nil {
				return Response{}, NewTLSClientError(err)
			}
		}
	} else {
		var err error
		if input.StreamOutputPath != nil {
			respBodyBytes, err = readAllBodyWithStreamToFile(bodyReader, input)
		} else {
			respBodyBytes, err = io.ReadAll(bodyReader)
		}

		if err != nil {
			return Response{}, NewTLSClientError(err)
		}
	}

	var finalResponse string

	if isByteResponse {
		mimeType := http.DetectContentType(respBodyBytes)
		prefixLen := len("data:") + len(mimeType) + len(";base64,")
		encLen := base64.StdEncoding.EncodedLen(len(respBodyBytes))
		buf := make([]byte, prefixLen+encLen)
		n := copy(buf, "data:")
		n += copy(buf[n:], mimeType)
		n += copy(buf[n:], ";base64,")
		base64.StdEncoding.Encode(buf[n:], respBodyBytes)
		finalResponse = string(buf)
	} else {
		finalResponse = string(respBodyBytes)
	}

	response := Response{
		Id:           uuid.New().String(),
		Status:       resp.StatusCode,
		UsedProtocol: resp.Proto,
		Body:         finalResponse,
		Headers:      resp.Header,
		Target:       "",
		Cookies:      cookiesToMap(cookies),
	}

	if resp.Request != nil && resp.Request.URL != nil {
		response.Target = resp.Request.URL.String()
	}

	if withSession {
		response.SessionId = sessionId
	}

	return response, nil
}

func getTlsClient(requestInput RequestInput, sessionId string, withSession bool, trackInFlight bool) (tls_client.HttpClient, *sessionEntry, error) {
	clientsLock.Lock()
	defer clientsLock.Unlock()

	tlsClientIdentifier := requestInput.TLSClientIdentifier
	proxyUrl := requestInput.ProxyUrl

	entry, ok := clients[sessionId]

	if ok && withSession && entry != nil && entry.client != nil {
		modifiedClient, changed, err := handleModification(entry.client, proxyUrl, requestInput.FollowRedirects, requestInput.IsRotatingProxy)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to modify existing client: %w", err)
		}

		if changed {
			entry.client = modifiedClient
		}
		if trackInFlight {
			entry.inFlight++
		}

		return modifiedClient, entry, nil
	}

	clientProfile := profiles.DefaultClientProfile

	if requestInput.CustomTlsClient != nil {
		clientHelloId, h2Settings, h2SettingsOrder, pseudoHeaderOrder, connectionFlow, priorityFrames, headerPriority, streamId, allowHttp, h3Settings, h3SettingsOrder, h3PriorityParam, h3PseudoHeaderOrder, http3SendGreaseFrames, err := getCustomTlsClientProfile(requestInput.CustomTlsClient)
		if err != nil {
			return nil, nil, fmt.Errorf("can not build http client out of custom tls client information: %w", err)
		}

		clientProfile = profiles.NewClientProfile(clientHelloId, h2Settings, h2SettingsOrder, pseudoHeaderOrder, connectionFlow, priorityFrames, headerPriority, streamId, allowHttp, h3Settings, h3SettingsOrder, h3PriorityParam, h3PseudoHeaderOrder, http3SendGreaseFrames)
	}

	if tlsClientIdentifier != "" {
		clientProfile = getTlsClientProfile(tlsClientIdentifier)
	}

	// Per-request timeout is enforced via context.WithTimeout in cffi_dist/main.go
	// so a single session can vary timeouts across requests (e.g. fast 5s scrape
	// vs 15s bet confirm) instead of latching the first request's timeout forever.
	options := []tls_client.HttpClientOption{
		tls_client.WithTimeoutSeconds(0),
		tls_client.WithClientProfile(clientProfile),
	}

	if requestInput.WithRandomTLSExtensionOrder {
		options = append(options, tls_client.WithRandomTLSExtensionOrder())
	}

	if requestInput.ForceHttp1 {
		options = append(options, tls_client.WithForceHttp1())
	}

	if requestInput.DisableHttp3 {
		options = append(options, tls_client.WithDisableHttp3())
	}

	if requestInput.DisableSessionTickets {
		options = append(options, tls_client.WithDisableSessionTickets())
	}

	if requestInput.WithProtocolRacing {
		options = append(options, tls_client.WithProtocolRacing())
	}

	if requestInput.DisableIPV6 {
		options = append(options, tls_client.WithDisableIPV6())
	}

	if requestInput.DisableIPV4 {
		options = append(options, tls_client.WithDisableIPV4())
	}

	if requestInput.TransportOptions != nil {
		transportOptions := &tls_client.TransportOptions{
			DisableKeepAlives:      requestInput.TransportOptions.DisableKeepAlives,
			DisableCompression:     requestInput.TransportOptions.DisableCompression,
			MaxIdleConns:           requestInput.TransportOptions.MaxIdleConns,
			MaxIdleConnsPerHost:    requestInput.TransportOptions.MaxIdleConnsPerHost,
			MaxConnsPerHost:        requestInput.TransportOptions.MaxConnsPerHost,
			MaxResponseHeaderBytes: requestInput.TransportOptions.MaxResponseHeaderBytes,
			WriteBufferSize:        requestInput.TransportOptions.WriteBufferSize,
			ReadBufferSize:         requestInput.TransportOptions.ReadBufferSize,
			IdleConnTimeout:        requestInput.TransportOptions.IdleConnTimeout,
			DialTimeout:            requestInput.TransportOptions.DialTimeout,
			TLSHandshakeTimeout:    requestInput.TransportOptions.TLSHandshakeTimeout,
			// RootCAs:                requestInput.TransportOptions.RootCAs,
		}

		options = append(options, tls_client.WithTransportOptions(transportOptions))
	}

	if requestInput.LocalAddress != nil {
		localAddr, err := net.ResolveTCPAddr("", *requestInput.LocalAddress)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to resolve tcp address from local %s address: %w", *requestInput.LocalAddress, err)
		}

		options = append(options, tls_client.WithLocalAddr(*localAddr))
	}

	if requestInput.CatchPanics {
		options = append(options, tls_client.WithCatchPanics())
	}

	if len(requestInput.CertificatePinningHosts) > 0 {
		options = append(options, tls_client.WithCertificatePinning(requestInput.CertificatePinningHosts, nil))
	}

	if requestInput.WithDebug {
		options = append(options, tls_client.WithDebug())
	}

	if !requestInput.WithoutCookieJar {
		var jarOptions []tls_client.CookieJarOption
		if requestInput.WithDebug {
			jarOptions = append(jarOptions, tls_client.WithDebugLogger())
		}

		jar, _ := cookiejar.New(nil)
		if requestInput.WithCustomCookieJar {
			jar := tls_client.NewCookieJar(jarOptions...)
			options = append(options, tls_client.WithCookieJar(jar))
		} else {
			options = append(options, tls_client.WithCookieJar(jar))
		}
	}

	if !requestInput.FollowRedirects {
		options = append(options, tls_client.WithNotFollowRedirects())
	}

	if requestInput.InsecureSkipVerify {
		options = append(options, tls_client.WithInsecureSkipVerify())
	}

	if requestInput.DefaultHeaders != nil && len(requestInput.DefaultHeaders) != 0 {
		options = append(options, tls_client.WithDefaultHeaders(requestInput.DefaultHeaders))
	}

	if requestInput.ConnectHeaders != nil && len(requestInput.ConnectHeaders) != 0 {
		options = append(options, tls_client.WithConnectHeaders(requestInput.ConnectHeaders))
	}

	if requestInput.ServerNameOverwrite != nil && *requestInput.ServerNameOverwrite != "" {
		options = append(options, tls_client.WithServerNameOverwrite(*requestInput.ServerNameOverwrite))
	}

	proxy := proxyUrl

	if proxy != nil && *proxy != "" {
		options = append(options, tls_client.WithProxyUrl(*proxy))
	}

	tlsClient, err := tls_client.NewHttpClient(tls_client.NewNoopLogger(), options...)
	if err != nil || tlsClient == nil {
		// Never store a nil client in clients[] (prevents RemoveSession nil-deref panics).
		return nil, nil, err
	}

	var newEntry *sessionEntry
	if withSession {
		newEntry = &sessionEntry{client: tlsClient}
		if trackInFlight {
			newEntry.inFlight = 1
		}
		clients[sessionId] = newEntry
	}

	return tlsClient, newEntry, nil
}

func getCustomTlsClientProfile(customClientDefinition *CustomTlsClient) (tls.ClientHelloID, map[http2.SettingID]uint32, []http2.SettingID, []string, uint32, []http2.Priority, *http2.PriorityParam, uint32, bool, map[uint64]uint64, []uint64, uint32, []string, bool, error) {
	specFactory, err := tls_client.GetSpecFactoryFromJa3String(customClientDefinition.Ja3String, customClientDefinition.SupportedSignatureAlgorithms, customClientDefinition.SupportedDelegatedCredentialsAlgorithms, customClientDefinition.SupportedVersions, customClientDefinition.KeyShareCurves, customClientDefinition.ALPNProtocols, customClientDefinition.ALPSProtocols, customClientDefinition.ECHCandidateCipherSuites.Translate(), customClientDefinition.ECHCandidatePayloads, customClientDefinition.CertCompressionAlgos, customClientDefinition.RecordSizeLimit, customClientDefinition.TrustAnchorsPayload)
	if err != nil {
		return tls.ClientHelloID{}, nil, nil, nil, 0, nil, nil, 0, false, nil, nil, 0, nil, false, err
	}

	resolvedH2Settings := make(map[http2.SettingID]uint32)
	for key, value := range customClientDefinition.H2Settings {
		resolvedKey, ok := tls_client.H2SettingsMap[key]
		if !ok {
			continue
		}

		resolvedH2Settings[resolvedKey] = value
	}

	var resolvedH2SettingsOrder []http2.SettingID
	for _, order := range customClientDefinition.H2SettingsOrder {
		resolvedKey, ok := tls_client.H2SettingsMap[order]
		if !ok {
			continue
		}

		resolvedH2SettingsOrder = append(resolvedH2SettingsOrder, resolvedKey)
	}

	pseudoHeaderOrder := customClientDefinition.PseudoHeaderOrder
	connectionFlow := customClientDefinition.ConnectionFlow

	var priorityFrames []http2.Priority
	for _, priority := range customClientDefinition.PriorityFrames {
		priorityFrames = append(priorityFrames, http2.Priority{
			StreamID: priority.StreamID,
			PriorityParam: http2.PriorityParam{
				StreamDep: priority.PriorityParam.StreamDep,
				Exclusive: priority.PriorityParam.Exclusive,
				Weight:    priority.PriorityParam.Weight,
			},
		})
	}

	var headerPriority *http2.PriorityParam

	if customClientDefinition.HeaderPriority != nil {
		headerPriority = &http2.PriorityParam{
			StreamDep: customClientDefinition.HeaderPriority.StreamDep,
			Exclusive: customClientDefinition.HeaderPriority.Exclusive,
			Weight:    customClientDefinition.HeaderPriority.Weight,
		}
	}

	clientHelloId := tls.ClientHelloID{
		Client:      "Custom",
		Version:     "1",
		Seed:        nil,
		SpecFactory: specFactory,
	}

	// Process HTTP/3 settings
	resolvedH3Settings := make(map[uint64]uint64)
	for key, value := range customClientDefinition.H3Settings {
		resolvedKey, ok := tls_client.H3SettingsMap[key]
		if !ok {
			continue
		}

		resolvedH3Settings[resolvedKey] = value
	}

	var resolvedH3SettingsOrder []uint64
	for _, order := range customClientDefinition.H3SettingsOrder {
		resolvedKey, ok := tls_client.H3SettingsMap[order]
		if !ok {
			continue
		}

		resolvedH3SettingsOrder = append(resolvedH3SettingsOrder, resolvedKey)
	}

	h3PseudoHeaderOrder := customClientDefinition.H3PseudoHeaderOrder
	h3PriorityParam := customClientDefinition.H3PriorityParam
	http3SendGreaseFrames := customClientDefinition.H3SendGreaseFrames

	return clientHelloId, resolvedH2Settings, resolvedH2SettingsOrder, pseudoHeaderOrder, connectionFlow, priorityFrames, headerPriority, customClientDefinition.StreamId, customClientDefinition.AllowHttp, resolvedH3Settings, resolvedH3SettingsOrder, h3PriorityParam, h3PseudoHeaderOrder, http3SendGreaseFrames, nil
}

func getTlsClientProfile(tlsClientIdentifier string) profiles.ClientProfile {
	tlsClientProfile, ok := profiles.MappedTLSClients[tlsClientIdentifier]

	if !ok {
		return profiles.DefaultClientProfile
	}

	return tlsClientProfile
}

func handleModification(client tls_client.HttpClient, proxyUrl *string, followRedirects bool, isRotatingProxy bool) (tls_client.HttpClient, bool, error) {
	changed := false

	if client == nil {
		return client, false, fmt.Errorf("no tls client for modification check")
	}

	if proxyUrl != nil {
		if client.GetProxy() != *proxyUrl || isRotatingProxy {
			err := client.SetProxy(*proxyUrl)
			if err != nil {
				return nil, false, fmt.Errorf("failed to change proxy url of client: %w", err)
			}

			changed = true
		}
	}

	if client.GetFollowRedirect() != followRedirects {
		client.SetFollowRedirect(followRedirects)
		changed = true
	}

	return client, changed, nil
}

func cookiesToMap(cookies []*http.Cookie) map[string]string {
	ret := make(map[string]string, 0)

	for _, c := range cookies {
		ret[c.Name] = c.Value
	}

	return ret
}
