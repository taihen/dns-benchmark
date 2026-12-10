package dnsquery

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"

	"github.com/taihen/dns-benchmark/pkg/config"
)

// Function variables for mocking in tests.
var (
	performUDPQueryFunc = performUDPQuery
	performTCPQueryFunc = performTCPQuery
	performDoTQueryFunc = performDoTQuery
	performDoHQueryFunc = performDoHQuery
	performDoQQueryFunc = performDoQQuery
)

const dohUserAgent = "dns-benchmark/1.0 (+https://github.com/taihen/dns-benchmark)"

// QueryResult holds the result of a single DNS query.
type QueryResult struct {
	Latency  time.Duration
	Response *dns.Msg
	Error    error
}

// QueryOutcome classifies the outcome of a DNS query attempt.
type QueryOutcome string

const (
	OutcomeSuccess    QueryOutcome = "success"
	OutcomeDNSFailure QueryOutcome = "dns_failure"
	OutcomeTimeout    QueryOutcome = "timeout"
	OutcomeTransport  QueryOutcome = "transport_error"
	OutcomeMalformed  QueryOutcome = "malformed_response"
)

// DNSExchanger permits local fixtures and alternate DNS clients.
type DNSExchanger interface {
	ExchangeContext(context.Context, *dns.Msg, string) (*dns.Msg, time.Duration, error)
}

func authenticationName(server config.ServerInfo) string {
	if server.TLSServerName != "" {
		return server.TLSServerName
	}
	return server.Hostname
}

func networkForFamily(network, family string) string {
	switch family {
	case "ipv4":
		return network + "4"
	case "ipv6":
		return network + "6"
	}
	return network
}

func newDoHClient(server config.ServerInfo, timeout time.Duration) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// Direct connections make the selected family meaningful even when HTTP_PROXY is set.
	transport.Proxy = nil
	transport.TLSClientConfig = &tls.Config{RootCAs: server.TLSRootCAs, ServerName: authenticationName(server), MinVersion: tls.VersionTLS12}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if server.ConnectAddress != "" {
			address = server.ConnectAddress
		}
		return (&net.Dialer{Timeout: timeout}).DialContext(ctx, networkForFamily("tcp", server.IPFamily), address)
	}
	return &http.Client{Timeout: timeout, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// newDNSQuery builds a DNS query message with EDNS0 DNSSEC opt-in.
func newDNSQuery(domain string, qType uint16) *dns.Msg {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(domain), qType)
	msg.SetEdns0(4096, true) // Opt-in to DNSSEC requests via EDNS0
	return msg
}

func newDNSClient(netName string, timeout time.Duration, tlsConfig *tls.Config) *dns.Client {
	return &dns.Client{
		Net:          netName,
		TLSConfig:    tlsConfig,
		Timeout:      timeout,
		DialTimeout:  timeout,
		ReadTimeout:  timeout,
		WriteTimeout: timeout,
	}
}

// performQueryWithClient exchanges and validates a DNS message using an injectable client.
func performQueryWithClient(ctx context.Context, client DNSExchanger, serverAddr, domain string, qType uint16, timeout time.Duration) QueryResult {
	msg := newDNSQuery(domain, qType)

	startTime := time.Now()
	response, _, err := client.ExchangeContext(ctx, msg, serverAddr)
	latency := time.Since(startTime)

	if err != nil {
		var netErr net.Error
		if (errors.As(err, &netErr) && netErr.Timeout()) || errors.Is(err, context.DeadlineExceeded) {
			return QueryResult{Error: fmt.Errorf("query timed out after %v: %w", timeout, err)}
		}
		return QueryResult{Error: fmt.Errorf("query failed: %w", err)}
	}
	if response == nil {
		return QueryResult{Error: &ResponseValidationError{Reason: "query succeeded but response was nil"}}
	}
	if err := validateResponseMatchesQuery(msg, response); err != nil {
		return QueryResult{Error: fmt.Errorf("invalid dns response: %w", err)}
	}
	return QueryResult{Latency: latency, Response: response, Error: nil}
}

// performUDPQuery performs a DNS query over UDP.
func performUDPQuery(ctx context.Context, serverInfo config.ServerInfo, domain string, qType uint16, timeout time.Duration) QueryResult {
	client := newDNSClient(networkForFamily("udp", serverInfo.IPFamily), timeout, nil)
	return performQueryWithClient(ctx, client, serverInfo.Address, domain, qType, timeout)
}

// performTCPQuery performs a DNS query over TCP.
func performTCPQuery(ctx context.Context, serverInfo config.ServerInfo, domain string, qType uint16, timeout time.Duration) QueryResult {
	client := newDNSClient(networkForFamily("tcp", serverInfo.IPFamily), timeout, nil)
	return performQueryWithClient(ctx, client, serverInfo.Address, domain, qType, timeout)
}

// performDoTQuery performs a DNS query over TLS (DoT).
// It uses the "tcp-tls" network, or "tcp4-tls"/"tcp6-tls" when a family is forced.
func performDoTQuery(ctx context.Context, serverInfo config.ServerInfo, domain string, qType uint16, timeout time.Duration) QueryResult {
	tlsConfig := &tls.Config{
		ServerName: authenticationName(serverInfo),
		RootCAs:    serverInfo.TLSRootCAs,
		MinVersion: tls.VersionTLS12,
	}
	client := newDNSClient(networkForFamily("tcp", serverInfo.IPFamily)+"-tls", timeout, tlsConfig)
	return performQueryWithClient(ctx, client, serverInfo.Address, domain, qType, timeout)
}

// performDoHQuery performs a DNS query over HTTPS (DoH).
// It constructs an HTTP request with the DNS query message and sends it to the DoH server.
// If httpClient is nil, a new client is created for this query.
func performDoHQuery(ctx context.Context, serverInfo config.ServerInfo, domain string, qType uint16, timeout time.Duration, httpClient *http.Client) QueryResult {
	msg := newDNSQuery(domain, qType)

	packedMsg, err := msg.Pack()
	if err != nil {
		return QueryResult{Error: fmt.Errorf("failed to pack DoH message: %w", err)}
	}

	if httpClient == nil {
		httpClient = newDoHClient(serverInfo, timeout)
		defer httpClient.CloseIdleConnections()
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, "POST", serverInfo.Address, bytes.NewReader(packedMsg))
	if err != nil {
		return QueryResult{Error: fmt.Errorf("failed to create DoH request: %w", err)}
	}

	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	req.Header.Set("User-Agent", dohUserAgent)

	startTime := time.Now()
	httpResp, err := httpClient.Do(req)

	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return QueryResult{Error: fmt.Errorf("doh query timed out after %v", timeout)}
		}
		return QueryResult{Error: fmt.Errorf("doh http request failed: %w", err)}
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(httpResp.Body, 4096))
		_ = httpResp.Body.Close()
	}()

	if httpResp.StatusCode != http.StatusOK {
		return QueryResult{Error: fmt.Errorf("doh query failed with status code %d", httpResp.StatusCode)}
	}

	mediaType, _, typeErr := mime.ParseMediaType(httpResp.Header.Get("Content-Type"))
	if typeErr != nil || mediaType != "application/dns-message" {
		return QueryResult{Error: &ResponseValidationError{Reason: "invalid DoH content type"}}
	}
	const maxDoHResponseSize = 65535
	body, err := io.ReadAll(io.LimitReader(httpResp.Body, maxDoHResponseSize+1))
	if len(body) > maxDoHResponseSize {
		return QueryResult{Error: &ResponseValidationError{Reason: "DoH response exceeds 65535 bytes"}}
	}
	if err != nil {
		return QueryResult{Error: fmt.Errorf("failed to read DoH response body: %w", err)}
	}

	response := new(dns.Msg)
	if err = response.Unpack(body); err != nil {
		return QueryResult{Error: fmt.Errorf("failed to unpack DoH response: %w", err)}
	}
	if err := validateResponseMatchesQuery(msg, response); err != nil {
		return QueryResult{Error: fmt.Errorf("invalid DoH response: %w", err)}
	}

	return QueryResult{Latency: time.Since(startTime), Response: response, Error: nil}
}

// performDoQQuery performs a DNS query over QUIC (DoQ).
// It uses connection pooling to reuse QUIC sessions for better performance.
func performDoQQuery(ctx context.Context, serverInfo config.ServerInfo, domain string, qType uint16, timeout time.Duration, pool *quicConnectionPool) QueryResult {
	msg := newDNSQuery(domain, qType)
	msg.Id = 0

	packedMsg, err := msg.Pack()
	if err != nil {
		return QueryResult{Error: fmt.Errorf("failed to pack DoQ message: %w", err)}
	}

	tlsConfig := &tls.Config{
		NextProtos: []string{"doq"}, // ALPN for DoQ
		ServerName: authenticationName(serverInfo),
		RootCAs:    serverInfo.TLSRootCAs,
		MinVersion: tls.VersionTLS13,
	}

	// Hostname resolution for a forced family happens before the query
	// timeout and clock start: it measures the system resolver, not the DoQ
	// endpoint. The first address is pinned for the rest of the run so that
	// every query reuses the same pooled session.
	serverAddress, err := pool.resolveForFamily(ctx, serverInfo, timeout)
	if err != nil {
		return QueryResult{Error: err}
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	startTime := time.Now()
	session, pooled, err := pool.getConnection(ctx, serverAddress, tlsConfig, timeout)
	if err != nil {
		return QueryResult{Error: fmt.Errorf("doq failed to get connection for %s: %w", serverInfo.Address, err)}
	}
	defer func() {
		if pooled {
			pool.returnConnection(session)
			return
		}
		_ = session.CloseWithError(0, "temporary session complete")
	}()

	respBuf, latency, err := exchangeDoQStream(ctx, session, packedMsg, startTime)
	if err != nil {
		return QueryResult{Error: err}
	}

	response := new(dns.Msg)
	if err = response.Unpack(respBuf); err != nil {
		return QueryResult{Error: fmt.Errorf("failed to unpack DoQ response: %w", err)}
	}
	if err := validateResponseMatchesQuery(msg, response); err != nil {
		return QueryResult{Error: fmt.Errorf("invalid DoQ response: %w", err)}
	}

	return QueryResult{Latency: latency, Response: response, Error: nil}
}

func doqStreamErr(ctx context.Context, op string, err error) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("doq query timed out: %w", ctx.Err())
	}
	return fmt.Errorf("doq failed to %s: %w", op, err)
}

// exchangeDoQStream sends a length-prefixed DNS query over a new QUIC stream
// and returns the raw DNS response payload (RFC 9250) and latency measured
// before deferred stream teardown runs.
func exchangeDoQStream(ctx context.Context, session *quic.Conn, packedMsg []byte, startTime time.Time) ([]byte, time.Duration, error) {
	stream, err := session.OpenStreamSync(ctx)
	if err != nil {
		return nil, 0, doqStreamErr(ctx, "open stream", err)
	}
	writeClosed := false
	defer func() {
		if !writeClosed {
			stream.CancelWrite(0)
		}
		stream.CancelRead(0)
	}()
	if deadline, ok := ctx.Deadline(); ok {
		_ = stream.SetDeadline(deadline)
	}
	stopCancel := context.AfterFunc(ctx, func() {
		// Let stream.SetDeadline unblock timeouts with a timeout error; only
		// cancel the stream directly on explicit cancellation.
		if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
			stream.CancelRead(0)
			stream.CancelWrite(0)
		}
	})
	defer stopCancel()

	lenPrefix := []byte{byte(len(packedMsg) >> 8), byte(len(packedMsg))}
	if _, err = stream.Write(append(lenPrefix, packedMsg...)); err != nil {
		return nil, 0, doqStreamErr(ctx, "write query", err)
	}
	if err = stream.Close(); err != nil {
		return nil, 0, doqStreamErr(ctx, "close stream", err)
	}
	writeClosed = true

	// Read response length prefix (RFC 9250 2-octet length field: 0..65535)
	lenBuf := make([]byte, 2)
	if _, err = io.ReadFull(stream, lenBuf); err != nil {
		return nil, 0, doqStreamErr(ctx, "read length prefix", err)
	}
	respLen := int(lenBuf[0])<<8 | int(lenBuf[1])
	if respLen == 0 {
		return nil, 0, &ResponseValidationError{Reason: "doq response length is zero"}
	}

	respBuf := make([]byte, respLen)
	if _, err = io.ReadFull(stream, respBuf); err != nil {
		return nil, 0, doqStreamErr(ctx, "read response body", err)
	}
	return respBuf, time.Since(startTime), nil
}

// ResponseValidationError indicates a DNS response failed structural validation
// (wrong ID, missing Response bit, question mismatch, etc.).
type ResponseValidationError struct {
	Reason string
}

func (e *ResponseValidationError) Error() string {
	return e.Reason
}

func validateResponseMatchesQuery(query *dns.Msg, response *dns.Msg) error {
	if response == nil {
		return &ResponseValidationError{Reason: "dns response was nil"}
	}
	if !response.Response {
		return &ResponseValidationError{Reason: "dns message is not marked as a response"}
	}
	if response.Id != query.Id {
		return &ResponseValidationError{Reason: "dns response ID mismatch"}
	}
	if len(response.Question) != len(query.Question) {
		return &ResponseValidationError{Reason: "dns question count mismatch"}
	}
	for i := range query.Question {
		q, r := query.Question[i], response.Question[i]
		// DNS names are case-insensitive (RFC 1035 / RFC 4343); resolvers may
		// lowercase or apply 0x20 case encoding to the echoed question name.
		if !strings.EqualFold(r.Name, q.Name) || r.Qtype != q.Qtype || r.Qclass != q.Qclass {
			return &ResponseValidationError{Reason: "dns question mismatch"}
		}
	}
	return nil
}

func isTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "timeout") || strings.Contains(msg, "timed out")
}

func isMalformedResponseError(err error) bool {
	if err == nil {
		return false
	}
	var valErr *ResponseValidationError
	if errors.As(err, &valErr) {
		return true
	}
	// External library (miekg/dns) unpack errors are also malformed responses.
	return strings.Contains(strings.ToLower(err.Error()), "unpack")
}

func classifyQueryResult(result QueryResult) QueryOutcome {
	if result.Error != nil {
		if isTimeoutError(result.Error) {
			return OutcomeTimeout
		}
		if isMalformedResponseError(result.Error) {
			return OutcomeMalformed
		}
		return OutcomeTransport
	}
	if result.Response == nil {
		return OutcomeMalformed
	}
	if result.Response.Rcode != dns.RcodeSuccess {
		return OutcomeDNSFailure
	}
	return OutcomeSuccess
}
