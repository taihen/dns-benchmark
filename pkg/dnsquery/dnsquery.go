package dnsquery

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/taihen/dns-benchmark/pkg/analysis"
	"github.com/taihen/dns-benchmark/pkg/config"
	"golang.org/x/time/rate"
)

// Function variables for mocking in tests
var (
	performUDPQueryFunc = performUDPQuery
	performTCPQueryFunc = performTCPQuery
	performDoTQueryFunc = performDoTQuery
	performDoHQueryFunc = performDoHQuery
	performDoQQueryFunc = performDoQQuery
)

const (
	dnssecCheckDomain = "dnssec-failed.org."
	// dnssecControlDomain is a long-standing correctly signed zone. Validating
	// resolvers answer it normally, so it separates DNSSEC validation failures
	// from resolvers that return SERVFAIL for everything.
	dnssecControlDomain       = "ietf.org."
	nxdomainCheckDomainPrefix = "nxdomain-test-"
	nxdomainCheckDomainSuffix = ".invalid."

	dotcomCheckPrefix = "dnsbench-dotcom-"
	dotcomCheckSuffix = ".com."
	// uncachedQuerySuffix is the zone for random uncached latency names. Those
	// names reuse nxdomainCheckDomainPrefix as their label prefix, so changing
	// that prefix also changes the latency query names.
	uncachedQuerySuffix = ".net."
	dohUserAgent        = "dns-benchmark/1.0 (+https://github.com/taihen/dns-benchmark)"

	// QUIC connection pool configuration. Live sessions are kept for as long
	// as they are in use, so long runs do not pay a fresh handshake inside
	// timed queries; only closed sessions and those idle for maxIdleTime are
	// removed.
	maxPooledConnections = 10
	maxIdleTime          = 15 * time.Second
	// maxDoQDialTime caps a DoQ dial in addition to the -t handshake idle
	// timeout.
	maxDoQDialTime = 10 * time.Second
)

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

// quicConnection represents a pooled QUIC connection. DoQ sends each query on
// its own stream (RFC 9250, section 4.2), so one session serves concurrent
// queries; streams counts the queries currently using it.
type quicConnection struct {
	session  *quic.Conn
	lastUsed time.Time
	streams  int
}

// quicConnectionPool manages QUIC connections for DoQ queries
type quicConnectionPool struct {
	mu           sync.Mutex
	connections  map[string][]*quicConnection // key: serverAddress|serverName
	dialing      map[string]int               // in-flight dials reserving pool slots
	resolvedMu   sync.Mutex
	resolved     map[string]string // network|host:port -> pinned ip:port
	closed       bool
	cleanup      chan struct{}
	cleanupDone  chan struct{}
	shutdownOnce sync.Once
}

func newQuicConnectionPool() *quicConnectionPool {
	pool := &quicConnectionPool{
		connections: make(map[string][]*quicConnection),
		dialing:     make(map[string]int),
		resolved:    make(map[string]string),
		cleanup:     make(chan struct{}),
		cleanupDone: make(chan struct{}),
	}
	go pool.startCleanup()
	return pool
}

// startCleanup runs the cleanup goroutine that removes stale connections
func (p *quicConnectionPool) startCleanup() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			p.cleanupStaleConnections()
		case <-p.cleanup:
			p.closeAllConnections()
			close(p.cleanupDone)
			return
		}
	}
}

// cleanupStaleConnections removes closed connections and connections that
// have been idle for longer than maxIdleTime. Sessions are not aged out while
// they are still being used, so a long run keeps its warmed sessions.
func (p *quicConnectionPool) cleanupStaleConnections() {
	var toClose []*quic.Conn

	p.mu.Lock()
	now := time.Now()
	for serverAddr, conns := range p.connections {
		var activeConns []*quicConnection

		for _, conn := range conns {
			if sessionClosed(conn.session) {
				continue
			}
			if conn.streams == 0 && now.Sub(conn.lastUsed) > maxIdleTime {
				if conn.session != nil {
					toClose = append(toClose, conn.session)
				}
				continue
			}
			activeConns = append(activeConns, conn)
		}

		if len(activeConns) == 0 {
			delete(p.connections, serverAddr)
		} else {
			p.connections[serverAddr] = activeConns
		}
	}
	p.mu.Unlock()

	for _, session := range toClose {
		_ = session.CloseWithError(0, "cleanup")
	}
}

// sessionClosed reports whether a pooled QUIC session has terminated.
func sessionClosed(session *quic.Conn) bool {
	if session == nil {
		return false
	}
	select {
	case <-session.Context().Done():
		return true
	default:
		return false
	}
}

// getConnection retrieves or creates a QUIC connection for the server.
// A live pooled session is shared by concurrent queries, each on its own
// stream, so the session opened by the warm-up query serves the scored
// queries that follow instead of each concurrent query dialling its own.
// The returned bool indicates whether the session is pooled. The pool lock is
// never held while dialling, so an unreachable endpoint cannot delay queries
// to other endpoints; in-flight dials reserve pool slots to keep the limit.
// handshakeTimeout bounds the QUIC handshake idle time so the user's -t timeout
// applies instead of quic-go's 5s default; the whole dial is additionally
// capped at maxDoQDialTime.
func (p *quicConnectionPool) getConnection(ctx context.Context, serverAddr string, tlsConfig *tls.Config, handshakeTimeout time.Duration) (*quic.Conn, bool, error) {
	key := serverAddr + "|" + tlsConfig.ServerName

	p.mu.Lock()
	for _, conn := range p.connections[key] {
		if conn.session == nil || sessionClosed(conn.session) {
			// Connection is closed; cleanup removes it.
			continue
		}
		conn.streams++
		conn.lastUsed = time.Now()
		p.mu.Unlock()
		return conn.session, true, nil
	}
	// Reserve a pool slot when under the limit; otherwise dial a temporary
	// connection that the caller closes after use.
	pooled := !p.closed && len(p.connections[key])+p.dialing[key] < maxPooledConnections
	if pooled {
		p.dialing[key]++
	}
	p.mu.Unlock()

	dialCtx, cancel := context.WithTimeout(ctx, maxDoQDialTime)
	defer cancel()
	session, err := quic.DialAddrEarly(dialCtx, serverAddr, tlsConfig, &quic.Config{HandshakeIdleTimeout: handshakeTimeout})

	if !pooled {
		if err != nil {
			return nil, false, err
		}
		return session, false, nil
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	p.dialing[key]--
	if p.dialing[key] == 0 {
		delete(p.dialing, key)
	}
	if err != nil {
		return nil, false, err
	}
	if p.closed {
		// The pool shut down during the dial; hand back a temporary session.
		return session, false, nil
	}
	p.connections[key] = append(p.connections[key], &quicConnection{
		session:  session,
		lastUsed: time.Now(),
		streams:  1,
	})
	return session, true, nil
}

// returnConnection releases one query's use of a pooled connection, evicting
// it immediately if the underlying QUIC session has already closed.
func (p *quicConnectionPool) returnConnection(session *quic.Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()

	for key, conns := range p.connections {
		for i, conn := range conns {
			if conn.session == session {
				if conn.streams > 0 {
					conn.streams--
				}
				conn.lastUsed = time.Now()
				if conn.streams == 0 && sessionClosed(conn.session) {
					conns = slices.Delete(conns, i, i+1)
					if len(conns) == 0 {
						delete(p.connections, key)
					} else {
						p.connections[key] = conns
					}
				}
				return
			}
		}
	}
}

// closeAllConnections closes all pooled connections
func (p *quicConnectionPool) closeAllConnections() {
	var toClose []*quic.Conn

	p.mu.Lock()
	for _, conns := range p.connections {
		for _, conn := range conns {
			if conn.session != nil {
				toClose = append(toClose, conn.session)
			}
		}
	}
	p.connections = make(map[string][]*quicConnection)
	p.closed = true
	p.mu.Unlock()

	for _, session := range toClose {
		_ = session.CloseWithError(0, "shutdown")
	}
}

// shutdownPool gracefully shuts down the connection pool
func (p *quicConnectionPool) shutdownPool() {
	p.shutdownOnce.Do(func() {
		close(p.cleanup)
		<-p.cleanupDone
	})
}

// DNSExchanger permits local fixtures and alternate DNS clients.
type DNSExchanger interface {
	ExchangeContext(context.Context, *dns.Msg, string) (*dns.Msg, time.Duration, error)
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

// resolveForFamily returns the address to dial for a DoQ endpoint. Endpoints
// with an IP literal, or without a forced IP family, are dialled as given.
// A hostname with a forced family is resolved once with the system resolver
// and the first address is reused for later queries; failures are not cached.
func (p *quicConnectionPool) resolveForFamily(ctx context.Context, serverInfo config.ServerInfo, timeout time.Duration) (string, error) {
	address := serverInfo.Address
	if serverInfo.IPFamily != "ipv4" && serverInfo.IPFamily != "ipv6" {
		return address, nil
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return "", fmt.Errorf("doq invalid address %s: %w", address, err)
	}
	if net.ParseIP(host) != nil {
		return address, nil
	}
	network := "ip4"
	if serverInfo.IPFamily == "ipv6" {
		network = "ip6"
	}
	key := network + "|" + address

	p.resolvedMu.Lock()
	pinned, ok := p.resolved[key]
	p.resolvedMu.Unlock()
	if ok {
		return pinned, nil
	}

	lookupCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	addresses, err := net.DefaultResolver.LookupIP(lookupCtx, network, host)
	if err != nil {
		return "", fmt.Errorf("doq could not resolve %s for %s: %w", host, serverInfo.IPFamily, err)
	}
	if len(addresses) == 0 {
		return "", fmt.Errorf("doq could not resolve %s: no %s address", host, network)
	}
	pinned = net.JoinHostPort(addresses[0].String(), port)

	p.resolvedMu.Lock()
	if p.resolved == nil {
		p.resolved = make(map[string]string)
	}
	if existing, ok := p.resolved[key]; ok {
		pinned = existing
	} else {
		p.resolved[key] = pinned
	}
	p.resolvedMu.Unlock()
	return pinned, nil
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

// performQuery executes a DNS query with proper dependency injection for HTTP clients.
func (b *Benchmarker) performQuery(ctx context.Context, serverInfo config.ServerInfo, domain string, qType uint16, timeout time.Duration) QueryResult {
	switch serverInfo.Protocol {
	case config.UDP:
		return performUDPQueryFunc(ctx, serverInfo, domain, qType, timeout)
	case config.TCP:
		return performTCPQueryFunc(ctx, serverInfo, domain, qType, timeout)
	case config.DOT:
		return performDoTQueryFunc(ctx, serverInfo, domain, qType, timeout)
	case config.DOH:
		httpClient := b.dohClients[serverInfo.String()]
		return performDoHQueryFunc(ctx, serverInfo, domain, qType, timeout, httpClient)
	case config.DOQ:
		return performDoQQueryFunc(ctx, serverInfo, domain, qType, timeout, b.quicPool)
	default:
		return QueryResult{Error: fmt.Errorf("unsupported protocol: %s", serverInfo.Protocol)}
	}
}

// queryJob represents a single query task.
type queryJob struct {
	serverInfo config.ServerInfo
	domain     string
	qType      uint16
	queryType  analysis.QueryType // For latency jobs
	checkType  string             // For specific checks
}

// queryJobResult holds the result of a queryJob.
type queryJobResult struct {
	serverInfo config.ServerInfo
	result     QueryResult
	queryType  analysis.QueryType // For latency jobs
	checkType  string             // For specific checks
	qType      uint16             // DNS record type that was queried
	skipped    bool               // Job not attempted (or aborted) due to cancellation
}

// Benchmarker manages the benchmarking process.
type Benchmarker struct {
	Config  *config.Config
	Results *analysis.BenchmarkResults
	Limiter *rate.Limiter
	// ProgressWriter, when non-nil, receives an in-place progress line during
	// Run (intended for an interactive stderr). Nil disables progress output.
	ProgressWriter io.Writer
	dohClients     map[string]*http.Client // HTTP clients for DoH servers
	quicPool       *quicConnectionPool
	progress       *progressTracker
	evidence       map[string]*checkEvidence // multi-probe check state per server
}

// checkEvidence accumulates probe results for checks that need more than one
// query. Check results are processed on a single goroutine, in any order.
type checkEvidence struct {
	dnssecBogus   *QueryResult
	dnssecControl *QueryResult
	// rebinding holds the per-record-type probe state; it is combined across
	// all servers in finalizeRebinding.
	rebinding map[uint16]analysis.CheckState
	// accuracy holds the per-record-type accuracy result.
	accuracy map[uint16]*bool
}

func (b *Benchmarker) evidenceFor(serverKey string) *checkEvidence {
	if b.evidence == nil {
		b.evidence = map[string]*checkEvidence{}
	}
	if b.evidence[serverKey] == nil {
		b.evidence[serverKey] = &checkEvidence{}
	}
	return b.evidence[serverKey]
}

// NewBenchmarker creates a new Benchmarker instance.
func NewBenchmarker(cfg *config.Config) *Benchmarker {
	limiter := rate.NewLimiter(rate.Limit(cfg.RateLimit), 1)
	if cfg.RateLimit <= 0 {
		limiter = rate.NewLimiter(rate.Inf, 0)
	}

	dohClients := make(map[string]*http.Client)
	for _, server := range cfg.Servers {
		if server.Protocol == config.DOH {
			dohClients[server.String()] = newDoHClient(server, cfg.Timeout)
		}
	}

	return &Benchmarker{
		Config:     cfg,
		Results:    analysis.NewBenchmarkResults(),
		Limiter:    limiter,
		dohClients: dohClients,
		quicPool:   newQuicConnectionPool(),
	}
}

// Close releases benchmark-scoped resources.
func (b *Benchmarker) Close() {
	if b == nil || b.quicPool == nil {
		return
	}
	b.quicPool.shutdownPool()
	for _, client := range b.dohClients {
		client.CloseIdleConnections()
	}
}

// Run performs the benchmark against the configured servers. Cancelling ctx
// stops the benchmark early; results collected so far remain valid, with the
// unattempted queries recorded as skipped.
func (b *Benchmarker) Run(ctx context.Context) *analysis.BenchmarkResults {
	servers := b.Config.Servers
	b.Results = analysis.NewBenchmarkResults()
	b.evidence = map[string]*checkEvidence{}
	b.Results.Metadata.StartedAt = time.Now().UTC()
	b.Results.Metadata.RequestedQueries = b.Config.NumQueries
	defer func() {
		b.Results.Metadata.Interrupted = ctx.Err() != nil
		for _, r := range b.Results.Results {
			b.Results.Metadata.Skipped += r.Skipped
		}
	}()

	// Initialize Results map
	for _, server := range servers {
		b.Results.Results[server.String()] = &analysis.ServerResult{ServerAddress: server.AddressString(), Protocol: server.Protocol.Label(), Metadata: server.Metadata, Checks: initialCheckStates(b.Config, server)}
	}

	if b.ProgressWriter != nil {
		numCached, numUncached := calculateLatencyQueryCounts(b.Config.NumQueries)
		totalJobs := len(servers)*(numCached+numUncached) + len(b.prepareCheckJobs(servers))
		b.progress = newProgressTracker(b.ProgressWriter, int64(totalJobs))
		defer b.progress.stop()
	}

	// Warm up, then run the latency benchmark
	b.Results.Metadata.WarmupQueries = b.warmUp(ctx, servers)
	b.runLatencyBenchmark(ctx, servers)

	// Run Specific Checks Concurrently
	b.runChecksConcurrently(ctx, servers)

	return b.Results
}

func (b *Benchmarker) effectiveConcurrency() int {
	return max(b.Config.Concurrency, 1)
}

func (b *Benchmarker) effectiveQueryType() uint16 {
	if qType := dns.StringToType[strings.ToUpper(b.Config.QueryType)]; qType != 0 {
		return qType
	}
	return dns.TypeA
}

// runJobs executes a batch of query jobs concurrently with bounded workers and
// passes every completed result to handle on the caller's goroutine.
func (b *Benchmarker) runJobs(ctx context.Context, jobList []queryJob, handle func(queryJobResult)) {
	if len(jobList) == 0 {
		return
	}
	jobs := make(chan queryJob, len(jobList))
	resultsChan := make(chan queryJobResult, len(jobList))
	var wg sync.WaitGroup

	concurrency := min(b.effectiveConcurrency(), len(jobList))
	for range concurrency {
		wg.Go(func() {
			b.queryWorker(ctx, jobs, resultsChan)
		})
	}
	for _, job := range jobList {
		jobs <- job
	}
	close(jobs)

	wg.Wait()
	close(resultsChan)

	for res := range resultsChan {
		handle(res)
	}
}

// warmUp sends one unscored query for the cached domain to every endpoint and
// returns how many were sent. Without it, the first cached sample of each
// endpoint pays for the DoH/DoQ handshake (later samples reuse the connection)
// and may also be the cache miss that fills the resolver cache, so the
// transports with reusable connections would be inflated relative to UDP.
// Warm-up queries go through the rate limiter like every other probe and are
// reported in the run metadata rather than hidden.
func (b *Benchmarker) warmUp(ctx context.Context, servers []config.ServerInfo) int {
	if b.Config.NumQueries < 1 || len(servers) == 0 {
		return 0
	}
	qType := b.effectiveQueryType()
	sem := make(chan struct{}, b.effectiveConcurrency())
	var sent atomic.Int64
	var wg sync.WaitGroup
	for _, server := range servers {
		wg.Add(1)
		go func(s config.ServerInfo) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			if ctx.Err() != nil || b.Limiter.Wait(ctx) != nil {
				return
			}
			sent.Add(1)
			result := b.performQuery(ctx, s, b.Config.Domain, qType, b.Config.Timeout)
			if result.Error != nil && b.Config.Verbose {
				fmt.Fprintf(os.Stderr, "Warm-up query for %s failed (not scored): %v\n", s.String(), result.Error)
			}
		}(server)
	}
	wg.Wait()
	return int(sent.Load())
}

// calculateLatencyQueryCounts determines the number of cached and uncached queries,
// splitting roughly evenly and favoring uncached when totalQueries is odd.
func calculateLatencyQueryCounts(totalQueries int) (numCached, numUncached int) {
	if totalQueries < 1 {
		return 0, 0
	}
	numCached = totalQueries / 2
	numUncached = totalQueries - numCached
	return numCached, numUncached
}

// runLatencyBenchmark handles the cached/uncached latency tests.
func (b *Benchmarker) runLatencyBenchmark(ctx context.Context, servers []config.ServerInfo) {
	numCached, numUncached := calculateLatencyQueryCounts(b.Config.NumQueries)
	totalLatencyJobsPerServer := numCached + numUncached
	totalLatencyJobs := len(servers) * totalLatencyJobsPerServer
	if totalLatencyJobs == 0 {
		return
	}

	qType := b.effectiveQueryType()
	cachedDomain := b.Config.Domain

	for _, server := range servers {
		serverResult := b.Results.Results[server.String()]
		serverResult.TotalQueries = totalLatencyJobsPerServer
		serverResult.CachedLatencies = make([]time.Duration, 0, numCached)
		serverResult.UncachedLatencies = make([]time.Duration, 0, numUncached)
	}

	// Enqueue jobs round-robin across servers so an interrupted run still has
	// samples for every server instead of exhausting the first server's queue.
	//
	// The corpus is a per-run list of name templates shared by every endpoint, so
	// all endpoints get the same workload (identified by CorpusID). Each uncached
	// template is made unique per endpoint by endpointQueryName; otherwise the
	// first endpoint to ask would warm the cache shared by the provider's other
	// endpoints (other transports and families) and their "uncached" samples
	// would really be cache hits.
	corpus := make([]string, totalLatencyJobsPerServer)
	for i := range corpus {
		corpus[i] = cachedDomain
		if i >= numCached {
			corpus[i] = generateUniqueDomain(nxdomainCheckDomainPrefix, "")
		}
	}
	hash := sha256.Sum256([]byte(fmt.Sprintf("%d\n%s", qType, strings.Join(corpus, "\n"))))
	b.Results.Metadata.CorpusID = fmt.Sprintf("sha256:%x", hash)

	jobList := make([]queryJob, 0, totalLatencyJobs)
	for i := 0; i < totalLatencyJobsPerServer; i++ {
		for _, server := range servers {
			if i < numCached {
				jobList = append(jobList, queryJob{serverInfo: server, domain: cachedDomain, qType: qType, queryType: analysis.Cached})
			} else {
				uncachedDomain := endpointQueryName(corpus[i], uncachedQuerySuffix, server)
				jobList = append(jobList, queryJob{serverInfo: server, domain: uncachedDomain, qType: qType, queryType: analysis.Uncached})
			}
		}
	}
	b.runJobs(ctx, jobList, b.processLatencyResult)
}

// processLatencyResult updates the benchmark results based on a single latency query job result.
func (b *Benchmarker) processLatencyResult(res queryJobResult) {
	serverKey := res.serverInfo.String()
	serverResult, ok := b.Results.Results[serverKey]
	if !ok {
		return // Should not happen if initialized correctly
	}

	// Cancellation skips are not the server's fault; track separately.
	if res.skipped {
		serverResult.Skipped++
		return
	}

	policyResponse := false
	if response := res.result.Response; response != nil {
		if opt := response.IsEdns0(); opt != nil {
			for _, option := range opt.Option {
				if ede, ok := option.(*dns.EDNS0_EDE); ok {
					serverResult.ExtendedDNSErrors = append(serverResult.ExtendedDNSErrors, ede.InfoCode)
					if ede.InfoCode >= 15 && ede.InfoCode <= 18 {
						policyResponse = true
					}
				}
			}
		}
	}
	if policyResponse {
		serverResult.PolicyResponses++
	}
	// Record latency for any valid DNS response, regardless of rcode.
	// NXDOMAIN is the expected response for uncached queries to random domains.
	if res.result.Error == nil && res.result.Response != nil {
		if res.result.Response.Truncated {
			// Counted as a failed probe in its own category; Errors equals the sum
			// of the timeout, transport, malformed and truncated counters.
			serverResult.TruncatedResponses++
			serverResult.Errors++
			if b.Config.Verbose {
				fmt.Fprintf(os.Stderr, "Latency query for %s (%s) was truncated; not scored\n", serverKey, res.queryType)
			}
			return
		}
		if isUnexpectedLatencyRcode(res.queryType, res.result.Response.Rcode) {
			serverResult.DNSFailures++
		}
		switch res.queryType {
		case analysis.Cached:
			serverResult.CachedLatencies = append(serverResult.CachedLatencies, res.result.Latency)
		case analysis.Uncached:
			serverResult.UncachedLatencies = append(serverResult.UncachedLatencies, res.result.Latency)
		}
		return
	}

	serverResult.Errors++
	outcome := classifyQueryResult(res.result)
	switch outcome {
	case OutcomeTimeout:
		serverResult.TimeoutErrors++
	case OutcomeMalformed:
		serverResult.MalformedResponses++
	default:
		serverResult.TransportErrors++
	}
	if b.Config.Verbose {
		fmt.Fprintf(os.Stderr, "Latency query error for %s (%s): %v\n", serverKey, res.queryType, res.result.Error)
	}
}

func isUnexpectedLatencyRcode(queryType analysis.QueryType, rcode int) bool {
	switch queryType {
	case analysis.Uncached:
		return rcode != dns.RcodeNameError
	default:
		return rcode != dns.RcodeSuccess
	}
}

// prepareCheckJobs creates a list of query jobs for the enabled checks.
func (b *Benchmarker) prepareCheckJobs(servers []config.ServerInfo) []queryJob {
	var checkJobsList []queryJob
	dotcomTemplate := generateUniqueDomain(dotcomCheckPrefix, "")
	nxDomain := generateUniqueDomain(nxdomainCheckDomainPrefix, nxdomainCheckDomainSuffix)
	for _, server := range servers {
		if b.Config.CheckDNSSEC {
			checkJobsList = append(checkJobsList,
				queryJob{serverInfo: server, domain: dnssecCheckDomain, qType: dns.TypeA, checkType: "dnssec"},
				queryJob{serverInfo: server, domain: dnssecControlDomain, qType: dns.TypeA, checkType: "dnssec-control"})
		}
		if b.Config.CheckNXDOMAIN {
			for _, name := range []string{nxDomain, "second." + nxDomain} {
				checkJobsList = append(checkJobsList, queryJob{serverInfo: server, domain: name, qType: dns.TypeA, checkType: "nxdomain"})
			}
		}
		if b.Config.CheckRebinding && b.Config.RebindingDomain != "" {
			for _, qType := range rebindingProbeTypes {
				checkJobsList = append(checkJobsList, queryJob{serverInfo: server, domain: b.Config.RebindingDomain, qType: qType, checkType: "rebinding"})
			}
		}
		if b.Config.CheckFiltering {
			for _, domain := range server.FilteringProbeDomains {
				checkJobsList = append(checkJobsList, queryJob{serverInfo: server, domain: domain, qType: dns.TypeA, checkType: "filtering"})
			}
		}
		if b.Config.AccuracyCheckFile != "" {
			for _, qType := range accuracyQueryTypes(b.Config.AccuracyCheckIP) {
				checkJobsList = append(checkJobsList, queryJob{serverInfo: server, domain: b.Config.AccuracyCheckDomain, qType: qType, checkType: "accuracy"})
			}
		}
		if b.Config.CheckDotcom {
			checkJobsList = append(checkJobsList, queryJob{serverInfo: server, domain: endpointQueryName(dotcomTemplate, dotcomCheckSuffix, server), qType: dns.TypeA, checkType: "dotcom"})
		}
	}
	return checkJobsList
}

// runChecksConcurrently runs DNSSEC, NXDOMAIN, Rebinding, Accuracy, Filtering and Dotcom checks.
func (b *Benchmarker) runChecksConcurrently(ctx context.Context, servers []config.ServerInfo) {
	checkJobsList := b.prepareCheckJobs(servers)
	if len(checkJobsList) == 0 {
		return // No checks enabled
	}
	b.runJobs(ctx, checkJobsList, b.processCheckResult)
	b.finalizeRebinding(servers)
}

// processCheckResult updates the benchmark results based on a single check job result.
func (b *Benchmarker) processCheckResult(res queryJobResult) {
	serverKey := res.serverInfo.String()
	serverResult, ok := b.Results.Results[serverKey]
	if !ok {
		return // Should not happen
	}

	// Skipped checks stay in their inconclusive (nil) state. A skipped .com
	// probe is recorded so that it does not make the server unrankable.
	if res.skipped {
		if res.checkType == "dotcom" {
			serverResult.DotcomSkipped = true
		}
		return
	}

	if res.result.Error != nil && b.Config.Verbose {
		fmt.Fprintf(os.Stderr, "%s check error for %s: %v\n", strings.ToUpper(res.checkType), serverKey, res.result.Error)
	}

	if serverResult.Checks == nil {
		serverResult.Checks = initialCheckStates(b.Config, res.serverInfo)
	}

	switch res.checkType {
	case "dnssec", "dnssec-control":
		b.recordDNSSECResult(serverKey, serverResult, res)
	case "nxdomain":
		b.recordNXDOMAINResult(serverResult, res)
	case "rebinding":
		b.recordRebindingResult(serverKey, res)
	case "filtering":
		b.recordFilteringResult(serverResult, res)
	case "accuracy":
		b.recordAccuracyResult(serverKey, serverResult, res)
	case "dotcom":
		b.recordDotcomResult(serverResult, res)
	}
}

func (b *Benchmarker) recordDNSSECResult(serverKey string, serverResult *analysis.ServerResult, res queryJobResult) {
	evidence := b.evidenceFor(serverKey)
	result := res.result
	if res.checkType == "dnssec" {
		evidence.dnssecBogus = &result
	} else {
		evidence.dnssecControl = &result
	}
	serverResult.SupportsDNSSEC = combineDNSSECEvidence(evidence.dnssecBogus, evidence.dnssecControl)
	serverResult.Checks["dnssec"] = analysis.StateFromBool(serverResult.SupportsDNSSEC, false)
}

func (b *Benchmarker) recordNXDOMAINResult(serverResult *analysis.ServerResult, res queryJobResult) {
	value := checkNXDOMAINHijack(res.result)
	serverResult.NXDOMAINProbes++
	if value == nil {
		serverResult.NXDOMAINInconclusive = true
	}
	if value != nil && *value {
		serverResult.HijacksNXDOMAIN = boolPtr(true)
	} else if serverResult.HijacksNXDOMAIN == nil || !*serverResult.HijacksNXDOMAIN {
		if serverResult.NXDOMAINProbes >= 2 && !serverResult.NXDOMAINInconclusive {
			serverResult.HijacksNXDOMAIN = boolPtr(false)
		}
	}
	serverResult.Checks["nxdomain"] = analysis.StateFromBool(serverResult.HijacksNXDOMAIN, true)
}

// recordRebindingResult stores a single rebinding probe; probes are combined
// across servers in finalizeRebinding.
func (b *Benchmarker) recordRebindingResult(serverKey string, res queryJobResult) {
	evidence := b.evidenceFor(serverKey)
	if evidence.rebinding == nil {
		evidence.rebinding = map[uint16]analysis.CheckState{}
	}
	evidence.rebinding[res.qType] = analysis.StateFromBool(checkRebindingProtection(res.result), false)
}

func (b *Benchmarker) recordFilteringResult(serverResult *analysis.ServerResult, res queryJobResult) {
	state := analysis.Inconclusive
	if conclusiveResponse(res.result) && res.result.Response.Rcode == dns.RcodeSuccess && len(res.result.Response.Answer) > 0 {
		state = analysis.Fail
		for _, rr := range res.result.Response.Answer {
			if a, ok := rr.(*dns.A); ok && a.A.IsUnspecified() {
				state = analysis.Pass
			}
		}
	}
	serverResult.FilteringProbes++ //nolint:staticcheck // keep deprecated v1 compatibility field populated
	serverResult.FilteringStates = append(serverResult.FilteringStates, state)
	serverResult.Checks["filtering"] = combineProbeStates(serverResult.FilteringStates, len(res.serverInfo.FilteringProbeDomains))
}

func (b *Benchmarker) recordAccuracyResult(serverKey string, serverResult *analysis.ServerResult, res queryJobResult) {
	evidence := b.evidenceFor(serverKey)
	if evidence.accuracy == nil {
		evidence.accuracy = map[uint16]*bool{}
	}
	evidence.accuracy[res.qType] = checkResponseAccuracy(res.result, b.Config.AccuracyCheckIP)
	serverResult.IsAccurate = combineAccuracyEvidence(evidence.accuracy)
	serverResult.Checks["accuracy"] = analysis.StateFromBool(serverResult.IsAccurate, false)
}

func (b *Benchmarker) recordDotcomResult(serverResult *analysis.ServerResult, res queryJobResult) {
	// The probe name does not exist, so NXDOMAIN is the only correct answer.
	// A fast SERVFAIL or REFUSED is a failure, not a latency sample. Errors
	// and truncation stay inconclusive. Either way the server's score is
	// +Inf (see analysis.computeScore) and it is not recommended (see
	// output.findBestServer), so a failed probe cannot improve its standing
	// by dropping out of the score. Only a probe that was never sent
	// (skipped in processCheckResult) is left out of the score.
	if !conclusiveResponse(res.result) {
		return
	}
	if res.result.Response.Rcode == dns.RcodeNameError {
		latency := res.result.Latency
		serverResult.DotcomLatency = &latency
		serverResult.Checks["dotcom"] = analysis.Pass
	} else {
		serverResult.Checks["dotcom"] = analysis.Fail
	}
}

// queryWorker executes query jobs (used for both latency and checks).
// After ctx is cancelled, remaining jobs are drained and reported as skipped
// so partial results stay valid.
func (b *Benchmarker) queryWorker(ctx context.Context, jobs <-chan queryJob, results chan<- queryJobResult) {
	for job := range jobs {
		results <- b.executeJob(ctx, job)
		b.progress.increment()
	}
}

// executeJob runs a single query job, mapping cancellation to a skipped result.
func (b *Benchmarker) executeJob(ctx context.Context, job queryJob) queryJobResult {
	skippedResult := queryJobResult{
		serverInfo: job.serverInfo,
		queryType:  job.queryType,
		checkType:  job.checkType,
		qType:      job.qType,
		skipped:    true,
	}

	if ctx.Err() != nil {
		return skippedResult
	}
	if err := b.Limiter.Wait(ctx); err != nil {
		if ctx.Err() != nil {
			return skippedResult
		}
		return queryJobResult{
			serverInfo: job.serverInfo,
			result: QueryResult{
				Error: fmt.Errorf("rate limiter wait failed: %w", err),
			},
			queryType: job.queryType,
			checkType: job.checkType,
			qType:     job.qType,
		}
	}
	queryResult := b.performQuery(ctx, job.serverInfo, job.domain, job.qType, b.Config.Timeout)
	if queryResult.Error != nil && ctx.Err() != nil {
		// Query was aborted by cancellation, not by the server.
		return skippedResult
	}
	return queryJobResult{
		serverInfo: job.serverInfo,
		result:     queryResult,
		queryType:  job.queryType,
		checkType:  job.checkType,
		qType:      job.qType,
	}
}

// generateUniqueDomain creates a unique domain name.
func generateUniqueDomain(prefix, suffix string) string {
	randomBytes := make([]byte, 8)
	_, err := rand.Read(randomBytes)
	if err != nil {
		randomBytes = []byte(fmt.Sprintf("%d", time.Now().UnixNano()))
	} // Fallback
	uniquePart := hex.EncodeToString(randomBytes)
	return fmt.Sprintf("%s%s%s", prefix, uniquePart, suffix)
}

// endpointQueryName derives an endpoint-specific name from a shared corpus
// template. The endpoint token is appended to the same label rather than added
// as a subdomain: a subdomain of a shared non-existent name could be answered
// from a cached NXDOMAIN for its parent (RFC 8020), defeating the uniqueness.
func endpointQueryName(template, suffix string, server config.ServerInfo) string {
	sum := sha256.Sum256([]byte(server.String()))
	return fmt.Sprintf("%s-%x%s", template, sum[:4], suffix)
}

func boolPtr(value bool) *bool {
	return &value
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

// --- Check Helper Functions ---

// conclusiveResponse reports whether a check result can be used as evidence.
// Errors, missing responses and truncated (TC) replies are inconclusive: a
// truncated answer section cannot prove the absence of records.
func conclusiveResponse(result QueryResult) bool {
	return result.Error == nil && result.Response != nil && !result.Response.Truncated
}

// checkDNSSECValidation classifies the answer for the deliberately broken
// DNSSEC domain on its own. NOERROR means the bogus data was accepted (false).
// SERVFAIL with a DNSSEC-related Extended DNS Error (codes 6-12) proves a
// validation failure (true). Plain SERVFAIL is ambiguous by itself and returns
// nil; combineDNSSECEvidence resolves it with the signed control query.
func checkDNSSECValidation(result QueryResult) *bool {
	if !conclusiveResponse(result) {
		return nil
	}
	switch result.Response.Rcode {
	case dns.RcodeServerFailure:
		if opt := result.Response.IsEdns0(); opt != nil {
			for _, option := range opt.Option {
				if ede, ok := option.(*dns.EDNS0_EDE); ok && ede.InfoCode >= 6 && ede.InfoCode <= 12 {
					return boolPtr(true)
				}
			}
		}
		return nil
	case dns.RcodeSuccess:
		return boolPtr(false)
	default:
		return nil
	}
}

// combineDNSSECEvidence merges the bogus-domain and signed-control probes. A
// plain SERVFAIL for the bogus domain counts as validation only when the same
// resolver answers the correctly signed control domain with NOERROR and at
// least one record, ruling out a resolver that fails every query. Either probe
// may be missing while results are still arriving.
func combineDNSSECEvidence(bogus, control *QueryResult) *bool {
	if bogus == nil {
		return nil
	}
	if verdict := checkDNSSECValidation(*bogus); verdict != nil {
		return verdict
	}
	if !conclusiveResponse(*bogus) || bogus.Response.Rcode != dns.RcodeServerFailure {
		return nil
	}
	if control == nil || !conclusiveResponse(*control) || control.Response.Rcode != dns.RcodeSuccess || len(control.Response.Answer) == 0 {
		return nil
	}
	return boolPtr(true)
}

// checkNXDOMAINHijack checks for NXDOMAIN hijacking.
// It determines if a server returns a NOERROR response with records for a deliberately non-existent domain,
// which is indicative of hijacking.
func checkNXDOMAINHijack(result QueryResult) *bool {
	if !conclusiveResponse(result) {
		return nil
	}
	rcode := result.Response.Rcode
	if rcode == dns.RcodeNameError {
		return boolPtr(false) // Expected NXDOMAIN
	}
	if rcode == dns.RcodeSuccess && len(result.Response.Answer) > 0 {
		return boolPtr(true) // Unexpected NOERROR with answer for NXDOMAIN query
	}
	return nil // Inconclusive (SERVFAIL, REFUSED, or NOERROR with empty answers)
}

// checkRebindingProtection classifies one rebinding probe. The controlled
// domain must resolve to a private address, so a private, loopback or
// link-local address in the answer means the resolver passed the rebinding
// answer through (false). NOERROR without address records is how rebinding
// filters strip private answers (true), but it is only a candidate pass: a
// lapsed or misconfigured test domain answers the same way, so
// finalizeRebinding accepts it only when another probe in the run shows the
// domain really serves a private record. Public-only answers, NXDOMAIN and
// REFUSED are inconclusive: they come from a misconfigured or mistyped domain
// or a resolver that refuses the client, not from rebinding protection.
func checkRebindingProtection(result QueryResult) *bool {
	if !conclusiveResponse(result) || result.Response.Rcode != dns.RcodeSuccess {
		return nil
	}
	sawAddress := false
	for _, rr := range result.Response.Answer {
		var address net.IP
		switch record := rr.(type) {
		case *dns.A:
			address = record.A
		case *dns.AAAA:
			address = record.AAAA
		default:
			continue
		}
		sawAddress = true
		if address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() {
			return boolPtr(false) // Private answer passed through: vulnerable to rebinding
		}
	}
	if sawAddress {
		return nil // Only public addresses: the test domain is not a rebinding domain
	}
	return boolPtr(true) // NOERROR without address records
}

// rebindingProbeTypes are the record types queried for the rebinding domain.
var rebindingProbeTypes = []uint16{dns.TypeA, dns.TypeAAAA}

// finalizeRebinding combines the rebinding probes of every server once all
// check results are in. A record type counts only when some server in the run
// passed a private answer of that type through, which proves the test domain
// serves one; without that control, a stripped answer from a lapsed domain or
// a domain without that record type would read as protection. Servers fail
// when any counted probe passed the answer through, pass when every counted
// probe was stripped, and are inconclusive otherwise, including when no server
// passed the answer through at all.
func (b *Benchmarker) finalizeRebinding(servers []config.ServerInfo) {
	if !b.Config.CheckRebinding || b.Config.RebindingDomain == "" {
		return
	}
	var controlled []uint16
	for _, qType := range rebindingProbeTypes {
		for _, server := range servers {
			if b.evidenceFor(server.String()).rebinding[qType] == analysis.Fail {
				controlled = append(controlled, qType)
				break
			}
		}
	}
	for _, server := range servers {
		serverResult, ok := b.Results.Results[server.String()]
		if !ok {
			continue
		}
		state := analysis.Inconclusive
		if len(controlled) > 0 {
			evidence := b.evidenceFor(server.String())
			states := make([]analysis.CheckState, 0, len(controlled))
			for _, qType := range controlled {
				if probe, ok := evidence.rebinding[qType]; ok {
					states = append(states, probe)
				}
			}
			state = combineProbeStates(states, len(controlled))
		}
		if serverResult.Checks == nil {
			serverResult.Checks = initialCheckStates(b.Config, server)
		}
		serverResult.BlocksRebinding = boolFromState(state)
		serverResult.Checks["rebinding"] = state
	}
}

// accuracyQueryTypes returns the record types needed to observe every expected
// address: A when any expected address is IPv4, AAAA when any is IPv6. An
// IPv4-only list keeps the historical single A query. Unparsable entries are
// ignored here; checkResponseAccuracy treats them as inconclusive.
func accuracyQueryTypes(expectedIP string) []uint16 {
	var hasV4, hasV6 bool
	for _, value := range strings.Split(expectedIP, ",") {
		ip := net.ParseIP(strings.TrimSpace(value))
		switch {
		case ip == nil:
		case ip.To4() != nil:
			hasV4 = true
		default:
			hasV6 = true
		}
	}
	var types []uint16
	if hasV4 || !hasV6 {
		types = append(types, dns.TypeA)
	}
	if hasV6 {
		types = append(types, dns.TypeAAAA)
	}
	return types
}

// combineAccuracyEvidence merges per-record-type accuracy results. A match on
// any record type is accurate, matching the any-address semantics of the
// accuracy file; otherwise any mismatch is inaccurate, and with no conclusive
// probe the result is nil (inconclusive).
func combineAccuracyEvidence(results map[uint16]*bool) *bool {
	var mismatch bool
	for _, value := range results {
		if value == nil {
			continue
		}
		if *value {
			return boolPtr(true)
		}
		mismatch = true
	}
	if mismatch {
		return boolPtr(false)
	}
	return nil
}

// checkResponseAccuracy reports whether any A or AAAA answer matches one of the
// comma-separated IPs in expectedIP. It returns nil (inconclusive) when the
// response is unusable, the rcode is not NOERROR, expectedIP contains an
// unparsable address, or the answer holds no address records.
func checkResponseAccuracy(result QueryResult, expectedIP string) *bool {
	if !conclusiveResponse(result) {
		return nil
	}
	if result.Response.Rcode != dns.RcodeSuccess {
		return nil
	}
	expected := []net.IP{}
	for _, value := range strings.Split(expectedIP, ",") {
		ip := net.ParseIP(value)
		if ip == nil {
			return nil
		}
		expected = append(expected, ip)
	}
	found := false
	for _, rr := range result.Response.Answer {
		var address net.IP
		switch record := rr.(type) {
		case *dns.A:
			address = record.A
		case *dns.AAAA:
			address = record.AAAA
		}
		if address == nil {
			continue
		}
		found = true
		for _, ip := range expected {
			if address.Equal(ip) {
				return boolPtr(true)
			}
		}
	}
	if !found {
		return nil
	}
	return boolPtr(false)
}
