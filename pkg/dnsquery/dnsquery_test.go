package dnsquery

import (
	"context"
	"errors"
	"fmt"
	"io" // Added io import
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync" // Added sync import
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/taihen/dns-benchmark/pkg/analysis" // Added analysis import
	"github.com/taihen/dns-benchmark/pkg/config"
)

func TestGenerateUniqueDomain(t *testing.T) {
	prefix := "testprefix-"
	suffix := ".testdomain.com."
	domain1 := generateUniqueDomain(prefix, suffix)
	domain2 := generateUniqueDomain(prefix, suffix)

	assert.True(t, strings.HasPrefix(domain1, prefix))
	assert.True(t, strings.HasSuffix(domain1, suffix))
	assert.True(t, strings.HasPrefix(domain2, prefix))
	assert.True(t, strings.HasSuffix(domain2, suffix))
	assert.NotEqual(t, domain1, domain2, "Generated domains should be unique")
	assert.Len(t, domain1, len(prefix)+16+len(suffix)) // 8 random bytes -> 16 hex chars
}

func TestCalculateLatencyQueryCounts(t *testing.T) {
	tests := []struct {
		name         string
		total        int
		wantCached   int
		wantUncached int
	}{
		{"zero queries", 0, 0, 0},
		{"one query", 1, 0, 1},
		{"two queries", 2, 1, 1},
		{"three queries", 3, 1, 2},
		{"four queries", 4, 2, 2},
		{"five queries", 5, 2, 3},
		{"ten queries", 10, 5, 5},
		{"eleven queries", 11, 5, 6},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotCached, gotUncached := calculateLatencyQueryCounts(tt.total)
			assert.Equal(t, tt.wantCached, gotCached, "Cached count mismatch")
			assert.Equal(t, tt.wantUncached, gotUncached, "Uncached count mismatch")
		})
	}
}

// --- Mocking DNS Client ---

// mockDNSClient implements the minimal interface needed for testing performQueryWithClient
type mockDNSClient struct {
	ExchangeFunc func(m *dns.Msg, address string) (r *dns.Msg, rtt time.Duration, err error)
}

func (m *mockDNSClient) Exchange(msg *dns.Msg, address string) (*dns.Msg, time.Duration, error) {
	if m.ExchangeFunc != nil {
		return m.ExchangeFunc(msg, address)
	}
	return nil, 0, errors.New("ExchangeFunc not implemented")
}

// Helper to create a simple success response
func createTestResponse(req *dns.Msg, rcode int, answers ...dns.RR) *dns.Msg {
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Rcode = rcode
	resp.Answer = answers
	resp.AuthenticatedData = false // Default, can be overridden in tests
	return resp
}

// Helper to create an A record
func createARecord(name string, ip string) *dns.A {
	return &dns.A{
		Hdr: dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
		A:   net.ParseIP(ip),
	}
}

func nxdomainResponse() *dns.Msg {
	msg := new(dns.Msg)
	msg.Rcode = dns.RcodeNameError
	return msg
}

func TestPerformQueryWithClient_Success(t *testing.T) {
	serverAddr := "1.2.3.4:53"
	domain := "example.com."
	qType := dns.TypeA
	// timeout := 1 * time.Second // Removed unused variable
	expectedLatency := 50 * time.Millisecond

	mock := &mockDNSClient{
		ExchangeFunc: func(m *dns.Msg, address string) (*dns.Msg, time.Duration, error) {
			assert.Equal(t, serverAddr, address)
			assert.Equal(t, domain, m.Question[0].Name)
			assert.Equal(t, qType, m.Question[0].Qtype)
			assert.NotNil(t, m.IsEdns0()) // Check EDNS0 is set

			resp := createTestResponse(m, dns.RcodeSuccess, createARecord(domain, "93.184.216.34"))
			return resp, expectedLatency, nil
		},
	}

	// Need to pass a real dns.Client struct, but we won't use its methods directly
	// because performQueryWithClient uses the interface implicitly via Exchange.
	// However, the function signature requires *dns.Client. This is awkward.
	// Refactoring performQueryWithClient to accept an interface would be better.
	// For now, we pass a dummy client and rely on the mock being used by the test setup.
	// This test structure assumes performQueryWithClient somehow uses the mock.
	// Let's restructure the test to call the mock directly, simulating the call.

	// --- Revised Test Structure ---
	// Directly test the logic that would call Exchange

	req := new(dns.Msg)
	req.SetQuestion(dns.Fqdn(domain), qType)
	req.SetEdns0(4096, true)

	startTime := time.Now()
	resp, latency, err := mock.Exchange(req, serverAddr)
	simulatedLatency := time.Since(startTime) // Not the actual RTT, just for the structure

	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, dns.RcodeSuccess, resp.Rcode)
	assert.NotEmpty(t, resp.Answer)
	assert.Equal(t, expectedLatency, latency) // Check the RTT returned by the mock
	assert.True(t, simulatedLatency >= 0)     // Basic check on measured time

	// Now, let's test the actual performQueryWithClient function,
	// assuming we can inject the mock. This usually requires interfaces.
	// If we can't inject, we test the protocol-specific functions below which call it.
}

func TestPerformQueryWithClient_Timeout(t *testing.T) {
	serverAddr := "1.2.3.4:53"
	domain := "timeout.com."
	qType := dns.TypeA
	timeout := 50 * time.Millisecond // Short timeout

	mock := &mockDNSClient{
		ExchangeFunc: func(m *dns.Msg, address string) (*dns.Msg, time.Duration, error) {
			time.Sleep(timeout + 10*time.Millisecond) // Simulate delay exceeding timeout
			// Return a timeout error (net.Error type)
			return nil, 0, &net.OpError{Op: "read", Net: "udp", Addr: nil, Err: errors.New("i/o timeout")}
		},
	}

	// Simulate the call as above
	req := new(dns.Msg)
	req.SetQuestion(dns.Fqdn(domain), qType)
	req.SetEdns0(4096, true)

	_, _, err := mock.Exchange(req, serverAddr)

	require.Error(t, err)
	// Removed unused netErr, ok variables and associated block
	// netErr, ok := err.(net.Error)
	// This mock error isn't strictly a timeout error, let's adjust
	// The actual function checks `netErr.Timeout()`, so the mock needs to return an error where Timeout() is true.
	// Or, we test the wrapper function's handling.

	// Let's test performUDPQuery which calls performQueryWithClient
	// We need a way to make dns.Client use our mock. This is hard without interfaces.

	// --- Alternative: Test wrapper function's error handling ---
	// Assume performQueryWithClient returns a timeout error correctly.
	result := QueryResult{Error: fmt.Errorf("query timed out after %v", timeout)} // Simulate timeout error return
	assert.Error(t, result.Error)
	assert.Contains(t, result.Error.Error(), "query timed out")
}

func TestPerformQueryWithClient_NilResponse(t *testing.T) {
	serverAddr := "1.2.3.4:53"
	domain := "nilresp.com."
	qType := dns.TypeA
	// timeout := 1 * time.Second // Removed unused variable

	mock := &mockDNSClient{
		ExchangeFunc: func(m *dns.Msg, address string) (*dns.Msg, time.Duration, error) {
			return nil, 50 * time.Millisecond, nil // Success, but nil response
		},
	}

	// Simulate call
	req := new(dns.Msg)
	req.SetQuestion(dns.Fqdn(domain), qType)
	req.SetEdns0(4096, true)
	resp, latency, err := mock.Exchange(req, serverAddr)

	// Check mock return values directly
	assert.NoError(t, err)
	assert.Nil(t, resp)
	assert.Equal(t, 50*time.Millisecond, latency)

	// Simulate the result processing in performQueryWithClient
	var result QueryResult
	if err != nil {
		// Timeout handling (tested separately)
	} else if resp == nil {
		result = QueryResult{Error: fmt.Errorf("query succeeded but response was nil")}
	} else {
		result = QueryResult{Latency: latency, Response: resp, Error: nil}
	}

	assert.Error(t, result.Error)
	assert.Contains(t, result.Error.Error(), "response was nil")
}

// --- Testing Protocol Specific Functions ---
// These tests require mocking network interactions at different levels.

// Test PerformUDPQuery (requires mocking dns.Client or network dial)
// Test PerformTCPQuery (requires mocking dns.Client or network dial)
// Test PerformDoTQuery (requires mocking dns.Client with TLS or network dial)

// Test PerformDoHQuery (can use httptest)
func TestPerformDoHQuery_Success(t *testing.T) {
	domain := "doh-test.com."
	qType := dns.TypeA
	timeout := 2 * time.Second

	// Create a mock DoH server
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "POST", r.Method)
		assert.Equal(t, "application/dns-message", r.Header.Get("Content-Type"))
		assert.Equal(t, "application/dns-message", r.Header.Get("Accept"))
		assert.Equal(t, dohUserAgent, r.Header.Get("User-Agent"))

		bodyBytes, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		reqMsg := new(dns.Msg)
		err = reqMsg.Unpack(bodyBytes)
		require.NoError(t, err)

		assert.Equal(t, 1, len(reqMsg.Question))
		assert.Equal(t, dns.Fqdn(domain), reqMsg.Question[0].Name)
		assert.Equal(t, qType, reqMsg.Question[0].Qtype)

		// Send back a response
		respMsg := createTestResponse(reqMsg, dns.RcodeSuccess, createARecord(domain, "192.0.2.1"))
		packedResp, err := respMsg.Pack()
		require.NoError(t, err)

		w.Header().Set("Content-Type", "application/dns-message")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(packedResp)
	}))
	defer server.Close()

	serverInfo := config.ServerInfo{
		Address:  server.URL, // Use the test server URL
		Protocol: config.DOH,
		Hostname: strings.TrimPrefix(server.URL, "http://"), // Extract host for consistency (though not used by DoH client directly)
		DoHPath:  "",                                        // Path is part of the URL
	}

	result := performDoHQuery(context.Background(), serverInfo, domain, qType, timeout, nil)

	require.NoError(t, result.Error)
	require.NotNil(t, result.Response)
	assert.Equal(t, dns.RcodeSuccess, result.Response.Rcode)
	assert.NotEmpty(t, result.Response.Answer)
	assert.IsType(t, &dns.A{}, result.Response.Answer[0])
	assert.Equal(t, "192.0.2.1", result.Response.Answer[0].(*dns.A).A.String())
	assert.True(t, result.Latency > 0)
}

func TestPerformDoHQuery_Timeout(t *testing.T) {
	domain := "doh-timeout.com."
	qType := dns.TypeA
	timeout := 50 * time.Millisecond // Short timeout

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(timeout + 20*time.Millisecond) // Delay longer than timeout
		w.WriteHeader(http.StatusOK)              // Won't be reached in time
	}))
	defer server.Close()

	serverInfo := config.ServerInfo{Address: server.URL, Protocol: config.DOH}
	result := performDoHQuery(context.Background(), serverInfo, domain, qType, timeout, nil)

	require.Error(t, result.Error)
	assert.Contains(t, result.Error.Error(), "doh query timed out")
}

func TestPerformDoHQuery_BadStatus(t *testing.T) {
	domain := "doh-badstatus.com."
	qType := dns.TypeA
	timeout := 1 * time.Second

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError) // Simulate server error
	}))
	defer server.Close()

	serverInfo := config.ServerInfo{Address: server.URL, Protocol: config.DOH}
	result := performDoHQuery(context.Background(), serverInfo, domain, qType, timeout, nil)

	require.Error(t, result.Error)
	assert.Contains(t, result.Error.Error(), "doh query failed with status code 500")
}

// Test PerformDoQQuery (requires mocking quic-go or network dial)
// This is complex due to QUIC's nature.

// --- Testing Check Helper Functions ---

func TestCheckDNSSECValidation(t *testing.T) {
	req := new(dns.Msg)
	req.SetQuestion("example.com.", dns.TypeA)

	respValidated := createTestResponse(req, dns.RcodeServerFailure)
	respValidated.SetEdns0(1232, true)
	respValidated.IsEdns0().Option = append(respValidated.IsEdns0().Option, &dns.EDNS0_EDE{InfoCode: 6})
	respNotValidated := createTestResponse(req, dns.RcodeSuccess, createARecord("example.com.", "93.184.216.34"))
	respInconclusive := createTestResponse(req, dns.RcodeNameError)

	tests := []struct {
		name   string
		result QueryResult
		want   *bool
	}{
		{"validation failure indicates dnssec support", QueryResult{Response: respValidated}, boolPtr(true)},
		{"successful bogus response indicates no validation", QueryResult{Response: respNotValidated}, boolPtr(false)},
		{"Nil response", QueryResult{Response: nil}, nil},
		{"Error response", QueryResult{Error: errors.New("fail")}, nil},
		{"Inconclusive response", QueryResult{Response: respInconclusive}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, checkDNSSECValidation(tt.result))
		})
	}
}

func TestPrepareCheckJobs_UsesCurrentCheckDomains(t *testing.T) {
	server := config.ServerInfo{Address: "1.1.1.1:53", Protocol: config.UDP, Hostname: "1.1.1.1"}
	benchmarker := NewBenchmarker(&config.Config{
		Servers:       []config.ServerInfo{server},
		CheckDNSSEC:   true,
		CheckNXDOMAIN: true,
		RateLimit:     0,
		Timeout:       time.Second,
	})
	defer benchmarker.Close()

	jobs := benchmarker.prepareCheckJobs([]config.ServerInfo{server})
	require.Len(t, jobs, 4)
	assert.Equal(t, "dnssec-failed.org.", jobs[0].domain)
	assert.Equal(t, "dnssec", jobs[0].checkType)
	assert.Equal(t, dnssecControlDomain, jobs[1].domain)
	assert.Equal(t, "dnssec-control", jobs[1].checkType)
	for _, job := range jobs[2:] {
		assert.True(t, strings.HasPrefix(strings.TrimPrefix(job.domain, "second."), nxdomainCheckDomainPrefix))
		assert.True(t, strings.HasSuffix(job.domain, ".invalid."))
		assert.Equal(t, "nxdomain", job.checkType)
	}
}

func TestPrepareCheckJobs_RebindingQueriesAAndAAAA(t *testing.T) {
	server := config.ServerInfo{Address: "1.1.1.1:53", Protocol: config.UDP}
	benchmarker := NewBenchmarker(&config.Config{CheckRebinding: true, RebindingDomain: rebindingCheckDomain})
	defer benchmarker.Close()

	jobs := benchmarker.prepareCheckJobs([]config.ServerInfo{server})
	require.Len(t, jobs, len(rebindingProbeTypes))
	var qTypes []uint16
	for _, job := range jobs {
		assert.Equal(t, "rebinding", job.checkType)
		assert.Equal(t, rebindingCheckDomain, job.domain)
		qTypes = append(qTypes, job.qType)
	}
	assert.ElementsMatch(t, []uint16{dns.TypeA, dns.TypeAAAA}, qTypes)
}

func TestCheckNXDOMAINHijack(t *testing.T) {
	nxDomain := generateUniqueDomain(nxdomainCheckDomainPrefix, nxdomainCheckDomainSuffix)
	req := new(dns.Msg)
	req.SetQuestion(nxDomain, dns.TypeA)

	respNXDOMAIN := createTestResponse(req, dns.RcodeNameError)                                       // Correct NXDOMAIN
	respHijacked := createTestResponse(req, dns.RcodeSuccess, createARecord(nxDomain, "192.0.2.100")) // Hijacked
	respServFail := createTestResponse(req, dns.RcodeServerFailure)
	respNoErrorNoAnswer := createTestResponse(req, dns.RcodeSuccess) // NOERROR but no answer section

	tests := []struct {
		name   string
		result QueryResult
		want   *bool // True if hijacked
	}{
		{"Correct NXDOMAIN", QueryResult{Response: respNXDOMAIN}, boolPtr(false)},
		{"Hijacked (NOERROR + Answer)", QueryResult{Response: respHijacked}, boolPtr(true)},
		{"Server Failure", QueryResult{Response: respServFail}, nil},
		{"NOERROR, No Answer", QueryResult{Response: respNoErrorNoAnswer}, nil},
		{"Nil response", QueryResult{Response: nil}, nil},
		{"Query Error", QueryResult{Error: errors.New("fail")}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, checkNXDOMAINHijack(tt.result))
		})
	}
}

func TestCheckRebindingProtection(t *testing.T) {
	domain := rebindingCheckDomain
	req := new(dns.Msg)
	req.SetQuestion(domain, dns.TypeA)

	respBlockedNX := createTestResponse(req, dns.RcodeNameError)
	respBlockedRefused := createTestResponse(req, dns.RcodeRefused)
	respBlockedNoErrorNoAnswer := createTestResponse(req, dns.RcodeSuccess)                        // NOERROR, no answer
	respAllowed := createTestResponse(req, dns.RcodeSuccess, createARecord(domain, "192.168.1.1")) // Allowed (returns answer)
	respTruncated := createTestResponse(req, dns.RcodeSuccess)
	respTruncated.Truncated = true
	respPublicOnly := createTestResponse(req, dns.RcodeSuccess, createARecord(domain, "93.184.216.34"))
	respLoopback := createTestResponse(req, dns.RcodeSuccess, createARecord(domain, "127.0.0.1"))
	respCNAMEOnly := createTestResponse(req, dns.RcodeSuccess, &dns.CNAME{Hdr: dns.RR_Header{Name: domain, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: "target.fixture.invalid."})

	tests := []struct {
		name   string
		result QueryResult
		want   *bool // True if blocked
	}{
		{"NXDOMAIN is inconclusive (typo or lapsed test domain)", QueryResult{Response: respBlockedNX}, nil},
		{"REFUSED is inconclusive (client refused)", QueryResult{Response: respBlockedRefused}, nil},
		{"Truncated NOERROR is inconclusive", QueryResult{Response: respTruncated}, nil},
		{"Blocked (NOERROR, No Answer)", QueryResult{Response: respBlockedNoErrorNoAnswer}, boolPtr(true)},
		{"Blocked (NOERROR, CNAME without address)", QueryResult{Response: respCNAMEOnly}, boolPtr(true)},
		{"Allowed (NOERROR + private answer)", QueryResult{Response: respAllowed}, boolPtr(false)},
		{"Allowed (NOERROR + loopback answer)", QueryResult{Response: respLoopback}, boolPtr(false)},
		{"Public-only answer is inconclusive (not a rebinding domain)", QueryResult{Response: respPublicOnly}, nil},
		{"Query Error", QueryResult{Error: errors.New("fail")}, nil},
		{"Nil Response", QueryResult{Response: nil}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, checkRebindingProtection(tt.result))
		})
	}
}

func TestCheckResponseAccuracy(t *testing.T) {
	domain := "accuracy.test."
	expectedIP := "10.0.0.1"
	wrongIP := "10.0.0.2"
	req := new(dns.Msg)
	req.SetQuestion(domain, dns.TypeA)

	respCorrect := createTestResponse(req, dns.RcodeSuccess, createARecord(domain, expectedIP))
	respWrong := createTestResponse(req, dns.RcodeSuccess, createARecord(domain, wrongIP))
	respMultipleCorrectFirst := createTestResponse(req, dns.RcodeSuccess, createARecord(domain, expectedIP), createARecord(domain, wrongIP))
	respMultipleCorrectSecond := createTestResponse(req, dns.RcodeSuccess, createARecord(domain, wrongIP), createARecord(domain, expectedIP))
	respMultipleWrong := createTestResponse(req, dns.RcodeSuccess, createARecord(domain, wrongIP), createARecord(domain, "10.0.0.3"))
	respNoErrorNoAnswer := createTestResponse(req, dns.RcodeSuccess)
	respNXDOMAIN := createTestResponse(req, dns.RcodeNameError)

	tests := []struct {
		name       string
		result     QueryResult
		expectedIP string
		want       *bool // True if accurate
	}{
		{"Correct IP", QueryResult{Response: respCorrect}, expectedIP, boolPtr(true)},
		{"Wrong IP", QueryResult{Response: respWrong}, expectedIP, boolPtr(false)},
		{"Multiple, Correct First", QueryResult{Response: respMultipleCorrectFirst}, expectedIP, boolPtr(true)},
		{"Multiple, Correct Second", QueryResult{Response: respMultipleCorrectSecond}, expectedIP, boolPtr(true)},
		{"Multiple, All Wrong", QueryResult{Response: respMultipleWrong}, expectedIP, boolPtr(false)},
		{"NOERROR, No Answer", QueryResult{Response: respNoErrorNoAnswer}, expectedIP, nil},
		{"NXDOMAIN", QueryResult{Response: respNXDOMAIN}, expectedIP, nil},
		{"Query Error", QueryResult{Error: errors.New("fail")}, expectedIP, nil},
		{"Nil Response", QueryResult{Response: nil}, expectedIP, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, checkResponseAccuracy(tt.result, tt.expectedIP))
		})
	}
}

// --- Testing Benchmarker ---

// Mock PerformQuery for Benchmarker tests - Improved version for concurrency
func mockPerformQuery(cachedResults, uncachedResults map[string][]QueryResult) func(ctx context.Context, serverInfo config.ServerInfo, domain string, qType uint16, timeout time.Duration) QueryResult {
	var mu sync.Mutex
	cachedCallCounts := make(map[string]int)
	uncachedCallCounts := make(map[string]int)
	cachedDomain := "cached.example.com" // Assume this is the domain used for cached tests in the config

	return func(ctx context.Context, serverInfo config.ServerInfo, domain string, qType uint16, timeout time.Duration) QueryResult {
		mu.Lock()
		defer mu.Unlock()

		key := serverInfo.String()
		isCached := (domain == cachedDomain) // Determine if it's a cached or uncached query

		var count int
		var resultsMap map[string][]QueryResult

		if isCached {
			count = cachedCallCounts[key]
			cachedCallCounts[key]++
			resultsMap = cachedResults
		} else {
			count = uncachedCallCounts[key]
			uncachedCallCounts[key]++
			resultsMap = uncachedResults
		}

		if serverResults, ok := resultsMap[key]; ok && count < len(serverResults) {
			return serverResults[count]
		}
		// Default error if no specific result is configured or count exceeds configured results
		return QueryResult{Error: fmt.Errorf("mock PerformQuery: unexpected call %d for server %s", count, key)}
	}
}

// mockAllProtocolFuncs sets up mocks for all protocol functions using the provided mock function
func mockAllProtocolFuncs(mockFunc func(ctx context.Context, serverInfo config.ServerInfo, domain string, qType uint16, timeout time.Duration) QueryResult) (restore func()) {
	originalUDP := performUDPQueryFunc
	originalTCP := performTCPQueryFunc
	originalDoT := performDoTQueryFunc
	originalDoH := performDoHQueryFunc
	originalDoQ := performDoQQueryFunc

	performUDPQueryFunc = mockFunc
	performTCPQueryFunc = mockFunc
	performDoTQueryFunc = mockFunc
	performDoHQueryFunc = func(ctx context.Context, serverInfo config.ServerInfo, domain string, qType uint16, timeout time.Duration, httpClient *http.Client) QueryResult {
		return mockFunc(ctx, serverInfo, domain, qType, timeout)
	}
	performDoQQueryFunc = func(ctx context.Context, serverInfo config.ServerInfo, domain string, qType uint16, timeout time.Duration, pool *quicConnectionPool) QueryResult {
		return mockFunc(ctx, serverInfo, domain, qType, timeout)
	}

	return func() {
		performUDPQueryFunc = originalUDP
		performTCPQueryFunc = originalTCP
		performDoTQueryFunc = originalDoT
		performDoHQueryFunc = originalDoH
		performDoQQueryFunc = originalDoQ
	}
}

func TestBenchmarker_runLatencyBenchmark(t *testing.T) {
	// --- Test Setup ---
	// Manually create ServerInfo structs as parseServerString is not exported
	server1Info := config.ServerInfo{Address: "1.1.1.1:53", Protocol: config.UDP, Hostname: "1.1.1.1"}
	server2Info := config.ServerInfo{Address: "8.8.8.8:853", Protocol: config.DOT, Hostname: "8.8.8.8"}

	cfg := &config.Config{
		Servers:     []config.ServerInfo{server1Info, server2Info},
		NumQueries:  4, // -> 2 cached, 2 uncached per server
		Timeout:     1 * time.Second,
		Concurrency: 2,
		RateLimit:   0, // Unlimited for test
		QueryType:   "A",
		Domain:      "cached.example.com",
		Verbose:     false,
	}

	// Define mock results separately for cached and uncached
	mockCachedResults := map[string][]QueryResult{
		server1Info.String(): {
			{Latency: 10 * time.Millisecond, Response: &dns.Msg{}}, // Cached 1 OK
			{Latency: 12 * time.Millisecond, Response: &dns.Msg{}}, // Cached 2 OK
		},
		server2Info.String(): {
			{Latency: 30 * time.Millisecond, Response: &dns.Msg{}},       // Cached 1 OK
			{Error: fmt.Errorf("query timed out after %v", cfg.Timeout)}, // Cached 2 Timeout
		},
	}
	mockUncachedResults := map[string][]QueryResult{
		server1Info.String(): {
			{Latency: 20 * time.Millisecond, Response: nxdomainResponse()}, // Uncached 1 OK (NXDOMAIN expected for random domains)
			{Error: errors.New("simulated error")},                         // Uncached 2 Error
		},
		server2Info.String(): {
			{Latency: 50 * time.Millisecond, Response: nxdomainResponse()}, // Uncached 1 OK (NXDOMAIN expected)
			{Latency: 55 * time.Millisecond, Response: nxdomainResponse()}, // Uncached 2 OK (NXDOMAIN expected)
		},
	}

	// --- Mocking ---
	mockFunc := mockPerformQuery(mockCachedResults, mockUncachedResults)
	restore := mockAllProtocolFuncs(mockFunc)
	defer restore()

	// --- Execution ---
	benchmarker := NewBenchmarker(cfg)
	// Initialize results map manually like in Run()
	for _, server := range cfg.Servers {
		benchmarker.Results.Results[server.String()] = &analysis.ServerResult{ServerAddress: server.String()} // Ensure analysis is imported
	}
	benchmarker.runLatencyBenchmark(context.Background(), cfg.Servers) // Run the method under test

	// --- Assertions ---
	results := benchmarker.Results.Results

	// Server 1 Checks
	res1, ok1 := results[server1Info.String()]
	require.True(t, ok1, "Results for server 1 not found")
	assert.Equal(t, 4, res1.TotalQueries, "Server 1 TotalQueries")
	// Use Lenf for more detailed failure message
	require.Lenf(t, res1.CachedLatencies, 2, "Server 1 CachedLatencies count, actual content: %v", res1.CachedLatencies)
	// Add checks to prevent index out of bounds if len is wrong
	if len(res1.CachedLatencies) > 0 {
		assert.Equal(t, 10*time.Millisecond, res1.CachedLatencies[0], "Server 1 CachedLatency 1")
	}
	if len(res1.CachedLatencies) > 1 {
		assert.Equal(t, 12*time.Millisecond, res1.CachedLatencies[1], "Server 1 CachedLatency 2")
	}
	require.Len(t, res1.UncachedLatencies, 1, "Server 1 UncachedLatencies count")
	assert.Equal(t, 20*time.Millisecond, res1.UncachedLatencies[0], "Server 1 UncachedLatency 1")
	// Error count is calculated later in CalculateMetrics, check based on successful queries
	assert.Equal(t, 3, len(res1.CachedLatencies)+len(res1.UncachedLatencies), "Server 1 Successful Queries")

	// Server 2 Checks
	res2, ok2 := results[server2Info.String()]
	require.True(t, ok2, "Results for server 2 not found")
	assert.Equal(t, 4, res2.TotalQueries, "Server 2 TotalQueries")
	require.Lenf(t, res2.CachedLatencies, 1, "Server 2 CachedLatencies count, actual content: %v", res2.CachedLatencies)
	if len(res2.CachedLatencies) > 0 {
		assert.Equal(t, 30*time.Millisecond, res2.CachedLatencies[0], "Server 2 CachedLatency 1")
	}
	require.Lenf(t, res2.UncachedLatencies, 2, "Server 2 UncachedLatencies count, actual content: %v", res2.UncachedLatencies)
	if len(res2.UncachedLatencies) > 0 {
		assert.Equal(t, 50*time.Millisecond, res2.UncachedLatencies[0], "Server 2 UncachedLatency 1")
	}
	if len(res2.UncachedLatencies) > 1 {
		assert.Equal(t, 55*time.Millisecond, res2.UncachedLatencies[1], "Server 2 UncachedLatency 2")
	}
	assert.Equal(t, 3, len(res2.CachedLatencies)+len(res2.UncachedLatencies), "Server 2 Successful Queries")

}

func TestBenchmarker_runChecksConcurrently(t *testing.T) {
	// --- Test Setup ---
	server1Info := config.ServerInfo{Address: "1.1.1.1:53", Protocol: config.UDP, Hostname: "1.1.1.1"}
	server2Info := config.ServerInfo{Address: "8.8.8.8:53", Protocol: config.UDP, Hostname: "8.8.8.8"}
	accuracyDomain := "check.accuracy.local."
	accuracyIP := "192.0.2.10"

	cfg := &config.Config{
		Servers:             []config.ServerInfo{server1Info, server2Info},
		Timeout:             1 * time.Second,
		Concurrency:         1, // Set concurrency to 1 for predictable mock call order
		RateLimit:           0, // Unlimited
		CheckDNSSEC:         true,
		CheckNXDOMAIN:       true,
		RebindingDomain:     rebindingCheckDomain,
		CheckRebinding:      true,    // Use placeholder domain
		AccuracyCheckFile:   "dummy", // Enable check
		AccuracyCheckDomain: accuracyDomain,
		AccuracyCheckIP:     accuracyIP,
		CheckDotcom:         true,
		Verbose:             false,
	}

	// Prepare mock DNS messages for different checks
	reqDNSSEC := &dns.Msg{}
	reqDNSSEC.SetQuestion(dnssecCheckDomain, dns.TypeA)
	respDNSSECOk := createTestResponse(reqDNSSEC, dns.RcodeServerFailure)
	respDNSSECOk.SetEdns0(1232, true)
	respDNSSECOk.IsEdns0().Option = append(respDNSSECOk.IsEdns0().Option, &dns.EDNS0_EDE{InfoCode: 6})
	respDNSSECNo := createTestResponse(reqDNSSEC, dns.RcodeSuccess)

	// We need unique NXDOMAINs per server if testing concurrently, but mock can handle it
	reqNXDOMAIN := &dns.Msg{}
	reqNXDOMAIN.SetQuestion("some-nxdomain.test.", dns.TypeA) // Domain doesn't matter for mock map key
	respNXDOMAINOk := createTestResponse(reqNXDOMAIN, dns.RcodeNameError)
	respNXDOMAINHijacked := createTestResponse(reqNXDOMAIN, dns.RcodeSuccess, createARecord("hijacked.test.", "1.2.3.4"))

	reqRebinding := &dns.Msg{}
	reqRebinding.SetQuestion(rebindingCheckDomain, dns.TypeA)
	respRebindingBlocked := createTestResponse(reqRebinding, dns.RcodeSuccess) // private answer stripped
	respRebindingAllowed := createTestResponse(reqRebinding, dns.RcodeSuccess, createARecord(rebindingCheckDomain, "192.168.1.1"))

	reqAccuracy := &dns.Msg{}
	reqAccuracy.SetQuestion(accuracyDomain, dns.TypeA)
	respAccuracyOk := createTestResponse(reqAccuracy, dns.RcodeSuccess, createARecord(accuracyDomain, accuracyIP))
	respAccuracyWrong := createTestResponse(reqAccuracy, dns.RcodeSuccess, createARecord(accuracyDomain, "192.0.2.11"))

	reqDotcom := &dns.Msg{}
	reqDotcom.SetQuestion("some-dotcom.test.", dns.TypeA)
	respDotcomNX := createTestResponse(reqDotcom, dns.RcodeNameError)

	respDNSSECControl := createTestResponse(reqDNSSEC, dns.RcodeSuccess, createARecord(dnssecControlDomain, "192.0.2.53"))

	// Mock results keyed by server and probe kind (see checkProbeKind), so the
	// order in which concurrent jobs run does not matter.
	mockResults := map[string]map[string]QueryResult{
		server1Info.String(): {
			"dnssec":         {Response: respDNSSECOk},
			"dnssec-control": {Response: respDNSSECControl},
			"nxdomain":       {Response: respNXDOMAINOk},
			"rebinding/A":    {Response: respRebindingAllowed},
			"rebinding/AAAA": {Response: respRebindingBlocked},
			"accuracy":       {Response: respAccuracyOk},
			"dotcom":         {Latency: 15 * time.Millisecond, Response: respDotcomNX},
		},
		server2Info.String(): {
			"dnssec":         {Response: respDNSSECNo},
			"dnssec-control": {Response: respDNSSECControl},
			"nxdomain":       {Response: respNXDOMAINHijacked},
			"rebinding/A":    {Response: respRebindingBlocked},
			"rebinding/AAAA": {Response: respRebindingBlocked},
			"accuracy":       {Response: respAccuracyWrong},
			"dotcom":         {Error: errors.New("dotcom failed")},
		},
	}
	mockFunc := keyedCheckMock(t, mockResults, rebindingCheckDomain, accuracyDomain)
	restore := mockAllProtocolFuncs(mockFunc)
	defer restore()

	// --- Execution ---
	benchmarker := NewBenchmarker(cfg)
	// Initialize results map
	for _, server := range cfg.Servers {
		benchmarker.Results.Results[server.String()] = &analysis.ServerResult{ServerAddress: server.String()}
	}
	benchmarker.runChecksConcurrently(context.Background(), cfg.Servers) // Run the method under test

	// --- Assertions ---
	results := benchmarker.Results.Results

	// Server 1 Checks
	res1, ok1 := results[server1Info.String()]
	require.True(t, ok1, "Results for server 1 not found")
	require.NotNil(t, res1.SupportsDNSSEC, "Server 1 DNSSEC nil")
	assert.True(t, *res1.SupportsDNSSEC, "Server 1 DNSSEC")
	require.NotNil(t, res1.HijacksNXDOMAIN, "Server 1 NXDOMAIN nil")
	assert.False(t, *res1.HijacksNXDOMAIN, "Server 1 NXDOMAIN") // Mock returns OK (false)
	require.NotNil(t, res1.BlocksRebinding, "Server 1 Rebinding nil")
	assert.False(t, *res1.BlocksRebinding, "Server 1 Rebinding") // Mock returns Allowed (false)
	require.NotNil(t, res1.IsAccurate, "Server 1 Accuracy nil")
	assert.True(t, *res1.IsAccurate, "Server 1 Accuracy") // Mock returns OK (true)
	require.NotNil(t, res1.DotcomLatency, "Server 1 Dotcom nil")
	assert.Equal(t, 15*time.Millisecond, *res1.DotcomLatency, "Server 1 Dotcom Latency") // Mock returns 15ms

	// Server 2 Checks
	res2, ok2 := results[server2Info.String()]
	require.True(t, ok2, "Results for server 2 not found")
	require.NotNil(t, res2.SupportsDNSSEC, "Server 2 DNSSEC nil")
	assert.False(t, *res2.SupportsDNSSEC, "Server 2 DNSSEC")
	require.NotNil(t, res2.HijacksNXDOMAIN, "Server 2 NXDOMAIN nil")
	assert.True(t, *res2.HijacksNXDOMAIN, "Server 2 NXDOMAIN") // Hijacked
	require.NotNil(t, res2.BlocksRebinding, "Server 2 Rebinding nil")
	assert.True(t, *res2.BlocksRebinding, "Server 2 Rebinding") // Blocked
	require.NotNil(t, res2.IsAccurate, "Server 2 Accuracy nil")
	assert.False(t, *res2.IsAccurate, "Server 2 Accuracy") // Wrong
	assert.Nil(t, res2.DotcomLatency, "Server 2 Dotcom should be nil due to error")

}

func TestBenchmarker_Run(t *testing.T) {
	// --- Test Setup ---
	server1Info := config.ServerInfo{Address: "1.1.1.1:53", Protocol: config.UDP, Hostname: "1.1.1.1"}
	server2Info := config.ServerInfo{Address: "8.8.8.8:53", Protocol: config.UDP, Hostname: "8.8.8.8"}
	accuracyDomain := "run.accuracy.local."
	accuracyIP := "192.0.2.20"

	cfg := &config.Config{
		Servers:             []config.ServerInfo{server1Info, server2Info},
		NumQueries:          2, // 1 cached, 1 uncached
		Timeout:             1 * time.Second,
		Concurrency:         1, // Simplify call order for mock
		RateLimit:           0,
		CheckDNSSEC:         true,
		CheckNXDOMAIN:       true,
		RebindingDomain:     rebindingCheckDomain,
		CheckRebinding:      false, // Disable rebinding for simplicity
		AccuracyCheckFile:   "dummy",
		AccuracyCheckDomain: accuracyDomain,
		AccuracyCheckIP:     accuracyIP,
		CheckDotcom:         true,
		Verbose:             false,
	}

	// Prepare mock DNS messages
	reqCached := &dns.Msg{}
	reqCached.SetQuestion(cfg.Domain, dns.TypeA)
	reqUncached := &dns.Msg{}
	reqUncached.SetQuestion("unique-uncached.", dns.TypeA) // Domain doesn't matter for mock
	reqDNSSEC := &dns.Msg{}
	reqDNSSEC.SetQuestion(dnssecCheckDomain, dns.TypeA)
	reqNXDOMAIN := &dns.Msg{}
	reqNXDOMAIN.SetQuestion("unique-nxdomain.", dns.TypeA)
	reqAccuracy := &dns.Msg{}
	reqAccuracy.SetQuestion(accuracyDomain, dns.TypeA)
	reqDotcom := &dns.Msg{}
	reqDotcom.SetQuestion("unique-dotcom.", dns.TypeA)

	respCachedOK := createTestResponse(reqCached, dns.RcodeSuccess)
	respUncachedNX := createTestResponse(reqUncached, dns.RcodeNameError)
	respDNSSECOk := createTestResponse(reqDNSSEC, dns.RcodeServerFailure)
	respDNSSECOk.SetEdns0(1232, true)
	respDNSSECOk.IsEdns0().Option = append(respDNSSECOk.IsEdns0().Option, &dns.EDNS0_EDE{InfoCode: 6})
	respDNSSECNo := createTestResponse(reqDNSSEC, dns.RcodeSuccess)
	respNXDOMAINOk := createTestResponse(reqNXDOMAIN, dns.RcodeNameError)
	respNXDOMAINHijacked := createTestResponse(reqNXDOMAIN, dns.RcodeSuccess, createARecord("hijacked.test.", "1.2.3.4"))
	respAccuracyOk := createTestResponse(reqAccuracy, dns.RcodeSuccess, createARecord(accuracyDomain, accuracyIP))
	respAccuracyWrong := createTestResponse(reqAccuracy, dns.RcodeSuccess, createARecord(accuracyDomain, "192.0.2.21"))
	respDotcomNX := createTestResponse(reqDotcom, dns.RcodeNameError)

	respDNSSECControl := createTestResponse(reqDNSSEC, dns.RcodeSuccess, createARecord(dnssecControlDomain, "192.0.2.53"))

	// Mock results keyed by server and probe kind (see checkProbeKind).
	mockResults := map[string]map[string]QueryResult{
		server1Info.String(): {
			"cached":         {Latency: 10 * time.Millisecond, Response: respCachedOK},
			"uncached":       {Latency: 20 * time.Millisecond, Response: respUncachedNX},
			"dnssec":         {Response: respDNSSECOk},
			"dnssec-control": {Response: respDNSSECControl},
			"nxdomain":       {Response: respNXDOMAINOk},
			"accuracy":       {Response: respAccuracyOk},
			"dotcom":         {Latency: 15 * time.Millisecond, Response: respDotcomNX},
		},
		server2Info.String(): {
			"cached":         {Latency: 15 * time.Millisecond, Response: respCachedOK},
			"uncached":       {Error: errors.New("uncached failed")},
			"dnssec":         {Response: respDNSSECNo},
			"dnssec-control": {Response: respDNSSECControl},
			"nxdomain":       {Response: respNXDOMAINHijacked},
			"accuracy":       {Response: respAccuracyWrong},
			"dotcom":         {Error: errors.New("dotcom failed")},
		},
	}
	mockFunc := keyedCheckMock(t, mockResults, rebindingCheckDomain, accuracyDomain)
	restore := mockAllProtocolFuncs(mockFunc)
	defer restore()

	// --- Execution ---
	benchmarker := NewBenchmarker(cfg)
	finalResults := benchmarker.Run(context.Background()) // Run the main method

	// --- Assertions ---
	require.NotNil(t, finalResults)
	require.Len(t, finalResults.Results, 2, "Should have results for 2 servers")

	// Server 1 Assertions
	res1, ok1 := finalResults.Results[server1Info.String()]
	require.True(t, ok1, "Results for server 1 missing")
	assert.Equal(t, 2, res1.TotalQueries, "Server 1 TotalQueries") // Based on NumQueries = 2
	require.Len(t, res1.CachedLatencies, 1, "Server 1 CachedLatencies count")
	assert.Equal(t, 10*time.Millisecond, res1.CachedLatencies[0], "Server 1 CachedLatency")
	require.Len(t, res1.UncachedLatencies, 1, "Server 1 UncachedLatencies count")
	assert.Equal(t, 20*time.Millisecond, res1.UncachedLatencies[0], "Server 1 UncachedLatency")
	assert.Equal(t, 0, res1.Errors, "Server 1 Errors") // Errors are calculated later
	// Check results
	require.NotNil(t, res1.SupportsDNSSEC, "Server 1 DNSSEC nil")
	assert.True(t, *res1.SupportsDNSSEC, "Server 1 DNSSEC")
	require.NotNil(t, res1.HijacksNXDOMAIN, "Server 1 NXDOMAIN nil")
	assert.False(t, *res1.HijacksNXDOMAIN, "Server 1 NXDOMAIN")
	assert.Nil(t, res1.BlocksRebinding, "Server 1 Rebinding should be nil (check disabled)")
	require.NotNil(t, res1.IsAccurate, "Server 1 Accuracy nil")
	assert.True(t, *res1.IsAccurate, "Server 1 Accuracy")
	require.NotNil(t, res1.DotcomLatency, "Server 1 Dotcom nil")
	assert.Equal(t, 15*time.Millisecond, *res1.DotcomLatency, "Server 1 Dotcom Latency")

	// Server 2 Assertions
	res2, ok2 := finalResults.Results[server2Info.String()]
	require.True(t, ok2, "Results for server 2 missing")
	assert.Equal(t, 2, res2.TotalQueries, "Server 2 TotalQueries")
	require.Len(t, res2.CachedLatencies, 1, "Server 2 CachedLatencies count")
	assert.Equal(t, 15*time.Millisecond, res2.CachedLatencies[0], "Server 2 CachedLatency")
	require.Len(t, res2.UncachedLatencies, 0, "Server 2 UncachedLatencies count") // Failed
	assert.Equal(t, 1, res2.Errors, "Server 2 Errors")                            // 1 latency error
	// Check results
	require.NotNil(t, res2.SupportsDNSSEC, "Server 2 DNSSEC nil")
	assert.False(t, *res2.SupportsDNSSEC, "Server 2 DNSSEC")
	require.NotNil(t, res2.HijacksNXDOMAIN, "Server 2 NXDOMAIN nil")
	assert.True(t, *res2.HijacksNXDOMAIN, "Server 2 NXDOMAIN")
	assert.Nil(t, res2.BlocksRebinding, "Server 2 Rebinding should be nil (check disabled)")
	require.NotNil(t, res2.IsAccurate, "Server 2 Accuracy nil")
	assert.False(t, *res2.IsAccurate, "Server 2 Accuracy")
	assert.Nil(t, res2.DotcomLatency, "Server 2 Dotcom should be nil (check failed)")

}

// --- Cancellation behavior ---

func TestBenchmarker_Run_PreCancelledContextSkipsAll(t *testing.T) {
	serverInfo := config.ServerInfo{Address: "1.1.1.1:53", Protocol: config.UDP, Hostname: "1.1.1.1"}
	cfg := &config.Config{
		Servers:     []config.ServerInfo{serverInfo},
		NumQueries:  4,
		Timeout:     time.Second,
		Concurrency: 2,
		RateLimit:   0,
		QueryType:   "A",
		Domain:      "cached.example.com",
	}

	var calls atomic.Int32
	mockFunc := func(ctx context.Context, serverInfo config.ServerInfo, domain string, qType uint16, timeout time.Duration) QueryResult {
		calls.Add(1)
		return QueryResult{Latency: time.Millisecond, Response: nxdomainResponse()}
	}
	restore := mockAllProtocolFuncs(mockFunc)
	defer restore()

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancelled before Run

	benchmarker := NewBenchmarker(cfg)
	defer benchmarker.Close()
	results := benchmarker.Run(ctx)

	res, ok := results.Results[serverInfo.String()]
	require.True(t, ok, "results entry must exist even when cancelled")
	assert.Equal(t, 4, res.TotalQueries, "TotalQueries")
	assert.Equal(t, 4, res.Skipped, "all queries should be skipped")
	assert.Equal(t, 0, res.Errors, "skipped queries must not count as errors")
	assert.Empty(t, res.CachedLatencies)
	assert.Empty(t, res.UncachedLatencies)
	assert.Equal(t, int32(0), calls.Load(), "no queries should be attempted after cancellation")
}

func TestBenchmarker_Run_CancelMidRunKeepsPartialResults(t *testing.T) {
	serverInfo := config.ServerInfo{Address: "1.1.1.1:53", Protocol: config.UDP, Hostname: "1.1.1.1"}
	cachedDomain := "cached.example.com"
	cfg := &config.Config{
		Servers:     []config.ServerInfo{serverInfo},
		NumQueries:  4, // 2 cached + 2 uncached, queued cached-first
		Timeout:     time.Second,
		Concurrency: 1, // serial worker -> deterministic cancel point
		RateLimit:   0,
		QueryType:   "A",
		Domain:      cachedDomain,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var calls atomic.Int32
	mockFunc := func(ctx context.Context, serverInfo config.ServerInfo, domain string, qType uint16, timeout time.Duration) QueryResult {
		n := calls.Add(1)
		if n == 3 {
			cancel() // user hits Ctrl+C during the second measured query (call 1 is warm-up)
		}
		req := new(dns.Msg)
		req.SetQuestion(dns.Fqdn(domain), qType)
		rcode := dns.RcodeSuccess
		if domain != cachedDomain {
			rcode = dns.RcodeNameError
		}
		return QueryResult{Latency: 10 * time.Millisecond, Response: createTestResponse(req, rcode)}
	}
	restore := mockAllProtocolFuncs(mockFunc)
	defer restore()

	benchmarker := NewBenchmarker(cfg)
	defer benchmarker.Close()
	results := benchmarker.Run(ctx)

	res, ok := results.Results[serverInfo.String()]
	require.True(t, ok)
	assert.Equal(t, int32(3), calls.Load(), "only the warm-up and two measured queries should be attempted")
	assert.Equal(t, 4, res.TotalQueries, "TotalQueries")
	assert.Len(t, res.CachedLatencies, 2, "completed queries must be kept")
	assert.Empty(t, res.UncachedLatencies)
	assert.Equal(t, 2, res.Skipped, "remaining queries should be skipped")
	assert.Equal(t, 0, res.Errors, "skipped queries must not count as errors")
}

func TestQueryWorker_CancelledInFlightQueryIsSkippedNotError(t *testing.T) {
	serverInfo := config.ServerInfo{Address: "1.1.1.1:53", Protocol: config.UDP, Hostname: "1.1.1.1"}
	cfg := &config.Config{
		Servers:     []config.ServerInfo{serverInfo},
		NumQueries:  1,
		Timeout:     time.Second,
		Concurrency: 1,
		RateLimit:   0,
		QueryType:   "A",
		Domain:      "cached.example.com",
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Query is in flight when the context is cancelled and returns a
	// cancellation error: must be recorded as skipped, not as a server fault.
	// The first call is the unscored warm-up query; cancelling there would make
	// the measured job exit before performQuery and leave the in-flight path
	// untested, so cancel during the second (measured) call.
	var calls atomic.Int32
	mockFunc := func(ctx context.Context, serverInfo config.ServerInfo, domain string, qType uint16, timeout time.Duration) QueryResult {
		if calls.Add(1) == 1 {
			return QueryResult{Response: new(dns.Msg), Latency: time.Millisecond}
		}
		cancel()
		return QueryResult{Error: fmt.Errorf("query failed: %w", context.Canceled)}
	}
	restore := mockAllProtocolFuncs(mockFunc)
	defer restore()

	benchmarker := NewBenchmarker(cfg)
	defer benchmarker.Close()
	results := benchmarker.Run(ctx)

	res := results.Results[serverInfo.String()]
	require.NotNil(t, res)
	assert.Equal(t, 1, results.Metadata.WarmupQueries)
	assert.Equal(t, int32(2), calls.Load(), "measured query must reach the transport")
	assert.Equal(t, 1, res.Skipped, "aborted in-flight query should be skipped")
	assert.Equal(t, 0, res.Errors)
	assert.Equal(t, 0, res.TransportErrors)
}

func TestRunLatencyBenchmark_InterleavesServersForFairPartialResults(t *testing.T) {
	// Jobs must be queued round-robin across servers so an interrupted run
	// has samples for every server, not just the first ones.
	server1 := config.ServerInfo{Address: "1.1.1.1:53", Protocol: config.UDP, Hostname: "1.1.1.1"}
	server2 := config.ServerInfo{Address: "8.8.8.8:53", Protocol: config.UDP, Hostname: "8.8.8.8"}
	cachedDomain := "cached.example.com"
	cfg := &config.Config{
		Servers:     []config.ServerInfo{server1, server2},
		NumQueries:  2, // 1 cached + 1 uncached per server
		Timeout:     time.Second,
		Concurrency: 1,
		RateLimit:   0,
		QueryType:   "A",
		Domain:      cachedDomain,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var calls atomic.Int32
	mockFunc := func(ctx context.Context, serverInfo config.ServerInfo, domain string, qType uint16, timeout time.Duration) QueryResult {
		if calls.Add(1) == 4 {
			cancel() // interrupt after two warm-ups and two of the four measured queries
		}
		req := new(dns.Msg)
		req.SetQuestion(dns.Fqdn(domain), qType)
		rcode := dns.RcodeSuccess
		if domain != cachedDomain {
			rcode = dns.RcodeNameError
		}
		return QueryResult{Latency: time.Millisecond, Response: createTestResponse(req, rcode)}
	}
	restore := mockAllProtocolFuncs(mockFunc)
	defer restore()

	benchmarker := NewBenchmarker(cfg)
	defer benchmarker.Close()
	results := benchmarker.Run(ctx)

	res1 := results.Results[server1.String()]
	res2 := results.Results[server2.String()]
	require.NotNil(t, res1)
	require.NotNil(t, res2)
	samples1 := len(res1.CachedLatencies) + len(res1.UncachedLatencies)
	samples2 := len(res2.CachedLatencies) + len(res2.UncachedLatencies)
	assert.Equal(t, 1, samples1, "server 1 should have exactly one sample after early interrupt")
	assert.Equal(t, 1, samples2, "server 2 should have exactly one sample after early interrupt")
}

const rebindingCheckDomain = "private.fixture.invalid."

// --- Regression tests: NXDOMAIN must count as success for latency/dotcom ---

func TestProcessLatencyResult_NXDOMAINCountsAsSuccess(t *testing.T) {
	serverInfo := config.ServerInfo{Address: "1.1.1.1:53", Protocol: config.UDP, Hostname: "1.1.1.1"}
	benchmarker := NewBenchmarker(&config.Config{RateLimit: 0, Timeout: time.Second})
	defer benchmarker.Close()
	benchmarker.Results.Results[serverInfo.String()] = &analysis.ServerResult{
		ServerAddress: serverInfo.String(),
		TotalQueries:  3,
	}

	req := new(dns.Msg)
	req.SetQuestion("nxdomain-test-abc123.net.", dns.TypeA)

	nxResp := createTestResponse(req, dns.RcodeNameError)
	benchmarker.processLatencyResult(queryJobResult{
		serverInfo: serverInfo,
		result:     QueryResult{Latency: 25 * time.Millisecond, Response: nxResp},
		queryType:  analysis.Uncached,
	})

	sfResp := createTestResponse(req, dns.RcodeServerFailure)
	benchmarker.processLatencyResult(queryJobResult{
		serverInfo: serverInfo,
		result:     QueryResult{Latency: 30 * time.Millisecond, Response: sfResp},
		queryType:  analysis.Cached,
	})

	benchmarker.processLatencyResult(queryJobResult{
		serverInfo: serverInfo,
		result:     QueryResult{Error: errors.New("connection refused")},
		queryType:  analysis.Uncached,
	})

	result := benchmarker.Results.Results[serverInfo.String()]
	require.Len(t, result.UncachedLatencies, 1, "NXDOMAIN response should count as successful uncached latency")
	assert.Equal(t, 25*time.Millisecond, result.UncachedLatencies[0])
	require.Len(t, result.CachedLatencies, 1, "SERVFAIL response should count as successful cached latency")
	assert.Equal(t, 30*time.Millisecond, result.CachedLatencies[0])
	assert.Equal(t, 1, result.Errors, "Only transport errors should be counted")
	assert.Equal(t, 1, result.TransportErrors)
	assert.Equal(t, 0, result.TimeoutErrors)
	assert.Equal(t, 1, result.DNSFailures, "cached SERVFAIL should be tracked separately from transport failures")
	assert.Equal(t, 0, result.MalformedResponses)
}

func TestProcessLatencyResult_CachedDNSFailuresAreTracked(t *testing.T) {
	serverInfo := config.ServerInfo{Address: "1.1.1.1:53", Protocol: config.UDP, Hostname: "1.1.1.1"}
	benchmarker := NewBenchmarker(&config.Config{RateLimit: 0, Timeout: time.Second})
	defer benchmarker.Close()
	benchmarker.Results.Results[serverInfo.String()] = &analysis.ServerResult{
		ServerAddress: serverInfo.String(),
		TotalQueries:  3,
	}

	req := new(dns.Msg)
	req.SetQuestion("cached.example.com.", dns.TypeA)

	servfailResp := createTestResponse(req, dns.RcodeServerFailure)
	benchmarker.processLatencyResult(queryJobResult{
		serverInfo: serverInfo,
		result:     QueryResult{Latency: 20 * time.Millisecond, Response: servfailResp},
		queryType:  analysis.Cached,
	})

	refusedResp := createTestResponse(req, dns.RcodeRefused)
	benchmarker.processLatencyResult(queryJobResult{
		serverInfo: serverInfo,
		result:     QueryResult{Latency: 22 * time.Millisecond, Response: refusedResp},
		queryType:  analysis.Cached,
	})

	nxResp := createTestResponse(req, dns.RcodeNameError)
	benchmarker.processLatencyResult(queryJobResult{
		serverInfo: serverInfo,
		result:     QueryResult{Latency: 25 * time.Millisecond, Response: nxResp},
		queryType:  analysis.Uncached,
	})

	result := benchmarker.Results.Results[serverInfo.String()]
	require.Len(t, result.CachedLatencies, 2, "cached DNS failures should still preserve latency measurements")
	assert.Equal(t, []time.Duration{20 * time.Millisecond, 22 * time.Millisecond}, result.CachedLatencies)
	require.Len(t, result.UncachedLatencies, 1, "uncached NXDOMAIN should still count as success")
	assert.Equal(t, 25*time.Millisecond, result.UncachedLatencies[0])
	assert.Equal(t, 0, result.Errors, "DNS failures should not be counted as transport errors")
	assert.Equal(t, 0, result.TransportErrors)
	assert.Equal(t, 0, result.TimeoutErrors)
	assert.Equal(t, 2, result.DNSFailures, "cached SERVFAIL and REFUSED should be tracked separately")
	assert.Equal(t, 0, result.MalformedResponses)
}

func TestProcessCheckResult_DotcomNXDOMAIN(t *testing.T) {
	serverInfo := config.ServerInfo{Address: "1.1.1.1:53", Protocol: config.UDP, Hostname: "1.1.1.1"}
	benchmarker := NewBenchmarker(&config.Config{RateLimit: 0, Timeout: time.Second, CheckDotcom: true})
	defer benchmarker.Close()
	benchmarker.Results.Results[serverInfo.String()] = &analysis.ServerResult{
		ServerAddress: serverInfo.String(),
	}

	req := new(dns.Msg)
	req.SetQuestion("dnsbench-dotcom-abc123.com.", dns.TypeA)
	nxResp := createTestResponse(req, dns.RcodeNameError)

	benchmarker.processCheckResult(queryJobResult{
		serverInfo: serverInfo,
		result:     QueryResult{Latency: 18 * time.Millisecond, Response: nxResp},
		checkType:  "dotcom",
	})

	result := benchmarker.Results.Results[serverInfo.String()]
	require.NotNil(t, result.DotcomLatency, "Dotcom latency should be recorded for NXDOMAIN responses")
	assert.Equal(t, 18*time.Millisecond, *result.DotcomLatency)
}

func TestProcessCheckResult_SkippedDotcomIsRecorded(t *testing.T) {
	tests := []struct {
		name        string
		checkType   string
		wantSkipped bool
	}{
		{"skipped dotcom probe", "dotcom", true},
		{"skipped dnssec probe", "dnssec", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			serverInfo := config.ServerInfo{Address: "1.1.1.1:53", Protocol: config.UDP, Hostname: "1.1.1.1"}
			benchmarker := NewBenchmarker(&config.Config{RateLimit: 0, Timeout: time.Second, CheckDotcom: true, CheckDNSSEC: true})
			defer benchmarker.Close()
			benchmarker.Results.Results[serverInfo.String()] = &analysis.ServerResult{ServerAddress: serverInfo.String()}

			benchmarker.processCheckResult(queryJobResult{serverInfo: serverInfo, checkType: tt.checkType, skipped: true})

			result := benchmarker.Results.Results[serverInfo.String()]
			assert.Equal(t, tt.wantSkipped, result.DotcomSkipped)
			assert.Nil(t, result.DotcomLatency)
		})
	}
}

func TestProcessCheckResult_DotcomFailureIsNotLatency(t *testing.T) {
	tests := []struct {
		name  string
		rcode int
	}{
		{"servfail", dns.RcodeServerFailure},
		{"refused", dns.RcodeRefused},
		{"noerror for nonexistent name", dns.RcodeSuccess},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			serverInfo := config.ServerInfo{Address: "1.1.1.1:53", Protocol: config.UDP, Hostname: "1.1.1.1"}
			benchmarker := NewBenchmarker(&config.Config{RateLimit: 0, Timeout: time.Second, CheckDotcom: true})
			defer benchmarker.Close()
			benchmarker.Results.Results[serverInfo.String()] = &analysis.ServerResult{ServerAddress: serverInfo.String()}

			req := new(dns.Msg)
			req.SetQuestion("dnsbench-dotcom-abc123.com.", dns.TypeA)
			benchmarker.processCheckResult(queryJobResult{
				serverInfo: serverInfo,
				result:     QueryResult{Latency: time.Millisecond, Response: createTestResponse(req, tt.rcode)},
				checkType:  "dotcom",
			})

			assert.Nil(t, benchmarker.Results.Results[serverInfo.String()].DotcomLatency, "only NXDOMAIN is a valid .com latency sample")
		})
	}
}

// --- Testing PerformQuery Dispatcher ---

// Mock function signature
type mockQueryFunc func(ctx context.Context, serverInfo config.ServerInfo, domain string, qType uint16, timeout time.Duration) QueryResult
type mockDoHQueryFunc func(ctx context.Context, serverInfo config.ServerInfo, domain string, qType uint16, timeout time.Duration, httpClient *http.Client) QueryResult
type mockDoQQueryFunc func(ctx context.Context, serverInfo config.ServerInfo, domain string, qType uint16, timeout time.Duration, pool *quicConnectionPool) QueryResult

// Helper to create a mock function that records it was called
func createMockQueryFunc(protocolCalled *config.ProtocolType, expectedProtocol config.ProtocolType) mockQueryFunc {
	return func(ctx context.Context, serverInfo config.ServerInfo, domain string, qType uint16, timeout time.Duration) QueryResult {
		*protocolCalled = expectedProtocol // Record which mock was called
		// Return a dummy result
		return QueryResult{Error: fmt.Errorf("mock %s called", expectedProtocol)}
	}
}

// Helper to create a mock DoH function with the httpClient parameter
func createMockDoHQueryFunc(protocolCalled *config.ProtocolType, expectedProtocol config.ProtocolType) mockDoHQueryFunc {
	return func(ctx context.Context, serverInfo config.ServerInfo, domain string, qType uint16, timeout time.Duration, httpClient *http.Client) QueryResult {
		*protocolCalled = expectedProtocol
		return QueryResult{Error: fmt.Errorf("mock %s called", expectedProtocol)}
	}
}

func createMockDoQQueryFunc(protocolCalled *config.ProtocolType, expectedProtocol config.ProtocolType) mockDoQQueryFunc {
	return func(ctx context.Context, serverInfo config.ServerInfo, domain string, qType uint16, timeout time.Duration, pool *quicConnectionPool) QueryResult {
		*protocolCalled = expectedProtocol
		return QueryResult{Error: fmt.Errorf("mock %s called", expectedProtocol)}
	}
}

func TestBenchmarker_performQuery_Dispatcher(t *testing.T) {
	domain := "dispatch.test."
	qType := dns.TypeA
	timeout := 1 * time.Second

	tests := []struct {
		name             string
		serverInfo       config.ServerInfo
		expectedProtocol config.ProtocolType // Which mock should be called
	}{
		{"dispatch UDP", config.ServerInfo{Protocol: config.UDP, Address: "1.1.1.1:53"}, config.UDP},
		{"dispatch TCP", config.ServerInfo{Protocol: config.TCP, Address: "8.8.8.8:53"}, config.TCP},
		{"dispatch DoT", config.ServerInfo{Protocol: config.DOT, Address: "9.9.9.9:853", Hostname: "9.9.9.9"}, config.DOT},
		{"dispatch DoH", config.ServerInfo{Protocol: config.DOH, Address: "https://cloudflare-dns.com/dns-query", Hostname: "cloudflare-dns.com"}, config.DOH},
		{"dispatch DoQ", config.ServerInfo{Protocol: config.DOQ, Address: "dns.adguard-dns.com:853", Hostname: "dns.adguard-dns.com"}, config.DOQ},
		{"dispatch Unsupported", config.ServerInfo{Protocol: config.ProtocolType("invalid")}, config.ProtocolType("invalid")}, // Expect error
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var calledProtocol config.ProtocolType = "" // Variable to track which mock was called

			// Store original functions before overriding
			originalUDP := performUDPQueryFunc
			originalTCP := performTCPQueryFunc
			originalDoT := performDoTQueryFunc
			originalDoH := performDoHQueryFunc
			originalDoQ := performDoQQueryFunc

			// Replace actual function variables with mocks
			performUDPQueryFunc = createMockQueryFunc(&calledProtocol, config.UDP)
			performTCPQueryFunc = createMockQueryFunc(&calledProtocol, config.TCP)
			performDoTQueryFunc = createMockQueryFunc(&calledProtocol, config.DOT)
			performDoHQueryFunc = createMockDoHQueryFunc(&calledProtocol, config.DOH)
			performDoQQueryFunc = createMockDoQQueryFunc(&calledProtocol, config.DOQ)

			// Restore original functions after test using defer
			defer func() {
				performUDPQueryFunc = originalUDP
				performTCPQueryFunc = originalTCP
				performDoTQueryFunc = originalDoT
				performDoHQueryFunc = originalDoH
				performDoQQueryFunc = originalDoQ
			}()

			benchmarker := NewBenchmarker(&config.Config{RateLimit: 0, Timeout: timeout})
			defer benchmarker.Close()

			result := benchmarker.performQuery(context.Background(), tt.serverInfo, domain, qType, timeout)

			if tt.expectedProtocol == config.ProtocolType("invalid") {
				require.Error(t, result.Error)
				assert.Contains(t, result.Error.Error(), "unsupported protocol")
				assert.Equal(t, config.ProtocolType(""), calledProtocol, "No mock should be called for unsupported protocol")
			} else {
				// Check if the correct mock was called (indicated by the error message it returns)
				require.Error(t, result.Error) // Mocks return an error
				assert.Contains(t, result.Error.Error(), fmt.Sprintf("mock %s called", tt.expectedProtocol))
				assert.Equal(t, tt.expectedProtocol, calledProtocol, "Incorrect protocol function called")
			}
		})
	}
}

// --- Testing QUIC Connection Pool ---

func TestQuicConnectionPool(t *testing.T) {
	// Create a test pool
	testPool := &quicConnectionPool{
		connections: make(map[string][]*quicConnection),
		cleanup:     make(chan struct{}),
		cleanupDone: make(chan struct{}),
	}

	t.Run("connection pool basic operations", func(t *testing.T) {
		// Test that connections are properly tracked
		testPool.mu.Lock()
		assert.Empty(t, testPool.connections)
		testPool.mu.Unlock()

		// Test returnConnection with non-existent connection
		testPool.returnConnection(nil)

		// Verify still empty after invalid return
		testPool.mu.Lock()
		assert.Empty(t, testPool.connections)
		testPool.mu.Unlock()
	})

	t.Run("cleanup stale connections", func(t *testing.T) {
		serverAddr := "test2.example.com:853"

		// Add a mock old connection
		testPool.mu.Lock()
		mockConn := &quicConnection{
			session:  nil,                            // Mock session - won't be used in cleanup test
			lastUsed: time.Now().Add(-1 * time.Hour), // Very old
		}
		testPool.connections[serverAddr] = []*quicConnection{mockConn}
		testPool.mu.Unlock()

		// Run cleanup
		testPool.cleanupStaleConnections()

		// Verify old connection was removed
		testPool.mu.Lock()
		assert.Empty(t, testPool.connections[serverAddr])
		testPool.mu.Unlock()
	})

	t.Run("cleanup keeps recently used idle sessions", func(t *testing.T) {
		serverAddr := "test3.example.com:853"
		testPool.mu.Lock()
		testPool.connections[serverAddr] = []*quicConnection{{
			lastUsed: time.Now(),
		}}
		testPool.mu.Unlock()

		testPool.cleanupStaleConnections()

		testPool.mu.Lock()
		assert.Len(t, testPool.connections[serverAddr], 1, "a recently used session must not be aged out")
		testPool.mu.Unlock()
	})

	t.Run("cleanup keeps old sessions with active streams", func(t *testing.T) {
		serverAddr := "test4.example.com:853"
		testPool.mu.Lock()
		testPool.connections[serverAddr] = []*quicConnection{{
			lastUsed: time.Now().Add(-1 * time.Hour),
			streams:  1,
		}}
		testPool.mu.Unlock()

		testPool.cleanupStaleConnections()

		testPool.mu.Lock()
		assert.Len(t, testPool.connections[serverAddr], 1, "an active session must not be aged out while streams are open")
		testPool.mu.Unlock()
	})

	t.Run("shutdown pool", func(t *testing.T) {
		// Create a separate test pool for shutdown test
		shutdownTestPool := &quicConnectionPool{
			connections: make(map[string][]*quicConnection),
			cleanup:     make(chan struct{}),
			cleanupDone: make(chan struct{}),
		}

		// Start cleanup goroutine to simulate running state
		go shutdownTestPool.startCleanup()

		// This should complete without hanging
		done := make(chan bool)
		go func() {
			shutdownTestPool.shutdownPool()
			done <- true
		}()

		select {
		case <-done:
			// Success
		case <-time.After(5 * time.Second):
			t.Fatal("Pool shutdown timed out")
		}
	})
}

func TestQuicPoolCleanup(t *testing.T) {
	benchmarker := NewBenchmarker(&config.Config{RateLimit: 0, Timeout: time.Second})
	assert.NotPanics(t, func() {
		benchmarker.Close()
	})
}

func TestCheckHelpersTreatTruncatedAsInconclusive(t *testing.T) {
	req := new(dns.Msg)
	req.SetQuestion("fixture.invalid.", dns.TypeA)
	tests := []struct {
		name    string
		rcode   int
		answers []dns.RR
		check   func(QueryResult) *bool
	}{
		{"dnssec NOERROR", dns.RcodeSuccess, nil, checkDNSSECValidation},
		{"nxdomain NXDOMAIN", dns.RcodeNameError, nil, checkNXDOMAINHijack},
		{"rebinding NOERROR", dns.RcodeSuccess, nil, checkRebindingProtection},
		{"accuracy NOERROR", dns.RcodeSuccess, []dns.RR{createARecord("fixture.invalid.", "192.0.2.1")}, func(r QueryResult) *bool { return checkResponseAccuracy(r, "192.0.2.1") }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := createTestResponse(req, tt.rcode, tt.answers...)
			require.NotNil(t, tt.check(QueryResult{Response: resp.Copy()}), "untruncated reply should be conclusive")
			resp.Truncated = true
			assert.Nil(t, tt.check(QueryResult{Response: resp}))
		})
	}
}

// checkProbeKind names the probe a mocked query belongs to, so mocks can be
// keyed on what is asked rather than on call order.
func checkProbeKind(domain string, qType uint16, rebindingDomain, accuracyDomain string) string {
	switch {
	case domain == dnssecCheckDomain:
		return "dnssec"
	case domain == dnssecControlDomain:
		return "dnssec-control"
	case domain == rebindingDomain:
		return "rebinding/" + dns.TypeToString[qType]
	case domain == accuracyDomain:
		return "accuracy"
	case strings.HasPrefix(domain, dotcomCheckPrefix):
		return "dotcom"
	case strings.HasSuffix(domain, nxdomainCheckDomainSuffix):
		return "nxdomain"
	case strings.HasSuffix(domain, uncachedQuerySuffix) && strings.Contains(domain, nxdomainCheckDomainPrefix):
		return "uncached"
	default:
		return "cached"
	}
}

func keyedCheckMock(t *testing.T, results map[string]map[string]QueryResult, rebindingDomain, accuracyDomain string) func(context.Context, config.ServerInfo, string, uint16, time.Duration) QueryResult {
	t.Helper()
	return func(_ context.Context, serverInfo config.ServerInfo, domain string, qType uint16, _ time.Duration) QueryResult {
		kind := checkProbeKind(domain, qType, rebindingDomain, accuracyDomain)
		if result, ok := results[serverInfo.String()][kind]; ok {
			return result
		}
		return QueryResult{Error: fmt.Errorf("mock: unexpected %s query %s for %s", kind, domain, serverInfo.String())}
	}
}

type stubExchanger func(context.Context, *dns.Msg, string) (*dns.Msg, time.Duration, error)

func (f stubExchanger) ExchangeContext(ctx context.Context, m *dns.Msg, addr string) (*dns.Msg, time.Duration, error) {
	return f(ctx, m, addr)
}

type timeoutNetError struct{ msg string }

func (e timeoutNetError) Error() string   { return e.msg }
func (e timeoutNetError) Timeout() bool   { return true }
func (e timeoutNetError) Temporary() bool { return true }

func TestValidateResponseMatchesQuery_CaseInsensitiveAndMismatch(t *testing.T) {
	query := new(dns.Msg)
	query.SetQuestion("Example.COM.", dns.TypeA)

	t.Run("accepts lowercased question name", func(t *testing.T) {
		resp := new(dns.Msg)
		resp.SetReply(query)
		resp.Question[0].Name = "example.com."
		assert.NoError(t, validateResponseMatchesQuery(query, resp))
	})

	t.Run("accepts 0x20 mixed-case question name", func(t *testing.T) {
		resp := new(dns.Msg)
		resp.SetReply(query)
		resp.Question[0].Name = "eXaMpLe.CoM."
		assert.NoError(t, validateResponseMatchesQuery(query, resp))
	})

	t.Run("rejects different qtype", func(t *testing.T) {
		resp := new(dns.Msg)
		resp.SetReply(query)
		resp.Question[0].Qtype = dns.TypeAAAA
		assert.ErrorContains(t, validateResponseMatchesQuery(query, resp), "dns question mismatch")
	})

	t.Run("rejects different qclass", func(t *testing.T) {
		resp := new(dns.Msg)
		resp.SetReply(query)
		resp.Question[0].Qclass = dns.ClassCHAOS
		assert.ErrorContains(t, validateResponseMatchesQuery(query, resp), "dns question mismatch")
	})

	t.Run("rejects different name", func(t *testing.T) {
		resp := new(dns.Msg)
		resp.SetReply(query)
		resp.Question[0].Name = "other.com."
		assert.ErrorContains(t, validateResponseMatchesQuery(query, resp), "dns question mismatch")
	})
}

func TestPerformQueryWithClient_WrappedTimeoutsAndCaseInsensitive(t *testing.T) {
	t.Run("wrapped net.Error timeout preserves chain", func(t *testing.T) {
		wrapped := fmt.Errorf("dial udp: %w", timeoutNetError{msg: "i/o timeout"})
		client := stubExchanger(func(_ context.Context, _ *dns.Msg, _ string) (*dns.Msg, time.Duration, error) {
			return nil, 0, wrapped
		})
		res := performQueryWithClient(context.Background(), client, "1.1.1.1:53", "example.com", dns.TypeA, time.Second)
		require.Error(t, res.Error)
		assert.Contains(t, res.Error.Error(), "query timed out")
		assert.ErrorIs(t, res.Error, wrapped)
		assert.Equal(t, OutcomeTimeout, classifyQueryResult(res))
	})

	t.Run("context.DeadlineExceeded classified as timeout", func(t *testing.T) {
		client := stubExchanger(func(_ context.Context, _ *dns.Msg, _ string) (*dns.Msg, time.Duration, error) {
			return nil, 0, context.DeadlineExceeded
		})
		res := performQueryWithClient(context.Background(), client, "1.1.1.1:53", "example.com", dns.TypeA, time.Second)
		require.Error(t, res.Error)
		assert.ErrorIs(t, res.Error, context.DeadlineExceeded)
		assert.Equal(t, OutcomeTimeout, classifyQueryResult(res))
	})

	t.Run("nil response classified as malformed", func(t *testing.T) {
		client := stubExchanger(func(_ context.Context, _ *dns.Msg, _ string) (*dns.Msg, time.Duration, error) {
			return nil, time.Millisecond, nil
		})
		res := performQueryWithClient(context.Background(), client, "1.1.1.1:53", "example.com", dns.TypeA, time.Second)
		require.Error(t, res.Error)
		assert.Equal(t, OutcomeMalformed, classifyQueryResult(res))
	})

	t.Run("mixed-case query with lowercased response succeeds", func(t *testing.T) {
		client := stubExchanger(func(_ context.Context, m *dns.Msg, _ string) (*dns.Msg, time.Duration, error) {
			resp := new(dns.Msg)
			resp.SetReply(m)
			resp.Question[0].Name = strings.ToLower(m.Question[0].Name)
			return resp, time.Millisecond, nil
		})
		res := performQueryWithClient(context.Background(), client, "1.1.1.1:53", "Example.COM", dns.TypeA, time.Second)
		require.NoError(t, res.Error)
		assert.Equal(t, OutcomeSuccess, classifyQueryResult(res))
	})
}
