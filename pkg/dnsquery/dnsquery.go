package dnsquery

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/time/rate"

	"github.com/taihen/dns-benchmark/pkg/analysis"
	"github.com/taihen/dns-benchmark/pkg/config"
)

// uncachedQuerySuffix is the zone for random uncached latency names. Those
// names reuse nxdomainCheckDomainPrefix as their label prefix, so changing
// that prefix also changes the latency query names.
const uncachedQuerySuffix = ".net."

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

// Run performs the benchmark against the configured servers. Cancelling ctx
// stops the benchmark early; results collected so far remain valid, with the
// unattempted queries recorded as skipped.
func (b *Benchmarker) Run(ctx context.Context) *analysis.BenchmarkResults {
	servers := b.Config.Servers
	b.Results = analysis.NewBenchmarkResults()
	b.evidence = map[string]*checkEvidence{}
	b.Results.Metadata.StartedAt = time.Now().UTC()
	b.Results.Metadata.RequestedQueries = b.Config.NumQueries

	// Initialize Results map
	for _, server := range servers {
		b.Results.Results[server.String()] = &analysis.ServerResult{
			ServerAddress: server.AddressString(),
			Protocol:      server.Protocol.Label(),
			Metadata:      server.Metadata,
			Checks:        initialCheckStates(b.Config, server),
		}
	}

	checkJobs := b.prepareCheckJobs(servers)
	if b.ProgressWriter != nil {
		numCached, numUncached := calculateLatencyQueryCounts(b.Config.NumQueries)
		totalJobs := len(servers)*(numCached+numUncached) + len(checkJobs)
		b.progress = newProgressTracker(b.ProgressWriter, int64(totalJobs))
		defer b.progress.stop()
	}

	// Warm up, then run the latency benchmark
	b.Results.Metadata.WarmupQueries = b.warmUp(ctx, servers)
	b.runLatencyBenchmark(ctx, servers)

	// Run Specific Checks Concurrently
	b.runCheckJobs(ctx, servers, checkJobs)

	b.Results.Metadata.Interrupted = ctx.Err() != nil
	for _, r := range b.Results.Results {
		b.Results.Metadata.Skipped += r.Skipped
	}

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

	recordExtendedDNSErrors(serverResult, res.result.Response)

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

func recordExtendedDNSErrors(serverResult *analysis.ServerResult, response *dns.Msg) {
	if response == nil {
		return
	}
	opt := response.IsEdns0()
	if opt == nil {
		return
	}
	policyResponse := false
	for _, option := range opt.Option {
		ede, ok := option.(*dns.EDNS0_EDE)
		if !ok {
			continue
		}
		serverResult.ExtendedDNSErrors = append(serverResult.ExtendedDNSErrors, ede.InfoCode)
		if ede.InfoCode >= 15 && ede.InfoCode <= 18 {
			policyResponse = true
		}
	}
	if policyResponse {
		serverResult.PolicyResponses++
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
	res := queryJobResult{
		serverInfo: job.serverInfo,
		queryType:  job.queryType,
		checkType:  job.checkType,
		qType:      job.qType,
	}

	if ctx.Err() != nil {
		res.skipped = true
		return res
	}
	if err := b.Limiter.Wait(ctx); err != nil {
		if ctx.Err() != nil {
			res.skipped = true
			return res
		}
		res.result = QueryResult{Error: fmt.Errorf("rate limiter wait failed: %w", err)}
		return res
	}
	queryResult := b.performQuery(ctx, job.serverInfo, job.domain, job.qType, b.Config.Timeout)
	if queryResult.Error != nil && ctx.Err() != nil {
		// Query was aborted by cancellation, not by the server.
		res.skipped = true
		return res
	}
	res.result = queryResult
	return res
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
