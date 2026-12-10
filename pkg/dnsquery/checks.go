package dnsquery

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/miekg/dns"

	"github.com/taihen/dns-benchmark/pkg/analysis"
	"github.com/taihen/dns-benchmark/pkg/config"
)

const (
	dnssecCheckDomain = "dnssec-failed.org."
	// dnssecControlDomain is a long-standing correctly signed zone. Validating
	// resolvers answer it normally, so it separates DNSSEC validation failures
	// from resolvers that return SERVFAIL for everything.
	dnssecControlDomain = "ietf.org."
	// nxdomainCheckDomainPrefix is used for both NXDOMAIN hijack probes and
	// random uncached latency names in dnsquery.go.
	nxdomainCheckDomainPrefix = "nxdomain-test-"
	nxdomainCheckDomainSuffix = ".invalid."

	dotcomCheckPrefix = "dnsbench-dotcom-"
	dotcomCheckSuffix = ".com."
)

// rebindingProbeTypes are the record types queried for the rebinding domain.
var rebindingProbeTypes = []uint16{dns.TypeA, dns.TypeAAAA}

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

func initialCheckStates(cfg *config.Config, server config.ServerInfo) map[string]analysis.CheckState {
	checks := map[string]analysis.CheckState{}
	for name, enabled := range map[string]bool{"dnssec": cfg.CheckDNSSEC, "nxdomain": cfg.CheckNXDOMAIN, "rebinding": cfg.CheckRebinding, "accuracy": cfg.AccuracyCheckFile != "", "dotcom": cfg.CheckDotcom} {
		checks[name] = analysis.NotApplicable
		if enabled {
			checks[name] = analysis.Inconclusive
		}
	}
	checks["filtering"] = analysis.NotApplicable
	if cfg.CheckFiltering && len(server.FilteringProbeDomains) > 0 {
		checks["filtering"] = analysis.Inconclusive
	}
	return checks
}

func boolPtr(value bool) *bool {
	return &value
}

// boolFromState maps a check state to the legacy *bool compatibility value.
func boolFromState(state analysis.CheckState) *bool {
	switch state {
	case analysis.Pass:
		return boolPtr(true)
	case analysis.Fail:
		return boolPtr(false)
	default:
		return nil
	}
}

// combineProbeStates merges per-domain probe states. Any observed Fail is
// conclusive even when other probes are missing or inconclusive; Pass requires
// all expected probes to pass.
func combineProbeStates(states []analysis.CheckState, expected int) analysis.CheckState {
	state := analysis.Pass
	for _, s := range states {
		if s == analysis.Fail {
			return analysis.Fail
		}
		if s == analysis.Inconclusive {
			state = s
		}
	}
	if len(states) < expected {
		return analysis.Inconclusive
	}
	return state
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

// runCheckJobs runs DNSSEC, NXDOMAIN, Rebinding, Accuracy, Filtering and Dotcom checks.
func (b *Benchmarker) runCheckJobs(ctx context.Context, servers []config.ServerInfo, checkJobsList []queryJob) {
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
	switch {
	case value == nil:
		serverResult.NXDOMAINInconclusive = true
	case *value:
		serverResult.HijacksNXDOMAIN = boolPtr(true)
	case serverResult.HijacksNXDOMAIN == nil && serverResult.NXDOMAINProbes >= 2 && !serverResult.NXDOMAINInconclusive:
		serverResult.HijacksNXDOMAIN = boolPtr(false)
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
