package output

import (
	"fmt"
	"io"
	"maps"
	"slices"

	"github.com/taihen/dns-benchmark/pkg/analysis"
	"github.com/taihen/dns-benchmark/pkg/config"
)

// printSummary prints recommendations. Catalogue endpoints are ranked across
// providers within each RankingGroup (transport and IP family), and each line
// names the winner's filtering policy so the trade-off stays visible. Where at
// least two catalogue endpoints share a ComparisonGroup (matching policy, roles,
// ECS, transport and IP family), the fastest like-for-like endpoint is also
// reported; single-member policy groups are omitted because they compare
// nothing. Endpoints without catalogue metadata (-f entries and system DNS) are
// summarised together with the original single "Conclusion"; a run made only of
// such endpoints prints exactly that.
func printSummary(writer io.Writer, results []*analysis.ServerResult, cfg *config.Config) {
	unverifiedRebinding := rebindingUnverified(results, cfg)
	if unverifiedRebinding {
		// Every server is inconclusive for the same run-level reason, so one
		// note at the end replaces a rebinding warning per server in every group.
		withoutRebinding := *cfg
		withoutRebinding.CheckRebinding = false
		cfg = &withoutRebinding
	}

	rankingGroups := map[string][]*analysis.ServerResult{}
	policyGroups := map[string][]*analysis.ServerResult{}
	var uncatalogued []*analysis.ServerResult
	for _, res := range results {
		if res.CatalogVersion == "" {
			uncatalogued = append(uncatalogued, res)
			continue
		}
		rankingGroups[res.RankingGroup()] = append(rankingGroups[res.RankingGroup()], res)
		policyGroups[res.ComparisonGroup()] = append(policyGroups[res.ComparisonGroup()], res)
	}

	if len(rankingGroups) == 0 {
		printConclusion(writer, "\n--- Conclusion ---", uncatalogued, cfg)
	} else {
		printCatalogSummary(writer, rankingGroups, policyGroups, uncatalogued, cfg)
	}

	if unverifiedRebinding {
		_, _ = fmt.Fprintf(writer, "Note: no tested server passed the private answer for %s through, so the test domain is unverified and rebinding protection is inconclusive for every server. Include a resolver without rebinding protection to confirm it.\n", cfg.RebindingDomain)
	}
	if !cfg.Verbose && anyInconclusive(results, cfg) {
		_, _ = fmt.Fprintln(writer, "Note: inconclusive checks got no usable answer (timeout, SERVFAIL, REFUSED, truncation or an interrupted run); run with -v for per-probe details.")
	}
}

func printCatalogSummary(
	writer io.Writer,
	rankingGroups map[string][]*analysis.ServerResult,
	policyGroups map[string][]*analysis.ServerResult,
	uncatalogued []*analysis.ServerResult,
	cfg *config.Config,
) {
	_, _ = fmt.Fprintln(writer, "\n--- Recommendations by transport and IP family ---")
	for _, key := range slices.Sorted(maps.Keys(rankingGroups)) {
		group := rankingGroups[key]
		best := findBestServer(group, cfg)
		if best != nil {
			_, _ = fmt.Fprintf(writer, "Fastest %s: %s (%s, policy %s), %s, score %s\n", key, best.Provider, best.Profile, best.FilteringPolicy, best.ServerAddress, formatScore(best.Score))
		} else {
			_, _ = fmt.Fprintf(writer, "No rankable server for %s.\n", key)
		}
		printServerWarnings(writer, group, best, cfg)
	}

	headerPrinted := false
	for _, key := range slices.Sorted(maps.Keys(policyGroups)) {
		group := policyGroups[key]
		if len(group) < 2 {
			continue
		}
		best := findBestServer(group, cfg)
		if best == nil {
			continue
		}
		if !headerPrinted {
			_, _ = fmt.Fprintln(writer, "\n--- Fastest within matching policy groups ---")
			headerPrinted = true
		}
		_, _ = fmt.Fprintf(writer, "Fastest %s: %s (%s), %s, score %s\n", key, best.Provider, best.Profile, best.ServerAddress, formatScore(best.Score))
	}

	printConclusion(writer, "\n--- Conclusion (system and custom endpoints, no catalogue policy) ---", uncatalogued, cfg)
}

// printConclusion prints the recommendation block under the given heading.
func printConclusion(writer io.Writer, heading string, results []*analysis.ServerResult, cfg *config.Config) {
	if len(results) == 0 {
		return
	}

	_, _ = fmt.Fprintln(writer, heading)

	bestServer := findBestServer(results, cfg)

	// Report best server results
	if bestServer != nil {
		if bestServer.Protocol != "" {
			_, _ = fmt.Fprintf(writer, "Recommended server: %s using %s protocol\n", bestServer.ServerAddress, bestServer.Protocol)
		} else {
			_, _ = fmt.Fprintf(writer, "Recommended server: %s\n", bestServer.ServerAddress)
		}
		_, _ = fmt.Fprintf(writer, "  Composite Score:      %s\n", formatScore(bestServer.Score))
		_, _ = fmt.Fprintf(writer, "  Avg Uncached Latency: %s (StdDev: %s)\n",
			formatLatency(bestServer.AvgUncachedLatency, len(bestServer.UncachedLatencies) > 0),
			formatLatency(bestServer.StdDevUncachedLatency, len(bestServer.UncachedLatencies) > 1))
		_, _ = fmt.Fprintf(writer, "  Avg Cached Latency:   %s (StdDev: %s)\n",
			formatLatency(bestServer.AvgCachedLatency, len(bestServer.CachedLatencies) > 0),
			formatLatency(bestServer.StdDevCachedLatency, len(bestServer.CachedLatencies) > 1))
		if cfg.CheckDotcom && bestServer.DotcomLatency != nil {
			_, _ = fmt.Fprintf(writer, "  .com Latency:         %s\n", formatDurationPointer(bestServer.DotcomLatency))
		}
		_, _ = fmt.Fprintf(writer, "  Reliability: %.1f%%\n", bestServer.Reliability)
	} else {
		_, _ = fmt.Fprintln(writer, "Could not determine a recommended server with a rankable composite score.")
		// TODO: Optionally report the most reliable server regardless of other criteria if no 'best' is found.
	}

	// Report warnings for other servers
	printServerWarnings(writer, results, bestServer, cfg)

	_, _ = fmt.Fprintln(writer, "Note: Results are based on a snapshot in time and your current network conditions.")
}

// findBestServer returns the recommended server: the eligible server with the
// lowest composite Score. Reliability and DNS-failure rate are already folded
// into Score. Two hard gates apply: accuracy (when -accuracy-file is set) and
// the .com probe (when -dotcom is set). A failed or inconclusive .com probe
// already makes Score +Inf, but a probe skipped by cancellation is left out of
// Score, so the gate is what keeps an unverified server from being
// recommended. Unrankable servers (+Inf score) are skipped. Returns nil if no
// eligible server exists.
func findBestServer(results []*analysis.ServerResult, cfg *config.Config) *analysis.ServerResult {
	var bestServer *analysis.ServerResult
	for _, res := range results {
		if cfg.AccuracyCheckFile != "" && (res.IsAccurate == nil || !*res.IsAccurate) {
			continue // accuracy gate: skip inaccurate/inconclusive
		}
		if cfg.CheckDotcom && res.DotcomLatency == nil {
			continue // .com gate: skip failed/inconclusive
		}
		if !isRankableScore(res.Score) {
			continue // unrankable
		}
		if bestServer == nil || res.Score < bestServer.Score {
			bestServer = res
		}
	}
	return bestServer
}

func printServerWarnings(writer io.Writer, results []*analysis.ServerResult, bestServer *analysis.ServerResult, cfg *config.Config) {
	const reliabilityThreshold = 99.0
	otherIssues := false
	others := 0
	for _, res := range results {
		isBest := res == bestServer
		if !isBest {
			others++
		}

		warningPrefix := fmt.Sprintf("Warning (%s):", res.ServerAddress)
		if isBest {
			warningPrefix = fmt.Sprintf("Warning (recommended, %s):", res.ServerAddress)
		}
		warn := func(format string, args ...any) {
			_, _ = fmt.Fprintf(writer, "%s "+format+"\n", append([]any{warningPrefix}, args...)...)
			if !isBest {
				otherIssues = true
			}
		}
		attempted := res.TotalQueries - res.Skipped
		if attempted > 0 && res.Reliability < reliabilityThreshold {
			warn("Low reliability (%.1f%%).", res.Reliability)
		}
		if res.DNSFailures > 0 {
			warn("Returned %d unexpected DNS failure responses during latency probes.", res.DNSFailures)
		}
		if cfg.CheckNXDOMAIN && res.HijacksNXDOMAIN != nil && *res.HijacksNXDOMAIN {
			warn("Appears to hijack NXDOMAIN responses.")
		}
		if cfg.CheckNXDOMAIN && res.Checks["nxdomain"] == analysis.Inconclusive {
			warn("NXDOMAIN check was inconclusive.")
		}
		if cfg.CheckRebinding && res.BlocksRebinding != nil && !*res.BlocksRebinding {
			warn("Allows responses with private IPs (rebinding risk).")
		}
		if cfg.CheckRebinding && res.Checks["rebinding"] == analysis.Inconclusive {
			warn("Rebinding check was inconclusive.")
		}
		if cfg.CheckDNSSEC && res.Checks["dnssec"] == analysis.Fail {
			warn("Does not validate DNSSEC (accepted a deliberately broken signature).")
		}
		if cfg.CheckDNSSEC && res.Checks["dnssec"] == analysis.Inconclusive {
			warn("DNSSEC check was inconclusive.")
		}
		if cfg.CheckFiltering && res.Checks["filtering"] == analysis.Fail {
			warn("Did not block the documented filtering probe domains.")
		}
		if cfg.CheckFiltering && res.Checks["filtering"] == analysis.Inconclusive {
			warn("Filtering check was inconclusive.")
		}
		if cfg.AccuracyCheckFile != "" && res.IsAccurate != nil && !*res.IsAccurate {
			warn("Returned inaccurate results for %s.", cfg.AccuracyCheckDomain)
		}
		if cfg.AccuracyCheckFile != "" && res.IsAccurate == nil {
			warn("Accuracy check for %s was inconclusive.", cfg.AccuracyCheckDomain)
		}
		if cfg.CheckDotcom && res.Checks["dotcom"] == analysis.Fail {
			warn(".com probe did not return NXDOMAIN; excluded from recommendation.")
		}
		if cfg.CheckDotcom && res.Checks["dotcom"] == analysis.Inconclusive {
			if res.DotcomSkipped {
				warn(".com probe was not sent before the run was interrupted; excluded from recommendation.")
			} else {
				warn(".com probe was inconclusive; excluded from recommendation.")
			}
		}
	}

	if !otherIssues && bestServer != nil && others > 0 {
		_, _ = fmt.Fprintln(writer, "Other tested servers performed reliably without major issues detected.")
	}
}

// anyInconclusive reports whether any enabled check was inconclusive for any
// server, matching the per-server "inconclusive" warnings.
func anyInconclusive(results []*analysis.ServerResult, cfg *config.Config) bool {
	enabled := map[string]bool{
		"dnssec": cfg.CheckDNSSEC, "nxdomain": cfg.CheckNXDOMAIN, "rebinding": cfg.CheckRebinding,
		"filtering": cfg.CheckFiltering, "accuracy": cfg.AccuracyCheckFile != "", "dotcom": cfg.CheckDotcom,
	}
	for _, res := range results {
		for name, on := range enabled {
			if on && res.Checks[name] == analysis.Inconclusive {
				return true
			}
		}
	}
	return false
}

// rebindingUnverified reports whether the rebinding check ran but no server
// reached a conclusive state, which happens when no tested server passed the
// test domain's private answer through (see dnsquery finalizeRebinding).
func rebindingUnverified(results []*analysis.ServerResult, cfg *config.Config) bool {
	if !cfg.CheckRebinding || len(results) == 0 {
		return false
	}
	for _, res := range results {
		if state := res.Checks["rebinding"]; state == analysis.Pass || state == analysis.Fail {
			return false
		}
	}
	return true
}
