package output

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/taihen/dns-benchmark/pkg/analysis"
	"github.com/taihen/dns-benchmark/pkg/catalog"
	"github.com/taihen/dns-benchmark/pkg/config"
)

// errWriter remembers the first write error so that console output, which is
// written through many Fprintf calls, can report a failure once at the end.
type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) Write(p []byte) (int, error) {
	if e.err != nil {
		return 0, e.err
	}
	n, err := e.w.Write(p)
	if err != nil {
		e.err = err
	}
	return n, err
}

// PrintConsoleResults formats and prints the benchmark results to the given
// writer. It returns the first write error, so a full disk or failed file
// system does not silently produce a truncated report.
func PrintConsoleResults(writer io.Writer, results *analysis.BenchmarkResults, cfg *config.Config) error {
	serverResults := sortedServerResults(results)

	out := &errWriter{w: writer}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)

	if version := catalogVersion(results); version != "" {
		_, _ = fmt.Fprintf(out, "Catalogue: %s; corpus: %s\n", version, results.Metadata.CorpusID)
	}
	header := buildHeader(cfg)
	_, _ = fmt.Fprintln(w, strings.Join(header, "\t"))
	_, _ = fmt.Fprintln(w, strings.Repeat("-\t", len(header)))

	for _, res := range serverResults {
		row := buildRow(res, cfg)
		_, _ = fmt.Fprintln(w, strings.Join(row, "\t"))
	}

	if err := w.Flush(); err != nil {
		return err
	}

	// The summary carries the recommendation and the inconclusive/excluded
	// warnings, so it is written wherever the table goes.
	printSummary(out, serverResults, cfg)
	return out.err
}

// WriteCSVResults formats and writes the benchmark results to the given writer in CSV format.
func WriteCSVResults(writer io.Writer, results *analysis.BenchmarkResults, cfg *config.Config) error {
	serverResults := sortedServerResults(results)

	csvWriter := csv.NewWriter(writer)

	header := buildCSVHeader(cfg)
	if err := csvWriter.Write(header); err != nil {
		return fmt.Errorf("failed to write CSV header: %w", err)
	}

	for _, res := range serverResults {
		row := buildCSVRow(res, cfg)
		if err := csvWriter.Write(row); err != nil {
			return fmt.Errorf("write CSV row for %s: %w", res.ServerAddress, err)
		}
	}
	csvWriter.Flush()
	return csvWriter.Error()
}

// WriteJSONResults formats and writes the benchmark results to the given writer in JSON format.
func WriteJSONResults(writer io.Writer, results *analysis.BenchmarkResults, cfg *config.Config) error {
	serverResults := sortedServerResults(results)

	outputResults := make([]JSONServerResult, 0, len(serverResults))
	for _, res := range serverResults {
		outputResults = append(outputResults, buildJSONResult(res))
	}

	var meta analysis.RunMetadata
	if results != nil {
		meta = results.Metadata
	}
	encoder := json.NewEncoder(writer)
	encoder.SetIndent("", "  ") // Pretty print
	if err := encoder.Encode(JSONReport{SchemaVersion: JSONSchemaVersion, Metadata: meta, Results: outputResults}); err != nil {
		return fmt.Errorf("failed to encode JSON results: %w", err)
	}
	return nil
}

// --- Helper Functions ---

// sortedServerResults extracts and deterministically sorts results for output.
func sortedServerResults(results *analysis.BenchmarkResults) []*analysis.ServerResult {
	if results == nil {
		return nil
	}
	serverResults := slices.Collect(maps.Values(results.Results))
	sortServerResults(serverResults)
	return serverResults
}

// isRankableScore reports whether score is a finite composite score that can
// be ranked and serialized to JSON/CSV/console. NaN and +/-Inf are unrankable.
func isRankableScore(score float64) bool {
	return !math.IsNaN(score) && !math.IsInf(score, 0)
}

// sortServerResults sorts catalogue results by ranking group (transport and IP
// family), then by composite Score ascending within each group (lower is
// better). Endpoints without catalogue metadata keep the original score-only
// ordering and sort ahead of catalogue groups. Unrankable servers (NaN or
// +/-Inf) sort last in their group; ties break by ServerAddress, then
// EndpointID, for deterministic output.
func sortServerResults(results []*analysis.ServerResult) {
	sort.SliceStable(results, func(i, j int) bool {
		if gi, gj := sortGroup(results[i]), sortGroup(results[j]); gi != gj {
			return gi < gj
		}
		si, sj := results[i].Score, results[j].Score
		ri, rj := isRankableScore(si), isRankableScore(sj)
		if ri != rj {
			return ri
		}
		if ri && si != sj {
			return si < sj
		}
		if results[i].ServerAddress != results[j].ServerAddress {
			return results[i].ServerAddress < results[j].ServerAddress
		}
		return results[i].EndpointID < results[j].EndpointID
	})
}

func sortGroup(res *analysis.ServerResult) string {
	if res.CatalogVersion == "" {
		return ""
	}
	return res.RankingGroup()
}

// buildHeader constructs the header row for console output.
// It includes columns for server address, latency metrics, reliability, and optional checks.
func buildHeader(cfg *config.Config) []string {
	header := []string{"DNS Server", "Protocol", "Avg Cached", "StdDev Cached", "Avg Uncached", "StdDev Uncached", "Score", "Reliability"}
	if cfg.CheckFiltering {
		header = append(header, "Filtering")
	}
	if cfg.CheckDotcom {
		header = append(header, ".com Latency")
	}
	if cfg.CheckDNSSEC {
		header = append(header, "DNSSEC")
	}
	if cfg.CheckNXDOMAIN {
		header = append(header, "NXDOMAIN Policy")
	}
	if cfg.CheckRebinding {
		header = append(header, "Rebind Protect")
	}
	if cfg.AccuracyCheckFile != "" {
		header = append(header, "Accuracy")
	}
	return append(header, "Provider", "Profile", "Roles", "IPFamily", "TLSServerName", "FilteringPolicy", "Truncated")
}

// buildRow constructs a data row for console output for a single server result.
// It formats the ServerResult data into a string slice based on the configured checks.
func buildRow(res *analysis.ServerResult, cfg *config.Config) []string {
	row := []string{
		res.ServerAddress,
		res.Protocol,
		formatLatency(res.AvgCachedLatency, len(res.CachedLatencies) > 0),
		formatLatency(res.StdDevCachedLatency, len(res.CachedLatencies) > 1),
		formatLatency(res.AvgUncachedLatency, len(res.UncachedLatencies) > 0),
		formatLatency(res.StdDevUncachedLatency, len(res.UncachedLatencies) > 1),
		formatScore(res.Score),
		formatReliability(res),
	}
	if cfg.CheckFiltering {
		row = append(row, formatCheckState(res.Checks["filtering"]))
	}
	if cfg.CheckDotcom {
		row = append(row, formatDotcom(res))
	}
	if cfg.CheckDNSSEC {
		row = append(row, formatBoolPointer(res.SupportsDNSSEC, "Yes", "No", "Inconclusive"))
	}
	if cfg.CheckNXDOMAIN {
		row = append(row, formatBoolPointer(res.HijacksNXDOMAIN, "Hijacks", "No Hijack", "Inconclusive"))
	}
	if cfg.CheckRebinding {
		row = append(row, formatBoolPointer(res.BlocksRebinding, "Blocks", "Allows", "Inconclusive"))
	}
	if cfg.AccuracyCheckFile != "" {
		row = append(row, formatBoolPointer(res.IsAccurate, "Accurate", "Mismatch", "Inconclusive"))
	}
	return append(row, res.Provider, res.Profile, strings.Join(res.Roles, ";"), res.IPFamily, res.TLSServerName, res.FilteringPolicy, strconv.Itoa(res.TruncatedResponses))
}

// buildCSVHeader constructs the header row for CSV output: the fixed metric
// columns, columns for the enabled checks, then the identity and probe-state
// columns.
func buildCSVHeader(cfg *config.Config) []string {
	header := []string{
		"ServerAddress",
		"Protocol",
		"AvgCachedLatency(ms)", "StdDevCachedLatency(ms)",
		"AvgUncachedLatency(ms)", "StdDevUncachedLatency(ms)",
		"Score(ms)",
		"Reliability(%)",
		"SuccessfulCachedQueries", "SuccessfulUncachedQueries",
		"FailedLatencyQueries", "TimeoutErrors", "TransportErrors", "DNSFailures", "MalformedResponses", "TotalLatencyQueries",
	}
	if cfg.CheckDotcom {
		header = append(header, "DotcomLatency(ms)")
	}
	if cfg.CheckDNSSEC {
		header = append(header, "SupportsDNSSEC")
	}
	if cfg.CheckNXDOMAIN {
		header = append(header, "HijacksNXDOMAIN")
	}
	if cfg.CheckRebinding {
		header = append(header, "BlocksRebinding")
	}
	if cfg.AccuracyCheckFile != "" {
		header = append(header, "IsAccurate")
	}
	return append(header, "Provider", "Profile", "Roles", "EndpointID", "IPFamily", "Transport", "TLSServerName", "CatalogVersion", "FilteringPolicy", "ComparisonGroup", "TruncatedResponses", "PolicyResponses", "DNSSECState", "NXDOMAINState", "RebindingState", "AccuracyState", "FilteringState", "DotcomState", "SkippedQueries")
}

// buildCSVRow constructs a data row for CSV output for a single server result.
// It formats the ServerResult data into a string slice for CSV, including all relevant fields.
func buildCSVRow(res *analysis.ServerResult, cfg *config.Config) []string {
	row := []string{
		res.ServerAddress,
		res.Protocol,
		formatMillisFloat(res.AvgCachedLatency, len(res.CachedLatencies) > 0),
		formatMillisFloat(res.StdDevCachedLatency, len(res.CachedLatencies) > 1),
		formatMillisFloat(res.AvgUncachedLatency, len(res.UncachedLatencies) > 0),
		formatMillisFloat(res.StdDevUncachedLatency, len(res.UncachedLatencies) > 1),
		formatScoreCSV(res.Score),
		fmt.Sprintf("%.1f", res.Reliability),
		strconv.Itoa(len(res.CachedLatencies)),
		strconv.Itoa(len(res.UncachedLatencies)),
		strconv.Itoa(res.Errors),
		strconv.Itoa(res.TimeoutErrors),
		strconv.Itoa(res.TransportErrors),
		strconv.Itoa(res.DNSFailures),
		strconv.Itoa(res.MalformedResponses),
		strconv.Itoa(res.TotalQueries),
	}
	if cfg.CheckDotcom {
		row = append(row, formatMillisFloatPointer(res.DotcomLatency))
	}
	if cfg.CheckDNSSEC {
		row = append(row, formatBoolPointerCSV(res.SupportsDNSSEC))
	}
	if cfg.CheckNXDOMAIN {
		row = append(row, formatBoolPointerCSV(res.HijacksNXDOMAIN))
	}
	if cfg.CheckRebinding {
		row = append(row, formatBoolPointerCSV(res.BlocksRebinding))
	}
	if cfg.AccuracyCheckFile != "" {
		row = append(row, formatBoolPointerCSV(res.IsAccurate))
	}
	return append(row, res.Provider, res.Profile, strings.Join(res.Roles, ";"), res.EndpointID, res.IPFamily, res.Transport, res.TLSServerName, res.CatalogVersion, res.FilteringPolicy, res.ComparisonGroup(), strconv.Itoa(res.TruncatedResponses), strconv.Itoa(res.PolicyResponses), string(res.Checks["dnssec"]), string(res.Checks["nxdomain"]), string(res.Checks["rebinding"]), string(res.Checks["accuracy"]), string(res.Checks["filtering"]), string(res.Checks["dotcom"]), strconv.Itoa(res.Skipped))
}

// JSONServerResult defines the structure for JSON output.
// It specifies how ServerResult data is serialized into JSON format.
type JSONServerResult struct {
	ExtendedDNSErrors []uint16 `json:"extendedDnsErrors"`
	PolicyResponses   int      `json:"policyResponses"`
	catalog.Metadata
	ComparisonGroup           string                         `json:"comparisonGroup"`
	Checks                    map[string]analysis.CheckState `json:"checks"`
	TruncatedResponses        int                            `json:"truncatedResponses"`
	ServerAddress             string                         `json:"serverAddress"`
	Protocol                  string                         `json:"protocol"`
	AvgCachedLatencyMs        *float64                       `json:"avgCachedLatencyMs,omitempty"`
	StdDevCachedLatencyMs     *float64                       `json:"stdDevCachedLatencyMs,omitempty"`
	AvgUncachedLatencyMs      *float64                       `json:"avgUncachedLatencyMs,omitempty"`
	StdDevUncachedLatencyMs   *float64                       `json:"stdDevUncachedLatencyMs,omitempty"`
	DotcomLatencyMs           *float64                       `json:"dotcomLatencyMs,omitempty"`
	ReliabilityPct            float64                        `json:"reliabilityPct"`
	Score                     *float64                       `json:"score"`
	SuccessfulCachedQueries   int                            `json:"successfulCachedQueries"`
	SuccessfulUncachedQueries int                            `json:"successfulUncachedQueries"`
	FailedLatencyQueries      int                            `json:"failedLatencyQueries"`
	Errors                    int                            `json:"errors"` // Deprecated alias for compatibility
	TimeoutErrors             int                            `json:"timeoutErrors"`
	TransportErrors           int                            `json:"transportErrors"`
	DNSFailures               int                            `json:"dnsFailures"`
	MalformedResponses        int                            `json:"malformedResponses"`
	TotalLatencyQueries       int                            `json:"totalLatencyQueries"`
	SkippedQueries            int                            `json:"skippedQueries,omitempty"` // Queries not attempted due to interruption
	SupportsDNSSEC            *bool                          `json:"supportsDnssec,omitempty"`
	HijacksNXDOMAIN           *bool                          `json:"hijacksNxdomain,omitempty"`
	BlocksRebinding           *bool                          `json:"blocksRebinding,omitempty"`
	IsAccurate                *bool                          `json:"isAccurate,omitempty"`
}

// buildJSONResult transforms a ServerResult into a JSONServerResult.
// It prepares the data for JSON output, converting relevant fields to the JSONServerResult structure.
func buildJSONResult(res *analysis.ServerResult) JSONServerResult {
	jsonRes := JSONServerResult{
		ExtendedDNSErrors: res.ExtendedDNSErrors, PolicyResponses: res.PolicyResponses,
		Metadata: res.Metadata, ComparisonGroup: res.ComparisonGroup(), Checks: res.Checks, TruncatedResponses: res.TruncatedResponses,
		ServerAddress:             res.ServerAddress,
		Protocol:                  res.Protocol,
		ReliabilityPct:            res.Reliability,
		SuccessfulCachedQueries:   len(res.CachedLatencies),
		SuccessfulUncachedQueries: len(res.UncachedLatencies),
		FailedLatencyQueries:      res.Errors,
		Errors:                    res.Errors,
		TimeoutErrors:             res.TimeoutErrors,
		TransportErrors:           res.TransportErrors,
		DNSFailures:               res.DNSFailures,
		MalformedResponses:        res.MalformedResponses,
		TotalLatencyQueries:       res.TotalQueries,
		SkippedQueries:            res.Skipped,
		SupportsDNSSEC:            res.SupportsDNSSEC,
		HijacksNXDOMAIN:           res.HijacksNXDOMAIN,
		BlocksRebinding:           res.BlocksRebinding,
		IsAccurate:                res.IsAccurate,
	}
	// Arrays and the checks object are never null in schema v2.
	jsonRes.ExtendedDNSErrors = nonNil(jsonRes.ExtendedDNSErrors)
	jsonRes.Roles = nonNil(jsonRes.Roles)
	jsonRes.SourceURLs = nonNil(jsonRes.SourceURLs)
	if jsonRes.Checks == nil {
		jsonRes.Checks = map[string]analysis.CheckState{}
	}
	jsonRes.AvgCachedLatencyMs = durationMillisPtr(res.AvgCachedLatency, len(res.CachedLatencies) > 0)
	jsonRes.StdDevCachedLatencyMs = durationMillisPtr(res.StdDevCachedLatency, len(res.CachedLatencies) > 1)
	jsonRes.AvgUncachedLatencyMs = durationMillisPtr(res.AvgUncachedLatency, len(res.UncachedLatencies) > 0)
	jsonRes.StdDevUncachedLatencyMs = durationMillisPtr(res.StdDevUncachedLatency, len(res.UncachedLatencies) > 1)
	if res.DotcomLatency != nil {
		jsonRes.DotcomLatencyMs = durationMillisPtr(*res.DotcomLatency, true)
	}
	if isRankableScore(res.Score) {
		score := res.Score
		jsonRes.Score = &score
	}
	return jsonRes
}

// nonNil returns s, or an empty slice when s is nil, so it encodes as [].
func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// --- Formatting Helpers ---

// formatReliability formats the reliability percentage for console output.
// A server with no attempted probes (e.g. interrupted before its turn) reads
// "N/A" rather than a misleading 0.0%.
func formatReliability(res *analysis.ServerResult) string {
	if res.TotalQueries-res.Skipped <= 0 {
		return "N/A"
	}
	return fmt.Sprintf("%.1f%%", res.Reliability)
}

// durationMillis converts a duration to milliseconds at microsecond resolution.
func durationMillis(d time.Duration) float64 {
	return float64(d.Microseconds()) / 1000.0
}

func durationMillisPtr(d time.Duration, ok bool) *float64 {
	if !ok {
		return nil
	}
	return new(durationMillis(d))
}

// formatLatency formats a latency or standard-deviation duration for console output.
// It returns "N/A" when applicable is false, or the duration in milliseconds with one decimal place.
func formatLatency(d time.Duration, applicable bool) string {
	if !applicable {
		return "N/A"
	}
	return fmt.Sprintf("%.1f ms", durationMillis(d))
}

// formatScoreCSV formats a composite score for CSV output.
// It returns an empty cell for an unrankable (NaN or +/-Inf) score, otherwise
// the score in milliseconds with three decimal places.
func formatScoreCSV(score float64) string {
	if !isRankableScore(score) {
		return ""
	}
	return fmt.Sprintf("%.3f", score)
}

// formatScore formats a composite score for console output.
// It returns "N/A" for an unrankable (NaN or +/-Inf) score, otherwise the score
// in milliseconds with one decimal place.
func formatScore(score float64) string {
	if !isRankableScore(score) {
		return "N/A"
	}
	return fmt.Sprintf("%.1f ms", score)
}

// formatDotcom formats the .com probe column: the latency when the probe
// passed, otherwise the check state, so Fail and Inconclusive stay distinct.
func formatDotcom(res *analysis.ServerResult) string {
	if res.DotcomLatency != nil {
		return formatDurationPointer(res.DotcomLatency)
	}
	return formatCheckState(res.Checks["dotcom"])
}

// formatCheckState formats a check state for console output, using the same
// words as the other check columns.
func formatCheckState(state analysis.CheckState) string {
	switch state {
	case analysis.Pass:
		return "Pass"
	case analysis.Fail:
		return "Fail"
	case analysis.Inconclusive:
		return "Inconclusive"
	default:
		return "N/A"
	}
}

// formatDurationPointer formats a duration pointer for console output.
// It handles nil pointers by returning "N/A", otherwise formats the duration in milliseconds.
func formatDurationPointer(d *time.Duration) string {
	if d == nil {
		return "N/A"
	}
	return formatLatency(*d, true)
}

// formatBoolPointer formats a boolean pointer for console output.
// It returns trueStr, falseStr, or nilStr based on the boolean pointer's value or nil-ness.
func formatBoolPointer(val *bool, trueStr, falseStr, nilStr string) string {
	if val == nil {
		return nilStr
	}
	if *val {
		return trueStr
	}
	return falseStr
}

// formatMillisFloat formats a duration to milliseconds as a float string for CSV.
// It returns "N/A" if not applicable, otherwise milliseconds with 3 decimal places.
func formatMillisFloat(d time.Duration, applicable bool) string {
	if !applicable { // Allow 0.000 ms if applicable
		return "N/A"
	}
	return fmt.Sprintf("%.3f", durationMillis(d))
}

// formatMillisFloatPointer formats a duration pointer to milliseconds as a float string for CSV.
// It handles nil duration pointers by returning "N/A", otherwise formats to milliseconds.
func formatMillisFloatPointer(d *time.Duration) string {
	if d == nil {
		return "N/A"
	}
	return formatMillisFloat(*d, true)
}

// formatBoolPointerCSV formats a boolean pointer for CSV output.
// It returns "N/A" for nil, and "true" or "false" strings for boolean values.
func formatBoolPointerCSV(val *bool) string {
	if val == nil {
		return "N/A"
	}
	return strconv.FormatBool(*val)
}

// JSONSchemaVersion is the schemaVersion written by WriteJSONResults. Bump it
// whenever a JSON key is renamed, removed or changes type.
const JSONSchemaVersion = "2"

// JSONReport is the version 2 JSON envelope, including workload metadata.
type JSONReport struct {
	SchemaVersion string               `json:"schemaVersion"`
	Metadata      analysis.RunMetadata `json:"metadata"`
	Results       []JSONServerResult   `json:"results"`
}

func catalogVersion(results *analysis.BenchmarkResults) string {
	if results == nil {
		return ""
	}
	for _, r := range results.Results {
		if r.CatalogVersion != "" {
			return r.CatalogVersion
		}
	}
	return ""
}
