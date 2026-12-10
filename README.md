<div align="center">
  <img src=".github/images/icon.svg" alt="dns-benchmark icon" width="80" height="80">
  <h1 align="center">dns-benchmark</h1>
  <p align="center">
    Benchmark public and custom DNS resolvers from your terminal across UDP, TCP, DoT, DoH, and DoQ.
  </p>
  <p align="center">
    <a href="https://github.com/taihen/dns-benchmark/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/taihen/dns-benchmark?label=release"></a>
    <a href="https://github.com/taihen/dns-benchmark/actions/workflows/test.yml"><img alt="Test" src="https://github.com/taihen/dns-benchmark/actions/workflows/test.yml/badge.svg"></a>
    <a href="https://github.com/taihen/dns-benchmark/actions/workflows/release.yml"><img alt="Release" src="https://github.com/taihen/dns-benchmark/actions/workflows/release.yml/badge.svg"></a>
    <img alt="Go 1.26+" src="https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white">
    <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue"></a>
  </p>
</div>

`dns-benchmark` helps you find the fastest and most reliable recursive DNS resolver for your current network. It tests cached and uncached latency, checks reliability and security features such as DNSSEC validation and NXDOMAIN hijacking, and ranks resolvers fairly within each transport and IP family.

It ships with an embedded catalogue of 30 profiles from 10 public DNS providers, includes your system resolvers by default, and also accepts custom server lists. Built-in rate limiting and controlled concurrency keep every run polite to public DNS infrastructure.

**Get started:** [install with Homebrew](#installation), grab a [pre-built binary](https://github.com/taihen/dns-benchmark/releases), or jump straight to [usage examples](#usage). For background on the project, see the introductory [post on taihen.org](https://taihen.org/posts/dns_benchmarking/).

## Demo

![dns-benchmark running an interactive benchmark across DoH, DoT, and UDP endpoints and printing ranked recommendations](.github/images/demo.gif)

## Features

- **Five DNS transports:** UDP (default for bare addresses), TCP (`tcp://`), DNS over TLS (`tls://`), DNS over HTTPS (`https://`), and DNS over QUIC (`quic://`).
- **Built-in resolver catalogue:** 30 profiles across Cloudflare, Google, Quad9, OpenDNS, AdGuard, DNS4EU, Control D, CleanBrowsing, DNS.SB, and DNS.WATCH, grouped by role (`general`, `security`, `family`, `ads`, `social`) and filtering policy.
- **Composite scoring:** measures cached and uncached latency (average and standard deviation), optional `.com` lookup latency, and probe reliability, combining them into a single score (lower is better).
- **Fair comparisons:** every endpoint gets one unscored warm-up query and the same per-run query corpus, with unique uncached names per endpoint so shared provider caches cannot warm each other.
- **Security and policy checks:** optional probes for DNSSEC validation (`-dnssec`), NXDOMAIN hijacking (`-nxdomain`), DNS rebinding protection (`-rebinding`), response accuracy (`-accuracy-file`), and documented provider filtering (`-filtering`).
- **Console, CSV, and JSON output:** grouped console tables with transport and policy-group recommendations, plus clean CSV (`-format csv`) and JSON (`-format json`) output with safe atomic file writes (`-o`).
- **Interactive and polite:** live progress indicator on terminals, interleaved probes for clean `Ctrl+C` partial reports (exit code `130`), and configurable concurrency (`-c`) and global rate limiting (`-rate`).

## Screenshots

![Console table showing DoH, DoT, and UDP endpoints ranked by composite score with recommendations by transport and IP family](.github/images/overview.png)

<table>
  <tr>
    <td width="50%"><img src=".github/images/policy-groups.png" alt="Recommendations grouped by transport, IP family, and matching filtering policy"><br>Recommendations grouped by transport, IP family, and matching policy</td>
    <td width="50%"><img src=".github/images/json-jq.png" alt="JSON output piped into jq to select the top three resolvers"><br>Machine-readable JSON output piped into <code>jq</code> for scripting</td>
  </tr>
</table>

## Installation

### Homebrew (macOS and Linux)

```bash
brew tap taihen/tap
brew install taihen/tap/dns-benchmark
```

To update later:

```bash
brew update && brew upgrade taihen/tap/dns-benchmark
```

### Pre-built binaries

Download ready-to-run binaries for Linux, macOS, and Windows (`amd64` and `arm64`) from the [releases page](https://github.com/taihen/dns-benchmark/releases).

### Build from source

Requires Go 1.26 or later.

```bash
make build
# or directly:
go build -o dns-benchmark ./cmd/main.go
```

## Usage

```bash
# Default run (18 IPv4 UDP/DoT/DoH endpoints from 6 providers, plus system DNS)
dns-benchmark

# Compare general-purpose DoH and DoQ resolvers over IPv4
dns-benchmark -preset general -transports doh,doq -ip-family ipv4 -system=false

# Test one family-filtering profile over IPv6 with policy probes
dns-benchmark -profile cloudflare-family -transports udp,dot,doh -ip-family ipv6 -filtering -system=false

# Enable DNSSEC, NXDOMAIN hijacking, .com, and rebinding checks
# (replace private.example.net with a domain you control that resolves to a private IP)
dns-benchmark -dnssec -nxdomain -dotcom -rebinding -rebinding-domain private.example.net

# Benchmark a custom server file with 10 queries and a 2s timeout
dns-benchmark -f my_servers.txt -n 10 -t 2s

# Save JSON output to a file (with .com lookup enabled)
dns-benchmark -dotcom -format json -o results.json
```

Run `dns-benchmark -h` for the full flag list or `dns-benchmark -version` to check your installed version.

## Resolver presets

The embedded [catalogue](pkg/catalog/resolvers.json) ships with five presets. Use `-profile` with comma-separated profile IDs (such as `cloudflare-security,quad9-secure`) to pick specific profiles instead.

| Preset | What it selects | Default transports | Default IP family |
| --- | --- | --- | --- |
| `legacy` *(default)* | 6 providers (Cloudflare, Google, Quad9, OpenDNS, AdGuard, DNS4EU) + system DNS | `udp,dot,doh` | `ipv4` |
| `general` | All profiles with the `general` role | `udp,dot,doh` | `ipv4` + `ipv6` |
| `security` | All profiles with the `security` role | `udp,dot,doh` | `ipv4` + `ipv6` |
| `family` | All profiles with the `family` role | `udp,dot,doh` | `ipv4` + `ipv6` |
| `extended` | All 30 profiles in the catalogue (including `ads` and `social`) | `udp,tcp,dot,doh,doq` | `ipv4` + `ipv6` |

## Reference

<details>
<summary><strong>All CLI flags</strong></summary>

| Flag | Default | Description |
| --- | --- | --- |
| `-preset` | `legacy` | Resolver preset: `legacy`, `general`, `security`, `family`, or `extended`. |
| `-profile` | *(none)* | Comma-separated catalogue profile IDs (overrides `-preset`). |
| `-transports` | *(preset default)* | Comma-separated transports: `udp,tcp,dot,doh,doq`. |
| `-ip-family` | `auto` | IP family: `ipv4`, `ipv6`, or `auto` (`ipv4` for `legacy`; both for other catalogue selections). |
| `-f` | *(none)* | Path to custom server list file (disables system DNS; cannot combine with `-profile` or non-default `-preset`). |
| `-system` | `true` | Include system DNS servers from `/etc/resolv.conf` (UDP only; disabled when `-f` is set). |
| `-n` | `50` | Latency queries per server (minimum 2 for standard deviation). |
| `-t` | `5s` | Per-query timeout (must be positive). |
| `-c` | `5` | Max concurrent queries/checks. |
| `-rate` | `50` | Max queries per second across all servers (`0` for unlimited). |
| `-type` | `A` | DNS record type for latency queries (for example `A`, `AAAA`, `MX`, `TXT`). |
| `-domain` | `example.com` | Domain used for repeated-domain (cached) latency queries. |
| `-dotcom` | `false` | Measure latency for a random `.com` NXDOMAIN lookup. |
| `-dnssec` | `false` | Check DNSSEC validation. |
| `-nxdomain` | `false` | Check for NXDOMAIN hijacking. |
| `-rebinding` | `false` | Check for DNS rebinding protection (requires `-rebinding-domain`). |
| `-rebinding-domain` | *(none)* | Controlled domain returning private A and/or AAAA records. |
| `-accuracy-file` | *(none)* | File containing `domain IP[,IP...]` entries (uses the first valid line). |
| `-filtering` | `false` | Run documented provider filtering probes outside latency scoring. |
| `-format` | `console` | Output format: `console`, `csv`, or `json`. |
| `-o` | *(stdout)* | Write output atomically to a file. |
| `-v` | `false` | Enable verbose diagnostics on stderr. |
| `-version` | `false` | Print version and exit. |

</details>

<details>
<summary><strong>Metrics, scoring, and check behaviour</strong></summary>

- **Composite score:** weighted blend of uncached latency (`0.50`), cached latency (`0.25`), and `.com` latency (`0.25`, renormalized when `-dotcom` is off), divided by effective reliability (probe success rate minus wrong-rcode DNS-failure rate). Lower is better. Unrankable endpoints display `N/A` in console output, an empty cell in CSV, and `null` in JSON.
- **Warm-up and connection reuse:** each endpoint receives one unscored warm-up query before measurement (reported as `warmupQueryCount`). DoQ reuses a single QUIC session on separate streams across the run (dropped after 15 s idle); DoH reuses keep-alive HTTP/2 connections; DoT and TCP open a connection per query. DoH connects directly to its URL hostname using the chosen IP family and ignores `HTTP_PROXY`/`HTTPS_PROXY`. DoQ is distinct from HTTP/3; HTTP/3 and DNSCrypt are not implemented.
- **Truncation and reliability:** truncated (`TC`) replies count as failed probes without uncounted TCP fallback and are never used as latency samples or check evidence.
- **DNSSEC (`-dnssec`):** queries `dnssec-failed.org` alongside a signed control domain (`ietf.org`). `NOERROR` on the bogus domain fails; `SERVFAIL` passes when accompanied by a DNSSEC Extended DNS Error or a valid control answer, and is `Inconclusive` otherwise.
- **NXDOMAIN (`-nxdomain`):** queries two reserved-domain names and catches CNAME redirects.
- **Rebinding (`-rebinding`):** queries A and AAAA on `-rebinding-domain`. Returning a private, loopback, or link-local IP fails. `NOERROR` without address records counts as protection only when at least one other tested server passes that private record through; otherwise results are marked `Inconclusive`.
- **Accuracy (`-accuracy-file`):** reads the first valid `domain IP[,IP...]` line (IPv4 and/or IPv6). Passing accuracy is required for a recommendation.
- **`.com` lookup (`-dotcom`):** sends a random `.com` NXDOMAIN query. Servers that fail or return an inconclusive result are unrankable and excluded from recommendations.
- **Filtering (`-filtering`):** runs documented provider test domains where available (currently Cloudflare's malware/adult profiles) and reports `not_applicable` elsewhere. Filtering probes never affect latency scores.
- **Recommendations:** console output prints the fastest server per transport and IP family (noting its filtering policy), plus the fastest like-for-like server for any matching policy, role, ECS, transport, and IP-family group with at least two members.

</details>

<details>
<summary><strong>Custom server files (<code>-f</code>) and output formats (JSON / CSV)</strong></summary>

- **Server file format (`-f`):** one endpoint per line (`#` comments and blank lines are ignored). Accepts bare IPs, hostnames, IPv6 literals, custom ports, and `udp://`, `tcp://`, `tls://`, `https://`, and `quic://` prefixes. Invalid entries such as `http://`, out-of-range ports (`:0`, `>65535`), malformed brackets, or DoH URLs with user info or `#fragments` are rejected. `-transports` and `-ip-family` filter file entries as well.
- **Row order:** custom and system endpoints appear first (sorted by score), followed by catalogue endpoints grouped by transport and IP family (for example `DoH / ipv4`, `DoT / ipv4`, `UDP / ipv4`) and sorted by score within each group.
- **JSON output (`-format json`):** writes a schema version `2` object to stdout (progress goes to stderr):

  ```json
  {
    "schemaVersion": "2",
    "metadata": {
      "startedAt": "...",
      "queryCorpusId": "sha256:...",
      "requestedQueryCount": 50,
      "skippedCount": 0,
      "warmupQueryCount": 18,
      "interrupted": false
    },
    "results": [...]
  }
  ```

  To pick the fastest rankable endpoint overall with `jq`:

  ```bash
  dns-benchmark -format json | jq '.results | map(select(.score != null)) | min_by(.score)'
  ```

  Each result includes provider, profile, roles, endpoint ID, IP family, transport, TLS server name, catalogue version, source URLs, comparison group, explicit check states (`pass`, `fail`, `inconclusive`, `not_applicable`), and error/truncation/EDE counters.
- **CSV output (`-format csv`):** includes all latency, score, reliability, query-count, enabled check, identity, policy, probe-state, and skipped-query columns.
- **Atomic file writes (`-o`):** validates writability before starting, writes to a temporary file in the target directory, and renames on completion so an interrupted crash never corrupts an existing file (`Ctrl+C` still writes partial results).

</details>

<details>
<summary><strong>Development and testing</strong></summary>

```bash
make help        # List all Makefile targets
make test        # Run all unit and local fixture tests
make test-race   # Run tests with race detection
make check       # Format, vet, and test
make build-all   # Cross-compile release binaries for all platforms
```

Tests run against local UDP, TCP, TLS, HTTPS, and QUIC fixtures without querying public resolvers. Catalogue structure is validated on every load; to verify catalogue review dates locally:

```bash
DNSBENCH_CHECK_CATALOG_FRESHNESS=1 go test -run TestCatalogFreshness ./pkg/catalog
```

</details>

> [!NOTE]
> **Ethical querying:** `dns-benchmark` rate-limits and bounds concurrency by default to avoid straining public DNS services. DoH requests identify themselves with `User-Agent: dns-benchmark/1.0 (+https://github.com/taihen/dns-benchmark)`. Please use it responsibly.

## License

[MIT](LICENSE)
