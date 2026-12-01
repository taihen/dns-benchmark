package config

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/taihen/dns-benchmark/pkg/catalog"
)

func validatePort(port string) error {
	for _, ch := range port {
		if ch < '0' || ch > '9' {
			return fmt.Errorf("invalid port %q", port)
		}
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("invalid port %q (expected 1–65535)", port)
	}
	return nil
}

func addressFamily(host string) string {
	ip := net.ParseIP(host)
	if ip == nil {
		return "auto"
	}
	if ip.To4() != nil {
		return "ipv4"
	}
	return "ipv6"
}

type serverSelection struct {
	preset     string
	ipFamily   string
	transports []string
}

// LoadServers applies catalogue selection or legacy file input and system DNS.
func (cfg *Config) LoadServers() error {
	sel, err := cfg.resolveSelection()
	if err != nil {
		return err
	}

	var servers []ServerInfo
	if cfg.ServersFile != "" {
		servers, err = cfg.loadFileServers(sel)
	} else {
		servers, err = cfg.loadCatalogServers(sel)
		if err == nil && cfg.IncludeSystemDNS {
			servers = cfg.appendSystemDNSServers(servers, sel)
		}
	}
	if err != nil {
		return err
	}
	if len(servers) == 0 {
		return fmt.Errorf("no endpoints match the selection")
	}

	cfg.Preset = sel.preset
	cfg.IPFamily = sel.ipFamily
	cfg.Servers = servers
	if cfg.ServersFile != "" {
		cfg.IncludeSystemDNS = false
	}
	return nil
}

func (cfg *Config) resolveSelection() (serverSelection, error) {
	preset := strings.ToLower(strings.TrimSpace(cfg.Preset))
	if preset == "" {
		preset = "legacy"
	}
	ipFamily := strings.ToLower(strings.TrimSpace(cfg.IPFamily))
	if ipFamily == "" {
		ipFamily = "auto"
	}
	if !slices.Contains([]string{"auto", "ipv4", "ipv6"}, ipFamily) {
		return serverSelection{}, fmt.Errorf("unknown IP family %q", ipFamily)
	}
	allTransports := []string{"udp", "tcp", "dot", "doh", "doq"}
	transports := []string{"udp", "dot", "doh"}
	if preset == "extended" || cfg.Profiles != "" {
		transports = allTransports
	}
	if cfg.Transports != "" {
		rawTransports := strings.Split(cfg.Transports, ",")
		transports = make([]string, 0, len(rawTransports))
		for _, p := range rawTransports {
			norm := strings.ToLower(strings.TrimSpace(p))
			if !slices.Contains(allTransports, norm) {
				return serverSelection{}, fmt.Errorf("unknown transport %q", p)
			}
			transports = append(transports, norm)
		}
	}
	return serverSelection{
		preset:     preset,
		ipFamily:   ipFamily,
		transports: transports,
	}, nil
}

func (cfg *Config) loadFileServers(sel serverSelection) ([]ServerInfo, error) {
	if cfg.Profiles != "" || sel.preset != "legacy" {
		return nil, fmt.Errorf("-f cannot be combined with catalogue profiles or presets")
	}
	entries, err := readServerStringsFromFile(cfg.ServersFile)
	if err != nil {
		return nil, err
	}
	parsed := parseAndDeduplicateServers(entries)

	var selected []ServerInfo
	dropped := 0
	for _, s := range parsed {
		if cfg.Transports != "" && !slices.Contains(sel.transports, string(s.Protocol)) {
			dropped++
			continue
		}
		if sel.ipFamily != "auto" {
			if s.IPFamily != "auto" && s.IPFamily != sel.ipFamily {
				dropped++
				continue
			}
			s.IPFamily = sel.ipFamily
		}
		selected = append(selected, s)
	}
	if dropped > 0 && len(selected) == 0 {
		return nil, fmt.Errorf("no endpoints match the selection: all %d endpoint(s) from %s were skipped by -transports/-ip-family", dropped, cfg.ServersFile)
	}
	if dropped > 0 {
		fmt.Fprintf(os.Stderr, "Warning: %d endpoint(s) from %s do not match -transports/-ip-family and were skipped.\n", dropped, cfg.ServersFile)
	}
	return selected, nil
}

func (cfg *Config) loadCatalogServers(sel serverSelection) ([]ServerInfo, error) {
	c, err := catalog.Load()
	if err != nil {
		return nil, err
	}
	if err := c.CheckFreshness(time.Now()); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: %v; resolver details may be out of date, consider upgrading dns-benchmark.\n", err)
	}
	profiles, err := c.Select(sel.preset, cfg.Profiles)
	if err != nil {
		return nil, err
	}
	family := sel.ipFamily
	if family == "auto" && sel.preset == "legacy" && cfg.Profiles == "" {
		family = "ipv4"
	}
	var servers []ServerInfo
	for _, p := range profiles {
		for _, e := range p.Endpoints {
			if !slices.Contains(sel.transports, e.Protocol) || family != "auto" && family != e.Family {
				continue
			}
			s, err := catalogEndpointToServerInfo(c.Version, p, e)
			if err != nil {
				return nil, err
			}
			servers = append(servers, s)
		}
	}
	return servers, nil
}

func catalogEndpointToServerInfo(catalogVersion string, p catalog.ResolverProfile, e catalog.Endpoint) (ServerInfo, error) {
	s := ServerInfo{
		Address:  net.JoinHostPort(e.Address, strconv.Itoa(e.Port)),
		Protocol: ProtocolType(e.Protocol),
		Hostname: e.Address,
		Metadata: catalog.Metadata{
			FilteringProbeDomains: p.FilteringProbeDomains,
			Provider:              p.Provider, Profile: p.ID, Roles: p.Roles,
			FilteringPolicy: p.FilteringPolicy, ECS: p.ECS,
			EndpointID: e.ID, IPFamily: e.Family, Transport: e.Protocol,
			TLSServerName: e.TLSServerName, CatalogVersion: catalogVersion,
			SourceURLs: p.SourceURLs,
		},
	}
	if s.Protocol == DOH {
		s.Address = e.URL
		u, err := url.Parse(e.URL)
		if err != nil {
			return ServerInfo{}, fmt.Errorf("catalogue endpoint %s: invalid DoH URL: %w", e.ID, err)
		}
		s.Hostname = u.Hostname()
		s.DoHPath = u.Path
	}
	return s, nil
}

func (cfg *Config) appendSystemDNSServers(servers []ServerInfo, sel serverSelection) []ServerInfo {
	entries, err := systemDNSServers()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Warning: Could not detect system DNS servers: %v\n", err)
	}
	if cfg.Transports != "" && !slices.Contains(sel.transports, "udp") {
		return servers
	}
	// A system resolver that is also a selected catalogue endpoint
	// (commonly 1.1.1.1 or 8.8.8.8) is benchmarked once, as the
	// catalogue entry, rather than twice under two names.
	selected := make(map[string]bool, len(servers))
	for _, s := range servers {
		selected[endpointKey(s)] = true
	}
	for _, s := range parseAndDeduplicateServers(entries) {
		if sel.ipFamily != "auto" && s.IPFamily != sel.ipFamily {
			continue
		}
		if selected[endpointKey(s)] {
			continue
		}
		s.Provider = "system"
		s.Profile = "system"
		s.Roles = []string{"system"}
		servers = append(servers, s)
	}
	return servers
}

// systemDNSServers is a variable so tests can substitute resolv.conf contents.
var systemDNSServers = getSystemDNSServers

// endpointKey identifies an endpoint by what is actually contacted, so the same
// resolver reached through different selection paths compares equal.
func endpointKey(s ServerInfo) string {
	return string(s.Protocol) + "|" + s.Address
}

// legacyEndpointStrings renders the legacy preset in the historical string
// format. The catalogue is embedded at build time, so an error here means a
// build defect; it is returned rather than leaving the list silently empty.
func legacyEndpointStrings() ([]string, error) {
	c, err := catalog.Load()
	if err != nil {
		return nil, fmt.Errorf("load catalogue: %w", err)
	}
	profiles, err := c.Select("legacy", "")
	if err != nil {
		return nil, fmt.Errorf("select legacy preset: %w", err)
	}
	var entries []string
	for _, p := range profiles {
		for _, e := range p.Endpoints {
			if e.Family != "ipv4" {
				continue
			}
			switch e.Protocol {
			case "udp":
				entries = append(entries, e.Address)
			case "dot":
				entries = append(entries, "tls://"+e.TLSServerName)
			case "doh":
				entries = append(entries, e.URL)
			}
		}
	}
	return entries, nil
}
