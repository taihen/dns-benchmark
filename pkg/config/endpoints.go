package config

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/taihen/dns-benchmark/pkg/catalog"
)

// isValidHostname performs a basic validation of a hostname string.
// It checks for general validity but does not guarantee DNS resolvability.
// Allows IPv4/IPv6 addresses, and hostnames according to RFC 1123/253.
func isValidHostname(hostname string) bool {
	if hostname == "" {
		return false
	}
	if ip := net.ParseIP(hostname); ip != nil {
		return true
	} // Allow IPs

	// RFC 1123: labels can contain letters, digits, hyphen. Max 63 chars. Cannot start/end with hyphen.
	// Total length max 253.
	if len(hostname) > 253 {
		return false
	}

	labels := strings.Split(hostname, ".")
	if len(labels) == 1 && hostname != "localhost" {
		// Allow single label if it doesn't contain invalid chars and isn't all numeric (could be mistaken for IP)
		if strings.ContainsAny(hostname, " :/\\") {
			return false
		}
		// Check if purely numeric - this is a basic check and might incorrectly flag valid single-label names
		if _, err := strconv.Atoi(hostname); err == nil {
			return false
		}
		return true
	}

	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		} // Empty label or label too long
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false // Invalid label start/end
		}
		for _, r := range label {
			isLetter := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
			isDigit := r >= '0' && r <= '9'
			isHyphen := r == '-'
			if !isLetter && !isDigit && !isHyphen {
				return false
			}
		}
	}
	return true
}

// isBracketableIPv6 reports whether host may appear inside [] in an endpoint:
// only IPv6 literals qualify, not IPv4 (including IPv4-mapped forms) or names.
func isBracketableIPv6(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.To4() == nil
}

func isNumeric(s string) bool {
	if s == "" {
		return false
	}
	for _, ch := range s {
		if ch < '0' || ch > '9' {
			return false
		}
	}
	return true
}

func validatePort(port string) error {
	if !isNumeric(port) {
		return fmt.Errorf("invalid port %q", port)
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

// endpointKey identifies an endpoint by what is actually contacted, so the same
// resolver reached through different selection paths compares equal.
func endpointKey(s ServerInfo) string {
	return string(s.Protocol) + "|" + s.Address
}

// parseServerString parses a server endpoint string into a ServerInfo struct.
// It handles various formats including IP:port, Host:port, and URLs for DoH.
// It detects the protocol (UDP, TCP, DoT, DoH, DoQ) from the string prefix or scheme.
// Returns an error if the string is invalid or format is unrecognized.
func parseServerString(serverStr string) (ServerInfo, error) {
	serverStr = strings.TrimSpace(serverStr)
	if serverStr == "" {
		return ServerInfo{}, fmt.Errorf("server string cannot be empty or only whitespace")
	}

	protocol := UDP
	addrPart := serverStr
	if scheme, rest, ok := strings.Cut(serverStr, "://"); ok {
		addrPart = rest
		switch scheme {
		case "https":
			return parseDoHServer(serverStr)
		case "udp":
			protocol = UDP
		case "tcp":
			protocol = TCP
		case "tls":
			protocol = DOT
		case "quic":
			protocol = DOQ
		case "http":
			// Plaintext DoH is not supported; treating it as UDP would benchmark
			// something other than what the user asked for.
			return ServerInfo{}, fmt.Errorf("unsupported URI scheme %q (DoH requires https)", scheme)
		default:
			// Historical behaviour, kept for existing server files: warn and
			// fall back to UDP rather than dropping the entry.
			fmt.Fprintf(os.Stderr, "Warning: Unrecognized protocol scheme '%s' in '%s', assuming UDP.\n", scheme, serverStr)
		}
	}

	defaultPort := "53"
	if protocol == DOT || protocol == DOQ {
		defaultPort = "853"
	}
	host, port, err := splitServerHostPort(serverStr, addrPart, defaultPort)
	if err != nil {
		return ServerInfo{}, err
	}
	if err := validatePort(port); err != nil {
		return ServerInfo{}, err
	}
	if !isValidHostname(host) || (net.ParseIP(host) == nil && !strings.Contains(host, ".")) {
		return ServerInfo{}, fmt.Errorf("invalid host %q", host)
	}
	return ServerInfo{Address: net.JoinHostPort(host, port), Protocol: protocol, Hostname: host}, nil
}

func parseDoHServer(serverStr string) (ServerInfo, error) {
	u, err := url.Parse(serverStr)
	if err != nil || u.Hostname() == "" || !isValidHostname(u.Hostname()) || u.User != nil || u.Fragment != "" {
		return ServerInfo{}, fmt.Errorf("invalid DoH URL %q", serverStr)
	}
	if u.Port() != "" {
		if err := validatePort(u.Port()); err != nil {
			return ServerInfo{}, err
		}
	}
	return ServerInfo{Address: serverStr, Protocol: DOH, Hostname: u.Hostname(), DoHPath: u.Path}, nil
}

func splitServerHostPort(serverStr, addrPart, defaultPort string) (string, string, error) {
	if h, p, err := net.SplitHostPort(addrPart); err == nil {
		// SplitHostPort strips brackets around any host, so "[1.2.3.4]:53"
		// would otherwise pass as 1.2.3.4. Brackets are only valid for IPv6.
		if strings.HasPrefix(addrPart, "[") && !isBracketableIPv6(h) {
			return "", "", fmt.Errorf("invalid bracketed IPv6 %q", addrPart)
		}
		if !isNumeric(p) {
			// Historical behaviour: a non-numeric port falls back to the
			// protocol default with a warning. Numeric out-of-range ports
			// still fail below, as they could never have connected.
			fmt.Fprintf(os.Stderr, "Warning: Invalid port in '%s', using default port %s for host '%s'.\n", serverStr, defaultPort, h)
			p = defaultPort
		}
		return h, p, nil
	}
	if strings.HasPrefix(addrPart, "[") && strings.HasSuffix(addrPart, "]") {
		host := strings.TrimSuffix(strings.TrimPrefix(addrPart, "["), "]")
		if !isBracketableIPv6(host) {
			return "", "", fmt.Errorf("invalid bracketed IPv6 %q", addrPart)
		}
		return host, defaultPort, nil
	}
	if strings.Contains(addrPart, ":") && net.ParseIP(addrPart) == nil {
		return "", "", fmt.Errorf("invalid address or port %q", addrPart)
	}
	return addrPart, defaultPort, nil
}

// parseAndDeduplicateServers parses a list of server endpoint strings,
// converts them to ServerInfo structs, and removes duplicate entries.
// Entries are deduplicated by protocol and address.
func parseAndDeduplicateServers(serverStrings []string) []ServerInfo {
	seen := make(map[string]struct{})
	result := make([]ServerInfo, 0)
	for _, s := range serverStrings {
		info, err := parseServerString(s)
		if err != nil {
			// Log the error and skip this server string entirely if parsing failed
			fmt.Fprintf(os.Stderr, "Warning: Skipping invalid server endpoint '%s': %v\n", s, err)
			continue // Skip adding this server
		}
		info.Metadata = catalog.Metadata{Provider: "custom", Profile: "custom", Roles: []string{"custom"}, FilteringPolicy: "unknown", ECS: "unknown", IPFamily: addressFamily(info.Hostname), Transport: string(info.Protocol), TLSServerName: customTLSServerName(info)}
		// Deduplicate entries by protocol+address, allowing same address under different protocols
		key := endpointKey(info)
		if _, exists := seen[key]; !exists {
			seen[key] = struct{}{}
			result = append(result, info)
		}
	}
	return result
}

// customTLSServerName returns the name a custom -f endpoint authenticates as:
// its hostname for TLS transports (DoT, DoH, DoQ), and empty for plaintext
// transports or IP-literal hosts, which have no TLS name to report.
func customTLSServerName(info ServerInfo) string {
	switch info.Protocol {
	case DOT, DOH, DOQ:
		if net.ParseIP(info.Hostname) == nil {
			return info.Hostname
		}
	}
	return ""
}
