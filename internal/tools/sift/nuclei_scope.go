package sift

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

// ErrScanRejected means the host refused the target, profile or arguments before anything was sent.
var ErrScanRejected = errors.New("scan refused")

// ErrNucleiRejected & ErrNmapRejected are ErrScanRejected under each scanner's name.
var (
	ErrNucleiRejected = ErrScanRejected
	ErrNmapRejected   = ErrScanRejected
)

// scanTarget is one target as nuclei receives it, and the host a grant names.
type scanTarget struct {
	host string
	arg  string
}

// parseScanTarget accepts one http(s) URL, host, or host:port. Lists, ranges and
// credentials are refused: a grant names exactly one target.
func parseScanTarget(raw string) (scanTarget, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.ContainsAny(raw, " \t\n,;/") && !strings.Contains(raw, "://") || strings.HasPrefix(raw, "-") {
		return scanTarget{}, fmt.Errorf("%w: target must be one URL, host or host:port, got %q", ErrNucleiRejected, raw)
	}
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || strings.ContainsAny(raw, " \t\n,") {
			return scanTarget{}, fmt.Errorf("%w: target URL must be http(s) with a host and no credentials, got %q", ErrNucleiRejected, raw)
		}
		u.Host = strings.ToLower(u.Host)
		return scanTarget{host: strings.ToLower(u.Hostname()), arg: u.String()}, nil
	}
	host, port := raw, ""
	if h, p, err := net.SplitHostPort(raw); err == nil {
		host, port = h, p
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	if host == "" || strings.ContainsAny(host, "[]:") && net.ParseIP(host) == nil {
		return scanTarget{}, fmt.Errorf("%w: unreadable target %q", ErrNucleiRejected, raw)
	}
	arg := host
	if port != "" {
		arg = net.JoinHostPort(host, port)
	}
	return scanTarget{host: host, arg: arg}, nil
}

// resolveScanTarget returns the addresses host reaches. Unspecified, multicast,
// loopback and link-local (cloud metadata) addresses are refused outright.
func resolveScanTarget(ctx context.Context, host string) ([]net.IP, error) {
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else {
		lctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		found, err := net.DefaultResolver.LookupIP(lctx, "ip", host)
		if err != nil || len(found) == 0 {
			return nil, fmt.Errorf("%w: %s does not resolve: %w", ErrNucleiRejected, host, err)
		}
		ips = found
	}
	for _, ip := range ips {
		if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
			return nil, fmt.Errorf("%w: %s resolves to %s, which no scan may reach", ErrNucleiRejected, host, ip)
		}
	}
	return ips, nil
}

// scopeCovers reports whether a scope entry names host, or every address it
// resolved to falls inside listed addresses or ranges.
func scopeCovers(scope []string, host string, ips []net.IP) bool {
	var nets []*net.IPNet
	for _, raw := range scope {
		entry := strings.ToLower(strings.TrimSpace(raw))
		switch {
		case entry == "":
		case strings.HasPrefix(entry, "*.") && len(entry) > 2:
			if strings.HasSuffix(host, entry[1:]) {
				return true
			}
		case strings.Contains(entry, "/"):
			if _, n, err := net.ParseCIDR(entry); err == nil {
				nets = append(nets, n)
			}
		case net.ParseIP(entry) != nil:
			ip := net.ParseIP(entry)
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			nets = append(nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
		case entry == host:
			return true
		}
	}
	if len(nets) == 0 || len(ips) == 0 {
		return false
	}
	for _, ip := range ips {
		inside := false
		for _, n := range nets {
			if n.Contains(ip) {
				inside = true
				break
			}
		}
		if !inside {
			return false
		}
	}
	return true
}

// addressList renders ips for the approval card.
func addressList(ips []net.IP) []string {
	out := make([]string, len(ips))
	for i, ip := range ips {
		out[i] = ip.String()
	}
	return out
}

// NormalizeScopeEntry checks one [sift.nuclei] scope entry, a host name, *.domain,
// address or CIDR, and returns it lowercased.
func NormalizeScopeEntry(raw string) (string, error) {
	entry := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case entry == "":
		return "", fmt.Errorf("%w: empty scope entry", ErrNucleiRejected)
	case strings.Contains(entry, "/"):
		ip, n, err := net.ParseCIDR(entry)
		if err != nil {
			return "", fmt.Errorf("%w: %q is not a CIDR range", ErrNucleiRejected, raw)
		}
		if ones, _ := n.Mask.Size(); ones == 0 || ip.IsUnspecified() && ones < 8 {
			return "", fmt.Errorf("%w: %q covers every address", ErrNucleiRejected, raw)
		}
		return n.String(), nil
	case net.ParseIP(entry) != nil:
		return net.ParseIP(entry).String(), nil
	}
	name := strings.TrimPrefix(entry, "*.")
	if name == "" || strings.ContainsAny(name, " \t*/:@,;") || !strings.Contains(name, ".") && name != "localhost" {
		return "", fmt.Errorf("%w: %q is not a host name, *.domain, address or CIDR", ErrNucleiRejected, raw)
	}
	return entry, nil
}
