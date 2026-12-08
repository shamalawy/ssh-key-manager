// Package netguard enforces outbound network address policies to prevent
// server-side request forgery (SSRF) against loopback, link-local,
// cloud-metadata, and private network endpoints.
package netguard

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// ErrBlocked is returned when an outbound connection targets a disallowed address.
var ErrBlocked = errors.New("outbound connection to address is blocked")

var (
	// Link-local and cloud-metadata endpoints are always blocked unless
	// explicitly matched by AllowedCIDRs, even when AllowPrivate is true.
	metadataPrefixes = []netip.Prefix{
		netip.MustParsePrefix("169.254.0.0/16"),     // IPv4 link-local & AWS/GCP/Azure IMDS
		netip.MustParsePrefix("fe80::/10"),          // IPv6 link-local
		netip.MustParsePrefix("fd00:ec2::254/128"),  // AWS IPv6 IMDS
		netip.MustParsePrefix("100.100.100.200/32"), // Alibaba Cloud metadata
	}

	// Non-public, special-purpose, or transition ranges beyond Go's IsPrivate/IsLoopback.
	extraBlockedPrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),      // "this" network
		netip.MustParsePrefix("100.64.0.0/10"),  // shared address space (CGNAT)
		netip.MustParsePrefix("192.0.0.0/24"),   // IETF protocol assignments
		netip.MustParsePrefix("198.18.0.0/15"),  // benchmarking
		netip.MustParsePrefix("240.0.0.0/4"),    // reserved / future use
		netip.MustParsePrefix("64:ff9b::/96"),   // NAT64 well-known prefix
		netip.MustParsePrefix("64:ff9b:1::/48"), // NAT64 local-use prefix
		netip.MustParsePrefix("100::/64"),       // discard-only prefix
	}
)

// Policy controls which resolved IP addresses outbound HTTP clients may dial.
// The zero value blocks all loopback, private, link-local, metadata, and
// non-globally-routable addresses.
type Policy struct {
	AllowPrivate bool
	AllowedCIDRs []netip.Prefix
}

// CheckAddr verifies whether an outbound connection to addr is permitted.
func (p Policy) CheckAddr(addr netip.Addr) error {
	if !addr.IsValid() {
		return fmt.Errorf("%w: invalid IP address", ErrBlocked)
	}
	if addr.Zone() != "" {
		addr = addr.WithZone("")
	}
	addr = addr.Unmap()

	for _, pfx := range p.AllowedCIDRs {
		if pfx.Addr().Is4In6() && pfx.Bits() >= 96 {
			pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96)
		}
		if pfx.Contains(addr) {
			return nil
		}
	}

	for _, pfx := range metadataPrefixes {
		if pfx.Contains(addr) {
			return fmt.Errorf("%w: %s is a link-local or cloud-metadata address", ErrBlocked, addr)
		}
	}

	if addr.IsLoopback() {
		return fmt.Errorf("%w: %s is a loopback address", ErrBlocked, addr)
	}

	if addr.IsPrivate() {
		if p.AllowPrivate {
			return nil
		}
		return fmt.Errorf("%w: %s is a private network address (set SKM_ALLOW_PRIVATE_OUTBOUND=true or SKM_OUTBOUND_ALLOW_CIDRS to allow)", ErrBlocked, addr)
	}

	if !addr.IsGlobalUnicast() {
		return fmt.Errorf("%w: %s is not a public routable address", ErrBlocked, addr)
	}
	for _, pfx := range extraBlockedPrefixes {
		if pfx.Contains(addr) {
			return fmt.Errorf("%w: %s is not a public routable address", ErrBlocked, addr)
		}
	}

	return nil
}

// DialControl is a net.Dialer Control hook that checks the resolved IP right
// before connect(2), preventing DNS-rebinding TOCTOU bypasses.
func (p Policy) DialControl(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("%w: unparseable target address %q", ErrBlocked, host)
	}
	return p.CheckAddr(addr)
}

// ValidateURL checks that rawURL uses http or https and, when its host is a
// literal IP address, satisfies the outbound address policy.
func (p Policy) ValidateURL(rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("unsupported URL scheme %q: must be http or https", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return errors.New("URL must include a host")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return p.CheckAddr(addr)
	}
	return nil
}

// NewTransport builds an http.Transport whose dialer enforces Policy on every
// resolved peer IP before opening a socket.
func (p Policy) NewTransport() *http.Transport {
	return &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
			Control:   p.DialControl,
		}).DialContext,
		TLSHandshakeTimeout: 5 * time.Second,
		MaxIdleConnsPerHost: 2,
	}
}

// HTTPClient returns an http.Client using Policy's transport and refusing
// redirects so targets cannot bounce outbound requests or secrets elsewhere.
func (p Policy) HTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: p.NewTransport(),
	}
}
