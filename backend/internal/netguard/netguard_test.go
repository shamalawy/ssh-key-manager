package netguard

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func TestCheckAddrDefaultPolicy(t *testing.T) {
	p := Policy{}

	tests := []struct {
		name    string
		addr    string
		blocked bool
	}{
		{"ipv4 loopback", "127.0.0.1", true},
		{"ipv6 loopback", "::1", true},
		{"ipv4-mapped loopback", "::ffff:127.0.0.1", true},
		{"rfc1918 10/8", "10.0.0.1", true},
		{"rfc1918 172.16/12", "172.16.5.4", true},
		{"rfc1918 192.168/16", "192.168.1.10", true},
		{"ipv6 unique local", "fd12:3456::1", true},
		{"aws imds ipv4", "169.254.169.254", true},
		{"ipv4-mapped imds", "::ffff:169.254.169.254", true},
		{"ipv6 link-local", "fe80::1", true},
		{"aws imds ipv6", "fd00:ec2::254", true},
		{"alibaba metadata", "100.100.100.200", true},
		{"cgnat", "100.64.0.1", true},
		{"ipv4 unspecified", "0.0.0.0", true},
		{"ipv6 unspecified", "::", true},
		{"ipv4 multicast", "224.0.0.1", true},
		{"nat64", "64:ff9b::10.0.0.1", true},
		{"public ipv4", "93.184.216.34", false},
		{"test-net-3 public ipv4", "203.0.113.10", false},
		{"public ipv6", "2606:2800:220:1:248:1893:25c8:1946", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			addr := netip.MustParseAddr(tc.addr)
			err := p.CheckAddr(addr)
			if tc.blocked {
				if !errors.Is(err, ErrBlocked) {
					t.Errorf("CheckAddr(%s) = %v, want ErrBlocked", tc.addr, err)
				}
			} else if err != nil {
				t.Errorf("CheckAddr(%s) = %v, want nil", tc.addr, err)
			}
		})
	}
}

func TestCheckAddrAllowPrivateStillBlocksLoopbackAndMetadata(t *testing.T) {
	p := Policy{AllowPrivate: true}

	allowed := []string{"10.0.0.1", "172.16.0.1", "192.168.1.50", "fd12::1", "93.184.216.34"}
	for _, s := range allowed {
		if err := p.CheckAddr(netip.MustParseAddr(s)); err != nil {
			t.Errorf("AllowPrivate should permit %s, got %v", s, err)
		}
	}

	blocked := []string{"127.0.0.1", "::1", "::ffff:127.0.0.1", "169.254.169.254", "fe80::1", "fd00:ec2::254", "100.100.100.200"}
	for _, s := range blocked {
		if err := p.CheckAddr(netip.MustParseAddr(s)); !errors.Is(err, ErrBlocked) {
			t.Errorf("AllowPrivate must still block %s, got %v", s, err)
		}
	}
}

func TestCheckAddrExplicitAllowedCIDRs(t *testing.T) {
	p := Policy{
		AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
	}
	if err := p.CheckAddr(netip.MustParseAddr("127.0.0.1")); err != nil {
		t.Errorf("explicitly allowed loopback failed: %v", err)
	}
	if err := p.CheckAddr(netip.MustParseAddr("10.0.0.1")); !errors.Is(err, ErrBlocked) {
		t.Errorf("non-allowed private IP should remain blocked, got %v", err)
	}
}

func TestValidateURL(t *testing.T) {
	p := Policy{}

	if err := p.ValidateURL("https://hooks.example.com/notify"); err != nil {
		t.Errorf("valid https URL rejected: %v", err)
	}
	if err := p.ValidateURL("file:///etc/passwd"); err == nil {
		t.Error("file:// scheme should be rejected")
	}
	if err := p.ValidateURL("http://169.254.169.254/latest/meta-data/"); !errors.Is(err, ErrBlocked) {
		t.Errorf("metadata URL got %v, want ErrBlocked", err)
	}
	if err := p.ValidateURL("https://[::ffff:127.0.0.1]/hook"); !errors.Is(err, ErrBlocked) {
		t.Errorf("mapped loopback URL got %v, want ErrBlocked", err)
	}
}

func TestHTTPClientBlocksLoopbackAndRedirects(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/target", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Default policy must refuse the connection before any HTTP traffic reaches the server.
	strict := Policy{}.HTTPClient(5 * time.Second)
	if _, err := strict.Get(srv.URL); !errors.Is(err, ErrBlocked) {
		t.Fatalf("strict client Get(%s) = %v, want ErrBlocked", srv.URL, err)
	}
	if hits.Load() != 0 {
		t.Fatalf("strict policy hit the loopback server %d time(s)", hits.Load())
	}

	// Explicit allow-list permits the loopback test server, and redirects are not followed.
	allowed := Policy{AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}.HTTPClient(5 * time.Second)
	resp, err := allowed.Get(srv.URL + "/redirect")
	if err != nil {
		t.Fatalf("allowed client Get failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Errorf("status = %d, want %d (redirect must not be followed)", resp.StatusCode, http.StatusFound)
	}
	if hits.Load() != 1 {
		t.Errorf("server hit %d time(s), want 1 (redirect target must not be fetched)", hits.Load())
	}
}
