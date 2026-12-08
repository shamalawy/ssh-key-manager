package config

import (
	"net/netip"
	"strings"
	"testing"
)

func TestLoadNetworkDefaults(t *testing.T) {
	t.Setenv("SKM_DATABASE_URL", "postgres://skm:skm@localhost:5432/skm?sslmode=disable")
	t.Setenv("SKM_TRUSTED_PROXIES", "")
	t.Setenv("SKM_ALLOW_PRIVATE_OUTBOUND", "")
	t.Setenv("SKM_OUTBOUND_ALLOW_CIDRS", "")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}
	if len(cfg.TrustedProxies) != 0 {
		t.Errorf("TrustedProxies = %v, want empty", cfg.TrustedProxies)
	}
	if cfg.AllowPrivateOutbound {
		t.Error("AllowPrivateOutbound = true, want false")
	}
	if len(cfg.OutboundAllowCIDRs) != 0 {
		t.Errorf("OutboundAllowCIDRs = %v, want empty", cfg.OutboundAllowCIDRs)
	}
}

func TestLoadParsesCIDRsAndIPs(t *testing.T) {
	t.Setenv("SKM_DATABASE_URL", "postgres://skm:skm@localhost:5432/skm?sslmode=disable")
	t.Setenv("SKM_TRUSTED_PROXIES", " 10.0.0.0/8 , 127.0.0.1 , ::1 , fd00::/8 ")
	t.Setenv("SKM_ALLOW_PRIVATE_OUTBOUND", "true")
	t.Setenv("SKM_OUTBOUND_ALLOW_CIDRS", "192.168.10.5, 172.16.0.0/12, ")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}

	wantProxies := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("127.0.0.1/32"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("fd00::/8"),
	}
	if len(cfg.TrustedProxies) != len(wantProxies) {
		t.Fatalf("TrustedProxies len = %d, want %d (%v)", len(cfg.TrustedProxies), len(wantProxies), cfg.TrustedProxies)
	}
	for i, want := range wantProxies {
		if cfg.TrustedProxies[i] != want {
			t.Errorf("TrustedProxies[%d] = %v, want %v", i, cfg.TrustedProxies[i], want)
		}
	}

	if !cfg.AllowPrivateOutbound {
		t.Error("AllowPrivateOutbound = false, want true")
	}

	wantOutbound := []netip.Prefix{
		netip.MustParsePrefix("192.168.10.5/32"),
		netip.MustParsePrefix("172.16.0.0/12"),
	}
	if len(cfg.OutboundAllowCIDRs) != len(wantOutbound) {
		t.Fatalf("OutboundAllowCIDRs len = %d, want %d (%v)", len(cfg.OutboundAllowCIDRs), len(wantOutbound), cfg.OutboundAllowCIDRs)
	}
	for i, want := range wantOutbound {
		if cfg.OutboundAllowCIDRs[i] != want {
			t.Errorf("OutboundAllowCIDRs[%d] = %v, want %v", i, cfg.OutboundAllowCIDRs[i], want)
		}
	}
}

func TestLoadRejectsInvalidProxyOrOutboundCIDR(t *testing.T) {
	tests := []struct {
		name   string
		envKey string
		val    string
	}{
		{"invalid proxy cidr", "SKM_TRUSTED_PROXIES", "10.0.0.0/99"},
		{"invalid proxy ip", "SKM_TRUSTED_PROXIES", "not-an-ip"},
		{"invalid outbound cidr", "SKM_OUTBOUND_ALLOW_CIDRS", "192.168.1.0/bad"},
		{"invalid outbound ip", "SKM_OUTBOUND_ALLOW_CIDRS", "example.com"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SKM_DATABASE_URL", "postgres://skm:skm@localhost:5432/skm?sslmode=disable")
			t.Setenv("SKM_TRUSTED_PROXIES", "")
			t.Setenv("SKM_OUTBOUND_ALLOW_CIDRS", "")
			t.Setenv(tc.envKey, tc.val)

			_, err := Load()
			if err == nil {
				t.Fatalf("Load() succeeded for %s=%q, want error", tc.envKey, tc.val)
			}
			if !strings.Contains(err.Error(), tc.envKey) {
				t.Errorf("error %q should mention %s", err.Error(), tc.envKey)
			}
		})
	}
}
