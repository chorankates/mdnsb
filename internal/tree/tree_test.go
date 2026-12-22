package tree

import (
	"net/netip"
	"testing"

	"github.com/chorankates/mdnsb/internal/mdns"
)

func addrs(s ...string) []netip.Addr {
	var out []netip.Addr
	for _, a := range s {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

var sample = []mdns.Service{
	{Instance: "nas", Type: "_smb._tcp", Host: "nas.local", Port: 445, Resolved: true, Addrs: addrs("192.168.1.10", "fe80::1%en0"), Ifaces: []string{"en0"}},
	{Instance: "nas", Type: "_ssh._tcp", Host: "nas.local", Port: 22, Resolved: true, Addrs: addrs("192.168.1.10", "fe80::1%en0"), Ifaces: []string{"en0"}},
	{Instance: "pi", Type: "_ssh._tcp", Host: "pi.local", Port: 22, Resolved: true, Addrs: addrs("192.168.1.9"), Ifaces: []string{"en0", "en1"}, TXT: []string{"model=rpi5"}},
	{Instance: "ghost", Type: "_http._tcp"},
}

func labels(gs []Group) []string {
	var out []string
	for _, g := range gs {
		out = append(out, g.Label)
	}
	return out
}

func eq(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestBuild(t *testing.T) {
	cases := []struct {
		name string
		opt  Options
		want []string
	}{
		// Numeric order (.9 before .10), IPv4 before IPv6, unresolved last.
		{"address", Options{By: ByAddress}, []string{"192.168.1.9", "192.168.1.10", "fe80::1%en0", "(no address)"}},
		{"address v4", Options{By: ByAddress, Family: IPv4Only}, []string{"192.168.1.9", "192.168.1.10", "(no address)"}},
		{"address v6", Options{By: ByAddress, Family: IPv6Only}, []string{"fe80::1%en0", "(no address)"}},
		{"host", Options{By: ByHost}, []string{"nas.local", "pi.local", "(unresolved)"}},
		{"type", Options{By: ByType}, []string{"_http._tcp", "_smb._tcp", "_ssh._tcp"}},
		{"instance", Options{By: ByInstance}, []string{"ghost", "nas", "pi"}},
		{"port", Options{By: ByPort}, []string{"22", "445", "(unresolved)"}},
		{"protocol", Options{By: ByProto}, []string{"tcp"}},
		{"interface", Options{By: ByInterface}, []string{"en0", "en1", "(unknown)"}},
		{"filter txt", Options{By: ByHost, Filter: "RPI5"}, []string{"pi.local"}},
		{"filter port", Options{By: ByType, Filter: "445"}, []string{"_smb._tcp"}},
		{"filter none", Options{By: ByType, Filter: "zzz"}, nil},
	}
	for _, c := range cases {
		if got := labels(Build(sample, c.opt)); !eq(got, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestGroupContentsAndHints(t *testing.T) {
	gs := Build(sample, Options{By: ByAddress})
	if g := gs[1]; len(g.Services) != 2 || g.Hint != "nas.local" {
		t.Errorf("192.168.1.10: %d services, hint %q", len(g.Services), g.Hint)
	}
	gs = Build(sample, Options{By: ByPort})
	if g := gs[0]; len(g.Services) != 2 {
		t.Errorf("port 22: %d services, want 2", len(g.Services))
	}
	gs = Build(sample, Options{By: ByInstance})
	if g := gs[1]; g.Label != "nas" || len(g.Services) != 2 || g.Hint != "nas.local" {
		t.Errorf("instance nas: %+v", g)
	}
}

func TestParseGroupBy(t *testing.T) {
	for in, want := range map[string]GroupBy{"address": ByAddress, "a": ByAddress, "Host": ByHost, "t": ByType, "port": ByPort, "pr": ByProto, "inst": ByInstance, "interface": ByInterface} {
		if got, err := ParseGroupBy(in); err != nil || got != want {
			t.Errorf("ParseGroupBy(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "p", "in", "bogus"} {
		if _, err := ParseGroupBy(in); err == nil {
			t.Errorf("ParseGroupBy(%q) should fail", in)
		}
	}
}
