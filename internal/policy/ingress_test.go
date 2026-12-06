package policy

import (
	"net/netip"
	"testing"

	"github.com/dihedron/devstack-mcp-server/internal/config"
)

// SG-9: whatever the text, nothing outside the allow lists is accepted.
func FuzzIngress(f *testing.F) {
	for _, seed := range [][3]string{
		{"tcp", "8080", "10.0.0.0/24"}, {"", "8000-8999", "10.1.0.0/16"}, {"udp", "53", "fd00::/64"}, {"icmp", "", "10.0.0.1/32"},
		{"tcp", "1-65535", "0.0.0.0/0"}, {"tcp", "22", "::ffff:10.0.0.0/104"}, {"any", "-1", "nonsense"},
	} {
		f.Add(seed[0], seed[1], seed[2])
	}
	p, err := New(config.Policy{
		AllowedIngressPorts: []string{"8000-8999", "udp/53", "icmp"},
		IngressSourceCIDRs:  []string{"10.0.0.0/8"},
	}, nil)
	if err != nil {
		f.Fatal(err)
	}
	allowed := netip.MustParsePrefix("10.0.0.0/8")
	f.Fuzz(func(t *testing.T, protocol, ports, source string) {
		r, err := p.IngressPorts(protocol, ports)
		if err != nil {
			return
		}
		tcp := r.Protocol == "tcp" && r.Min >= 8000 && r.Max <= 8999 && r.Min <= r.Max
		udp := r.Protocol == "udp" && r.Min == 53 && r.Max == 53
		if !tcp && !udp && r != (config.PortRange{Protocol: "icmp"}) {
			t.Fatalf("%q %q accepted as %+v", protocol, ports, r)
		}
		prefix, err := p.IngressSource(r, source)
		if err == nil && (!allowed.Contains(prefix.Addr()) || prefix.Bits() < allowed.Bits()) {
			t.Fatalf("source %q accepted as %s", source, prefix)
		}
	})
}
