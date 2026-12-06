package policy

import (
	"net/netip"
	"slices"

	"github.com/dihedron/devstack-mcp-server/internal/config"
)

// sshPort is the port whose rules are also held to the limits on SSH.
const sshPort = 22

// IngressPorts checks the protocol and the ports of a security group rule: the
// range must lie inside one entry of allowed_ingress_ports.
func (p *Policy) IngressPorts(protocol, ports string) (config.PortRange, error) {
	wanted, err := config.NewPortRange(protocol, ports)
	if err != nil {
		return config.PortRange{}, invalid("port", "%s", err.Error())
	}
	for _, entry := range p.cfg.AllowedIngressPorts {
		if allowed, err := config.ParseIngressPorts(entry); err == nil && allowed.Contains(wanted) {
			return wanted, nil
		}
	}
	return config.PortRange{}, denied("allowed_ingress_ports", "no rule may open %s %s", wanted.Protocol, wanted.Ports())
}

// IngressSource checks the CIDR a rule for these ports is opened to: inside
// ingress_source_cidrs, the whole internet only if the operator allowed it,
// and held to the limits on SSH as well if the ports include 22.
func (p *Policy) IngressSource(ports config.PortRange, text string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(text)
	if err != nil {
		return netip.Prefix{}, invalid("source_cidr", "%q is not a CIDR prefix such as 10.0.0.0/24", truncate(text))
	}
	prefix = prefix.Masked()
	if prefix.Bits() == 0 && !p.Enabled(config.FeatureIngressWorldOpen) {
		return netip.Prefix{}, denied(featureRule+config.FeatureIngressWorldOpen, "a port cannot be opened to the whole internet")
	}
	inside := func(text string) bool {
		allowed, err := netip.ParsePrefix(text)
		return err == nil && allowed.Addr().Is4() == prefix.Addr().Is4() && allowed.Masked().Contains(prefix.Addr()) && prefix.Bits() >= allowed.Bits()
	}
	if !slices.ContainsFunc(p.cfg.IngressSourceCIDRs, inside) {
		return netip.Prefix{}, denied("ingress_source_cidrs", "%s is outside the allowed sources of rules", prefix)
	}
	if ports.Protocol == config.ProtocolTCP && ports.Min <= sshPort && ports.Max >= sshPort {
		if _, err := p.SSHSource(prefix.String()); err != nil {
			return netip.Prefix{}, err
		}
	}
	return prefix, nil
}

// NewSecurityGroup checks that one more group may be made, have being the
// number this server already made.
func (p *Policy) NewSecurityGroup(have int) error {
	return overLimit("max_security_groups", "security groups", p.cfg.MaxSecurityGroups, have, 1)
}

// NewRules checks that a group with have ingress rules may get add more.
func (p *Policy) NewRules(have, add int) error {
	return overLimit("max_rules_per_group", "ingress rules of the group", p.cfg.MaxRulesPerGroup, have, add)
}

// ListedSecurityGroup reports whether the operator named the group: the
// configured one, given as def, or one of allowed_security_groups.
func (p *Policy) ListedSecurityGroup(name, def string) bool {
	return name != "" && (name == def || slices.Contains(p.cfg.AllowedSecurityGroups, name))
}
