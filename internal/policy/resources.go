package policy

// Tags, and the ports and volumes the agent may create.

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/dihedron/devstack-mcp-server/internal/cloudinit"
	"github.com/dihedron/devstack-mcp-server/internal/config"
)

const (
	// MaxTags is the most tags the agent may set on a resource.
	MaxTags   = 10
	maxTagKey = 64
	// a mount point goes into a metadata value with the volume's id
	maxMountPoint = 128
	// a Neutron tag is "key=value", at most 255 characters
	maxTag = 255
)

var tagKey = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// ReservedTag reports whether a key is one the server keeps for itself.
func ReservedTag(key string) bool {
	return key == ManagedByKey || strings.HasPrefix(key, ReservedMetadataPrefix)
}

// TagKey checks the key of a tag the agent sets or removes.
func (p *Policy) TagKey(key string) error {
	if ReservedTag(key) {
		return invalid("tags", "the key %q is reserved (%q and keys starting with %q)", truncate(key), ManagedByKey, ReservedMetadataPrefix)
	}
	if len(key) > maxTagKey || !tagKey.MatchString(key) {
		return invalid("tags", "a tag key has 1 to %d letters, digits, '.', '_' or '-'", maxTagKey)
	}
	return nil
}

// Tags checks the tags the agent sets: a few pairs, no reserved key, and
// values that a Neutron tag can hold too.
func (p *Policy) Tags(pairs map[string]string) error {
	if len(pairs) > MaxTags {
		return invalid("tags", "at most %d tags", MaxTags)
	}
	for key, value := range pairs {
		if err := p.TagKey(key); err != nil {
			return err
		}
		if !utf8.ValidString(value) || len(key)+1+len(value) > maxTag || strings.ContainsAny(value, ",/") || strings.IndexFunc(value, unicode.IsControl) >= 0 {
			return invalid("tags", "a tag value has no ',', '/' or control character, and key and value are at most %d characters together", maxTag-1)
		}
	}
	return nil
}

// VolumeType checks the type of a new volume; empty is the cloud's default.
func (p *Policy) VolumeType(name string) error {
	if name == "" || slices.Contains(p.cfg.AllowedVolumeTypes, name) {
		return nil
	}
	return denied("allowed_volume_types", "the volume type %q is not allowed", truncate(name))
}

// PortSecurityGroup checks a security group of a new port: the listed ones, or
// with no list the configured one, given as def.
func (p *Policy) PortSecurityGroup(name, def string) error {
	if slices.Contains(p.cfg.AllowedSecurityGroups, name) || (len(p.cfg.AllowedSecurityGroups) == 0 && name == def && def != "") {
		return nil
	}
	return denied("allowed_security_groups", "the security group %q is not one a new port may have", truncate(name))
}

// FixedIP checks an address the agent chooses for a new port.
func (p *Policy) FixedIP(text string) (netip.Addr, error) {
	if err := p.Require(config.FeaturePortFixedIP); err != nil {
		return netip.Addr{}, err
	}
	addr, err := netip.ParseAddr(text)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, invalid("fixed_ip", "%q is not an IP address", truncate(text))
	}
	for _, allowed := range p.cfg.AllowedFixedIPRanges {
		if prefix, err := netip.ParsePrefix(allowed); err == nil && prefix.Contains(addr) {
			return addr, nil
		}
	}
	return netip.Addr{}, denied("allowed_fixed_ip_ranges", "%s is not in an allowed range", addr)
}

func overLimit(rule, what string, limit, current, add int) error {
	if limit > 0 && add > 0 && current+add > limit {
		return &Error{Code: CodeQuota, Rule: rule, Message: fmt.Sprintf("%s: %d in use by this server's resources, %d requested, limit %d", what, current, add, limit)}
	}
	return nil
}

// NewVolumes refuses volumes that would take the server over a limit.
func (p *Policy) NewVolumes(use Usage, count, totalGB int) error {
	if err := overLimit("max_volumes", "volumes", p.cfg.MaxVolumes, use.Volumes, count); err != nil {
		return err
	}
	return overLimit("max_volume_gb", "volume (GB)", p.cfg.MaxVolumeGB, use.VolumeGB, totalGB)
}

// NewPorts refuses ports that would take the server over its limit.
func (p *Policy) NewPorts(use Usage, count int) error {
	return overLimit("max_ports", "ports", p.cfg.MaxPorts, use.Ports, count)
}

// MountPoint checks where the agent wants a volume mounted in the guest.
func (p *Policy) MountPoint(dir string) error {
	if len(dir) > maxMountPoint || !cloudinit.PathPattern.MatchString(dir) {
		return invalid("mount_point", "a mount point is a clean absolute directory of letters, digits, '_', '-' and '/', at most %d characters", maxMountPoint)
	}
	for _, prefix := range p.cfg.AllowedMountPrefixes {
		if dir == prefix || strings.HasPrefix(dir, prefix+"/") {
			return nil
		}
	}
	return denied("allowed_mount_prefixes", "%s is not under an allowed directory: %s", dir, strings.Join(p.cfg.AllowedMountPrefixes, ", "))
}
