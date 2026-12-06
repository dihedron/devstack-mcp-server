// Package policy decides what the agent may do. Every function is pure: it
// takes the operator's configuration and the agent's request and answers
// yes or no, without touching the cloud, the disk or the network, so that a
// refusal is always reached before any call that could change something.
package policy

import (
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/dihedron/devstack-mcp-server/internal/config"
	"github.com/dihedron/devstack-mcp-server/internal/keys"
)

// featureRule prefixes the name of a feature in the rule of a refusal.
const featureRule = "features."

// Code is the stable code of a refusal, as the tools report it.
type Code string

// The codes a policy decision carries.
const (
	// CodeDenied is a refusal by an allow-list or a switch.
	CodeDenied Code = "policy_denied"
	// CodeQuota is a refusal by a limit.
	CodeQuota Code = "quota_exceeded"
	// CodeNotManaged is a refusal to act on a resource this server did not create.
	CodeNotManaged Code = "not_managed"
	// CodeNotOwner is a resource of another user.
	CodeNotOwner Code = "not_owner"
	// CodeConfirmation is a destructive call whose confirmation does not match.
	CodeConfirmation Code = "confirmation_mismatch"
	// CodeInvalid is an argument that is not acceptable whatever the policy.
	CodeInvalid Code = "invalid_argument"
)

// Metadata that marks a resource as created by this server.
const (
	// ManagedByKey is the metadata key of the ownership tag.
	ManagedByKey = "managed-by"
	// ManagedByValue is its value.
	ManagedByValue = "devstack-mcp-server"
	// UserKey is the metadata key, or the name of the tag, of the user who
	// created a resource.
	UserKey = ReservedMetadataPrefix + "user"
	// ReservedMetadataPrefix is the prefix of the metadata keys the server owns.
	ReservedMetadataPrefix = "mcp-"
)

// Limits on what the agent supplies.
const (
	// MaxUserData is the largest user data, in bytes.
	MaxUserData    = 16 * 1024
	maxServerName  = 63
	maxKeypairName = 64
)

var (
	serverNamePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{1,50}$`)
)

// Error is a decision against the agent. Its message names the rule and says
// what is allowed, so that the agent can correct itself; it cannot widen the
// policy.
type Error struct {
	// Code classifies the refusal.
	Code Code
	// Rule is the name of the policy setting that decided.
	Rule string
	// Message is what to tell the agent.
	Message string
}

// Error implements error.
func (e *Error) Error() string { return string(e.Code) + ": " + e.Rule + ": " + e.Message }

func denied(rule, format string, args ...any) error {
	return &Error{Code: CodeDenied, Rule: rule, Message: fmt.Sprintf(format, args...)}
}

func invalid(rule, format string, args ...any) error {
	return &Error{Code: CodeInvalid, Rule: rule, Message: fmt.Sprintf(format, args...)}
}

// Policy is the operator's policy, ready to decide.
type Policy struct {
	cfg         config.Policy
	features    map[string]bool
	sshPrefixes []netip.Prefix
}

// New prepares a policy from the limits and the feature map. It refuses what the configuration would have refused
// (an invalid prefix, a world-open prefix without the switch), so that a
// Policy built by hand cannot be laxer than one read from a file.
func New(cfg config.Policy, features map[string]bool) (*Policy, error) {
	p := &Policy{cfg: cfg, features: maps.Clone(features)}
	p.cfg.AllowedFlavors = slices.Clone(cfg.AllowedFlavors)
	p.cfg.AllowedImages = slices.Clone(cfg.AllowedImages)
	p.cfg.AllowedNetworks = slices.Clone(cfg.AllowedNetworks)
	for _, text := range cfg.SSHSourceCIDRs {
		prefix, err := netip.ParsePrefix(text)
		if err != nil {
			return nil, fmt.Errorf("ssh_source_cidrs: %q is not a CIDR prefix", text)
		}
		prefix = prefix.Masked()
		if prefix.Bits() == 0 && !p.Enabled(config.FeatureSSHWorldOpen) {
			return nil, fmt.Errorf("ssh_source_cidrs: %q opens SSH to the world: the feature ssh.world_open is off", text)
		}
		p.sshPrefixes = append(p.sshPrefixes, prefix)
	}
	return p, nil
}

// ---- features ---------------------------------------------------------------

// Enabled reports whether the operator switched a feature on.
func (p *Policy) Enabled(feature string) bool { return p.features[feature] }

// Require refuses what needs a feature that is off.
func (p *Policy) Require(feature string) error {
	if p.Enabled(feature) {
		return nil
	}
	return denied(featureRule+feature, "the feature %s is not enabled", feature)
}

// ---- allow-lists ------------------------------------------------------------

func allows(list []string, name string) bool { return len(list) == 0 || slices.Contains(list, name) }

func checkList(rule, what string, list []string, name string) error {
	if allows(list, name) {
		return nil
	}
	return denied(rule, "%s %q is not allowed; allowed: %s", what, name, strings.Join(list, ", "))
}

// AllowsImage, AllowsFlavor and AllowsNetwork say whether a name passes its
// allow-list; the list tools use them to show only what the agent may use.
func (p *Policy) AllowsImage(name string) bool   { return allows(p.cfg.AllowedImages, name) }
func (p *Policy) AllowsFlavor(name string) bool  { return allows(p.cfg.AllowedFlavors, name) }
func (p *Policy) AllowsNetwork(name string) bool { return allows(p.cfg.AllowedNetworks, name) }

// Image, Flavor and Network refuse a name that is not in the allow-list; an
// empty list allows everything.
func (p *Policy) Image(name string) error {
	return checkList("allowed_images", "image", p.cfg.AllowedImages, name)
}

// Flavor refuses a flavor that is not in the allow-list.
func (p *Policy) Flavor(name string) error {
	return checkList("allowed_flavors", "flavor", p.cfg.AllowedFlavors, name)
}

// Network refuses a network that is not in the allow-list.
func (p *Policy) Network(name string) error {
	return checkList("allowed_networks", "network", p.cfg.AllowedNetworks, name)
}

// ---- limits -----------------------------------------------------------------

// Usage is what the managed servers already use.
type Usage struct {
	Servers, VCPUs, RAMMB, VolumeGB int
	// Volumes and Ports count those this server created.
	Volumes, Ports int
}

// Request is what one new server would add (besides itself).
type Request struct {
	VCPUs, RAMMB, VolumeGB int
}

// Capacity refuses a new server that would take the managed total over a
// limit; a limit of zero is no limit.
func (p *Policy) Capacity(use Usage, req Request) error {
	over := func(rule, what string, limit, current, add int) error {
		if limit > 0 && current+add > limit {
			return &Error{Code: CodeQuota, Rule: rule, Message: fmt.Sprintf("%s: %d in use by the managed servers, %d requested, limit %d", what, current, add, limit)}
		}
		return nil
	}
	for _, err := range []error{
		over("max_servers", "servers", p.cfg.MaxServers, use.Servers, 1),
		over("max_vcpus", "vCPUs", p.cfg.MaxVCPUs, use.VCPUs, req.VCPUs),
		over("max_ram_mb", "RAM (MB)", p.cfg.MaxRAMMB, use.RAMMB, req.RAMMB),
		over("max_volume_gb", "volume (GB)", p.cfg.MaxVolumeGB, use.VolumeGB, req.VolumeGB),
	} {
		if err != nil {
			return err
		}
	}
	return nil
}

// Wait is how long a call may wait for a server: what was asked, never more
// than max_wait_seconds, and that maximum if nothing sensible was asked.
func (p *Policy) Wait(seconds int) time.Duration {
	limit := time.Duration(p.cfg.MaxWaitSeconds) * time.Second
	if seconds <= 0 || time.Duration(seconds)*time.Second > limit {
		return limit
	}
	return time.Duration(seconds) * time.Second
}

// ---- names ------------------------------------------------------------------

// ServerName validates the name the agent gave a server and returns the name
// to use: the policy's prefix is put in front unless it is already there. The
// result is a valid DNS label.
func (p *Policy) ServerName(name string) (string, error) {
	if !serverNamePattern.MatchString(name) {
		return "", invalid("name", "a server name starts with a lower case letter and has 2 to 51 lower case letters, digits or '-'")
	}
	if p.cfg.NamePrefix != "" && name == p.cfg.NamePrefix {
		return "", invalid("name", "the name is only the prefix %q: give the server a name of its own", p.cfg.NamePrefix)
	}
	full := p.withPrefix(name)
	if len(full) > maxServerName {
		return "", invalid("name", "the name with the prefix %q is longer than %d characters", p.cfg.NamePrefix, maxServerName)
	}
	return full, nil
}

// KeypairName validates the name the agent gave a key pair and returns the
// name to use: key pairs carry no metadata in Nova, so the prefix is how the
// server recognises its own.
func (p *Policy) KeypairName(name string) (string, error) {
	if err := keys.ValidateName(name); err != nil {
		return "", invalid("name", "%s", err.Error())
	}
	if p.cfg.NamePrefix != "" && name == p.cfg.NamePrefix {
		return "", invalid("name", "the name is only the prefix %q: give the key pair a name of its own", p.cfg.NamePrefix)
	}
	full := p.withPrefix(name)
	if len(full) > maxKeypairName {
		return "", invalid("name", "the name with the prefix %q is longer than %d characters", p.cfg.NamePrefix, maxKeypairName)
	}
	return full, nil
}

func (p *Policy) withPrefix(name string) string {
	if p.cfg.NamePrefix != "" && strings.HasPrefix(name, p.cfg.NamePrefix) {
		return name
	}
	return p.cfg.NamePrefix + name
}

// MatchesPrefix reports whether a server's name is one this policy could have
// given: it carries the prefix, or there is no prefix. A server is ours when it
// also has the ownership tag; either alone can be forged by another user of
// the project.
func (p *Policy) MatchesPrefix(name string) bool {
	return strings.HasPrefix(name, p.cfg.NamePrefix)
}

// IsManagedName reports whether a name carries the policy's prefix; with no
// prefix configured no name does (key pairs have no tag to tell them by).
func (p *Policy) IsManagedName(name string) bool {
	return p.cfg.NamePrefix != "" && strings.HasPrefix(name, p.cfg.NamePrefix)
}

// ---- SSH, user data, metadata, switches --------------------------------------

// SSHSource validates the source an SSH rule is opened to: a CIDR prefix inside
// one of the configured prefixes, and never the whole internet unless the
// operator allowed it. The prefix is returned in canonical form.
func (p *Policy) SSHSource(text string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(text)
	if err != nil {
		return netip.Prefix{}, invalid("ssh_source_cidr", "%q is not a CIDR prefix such as 10.0.0.0/24", truncate(text))
	}
	prefix = prefix.Masked()
	if prefix.Bits() == 0 && !p.Enabled(config.FeatureSSHWorldOpen) {
		return netip.Prefix{}, denied(featureRule+config.FeatureSSHWorldOpen, "SSH cannot be opened to the whole internet")
	}
	if len(p.sshPrefixes) == 0 {
		return netip.Prefix{}, denied("ssh_source_cidrs", "no source is configured for SSH rules")
	}
	for _, allowed := range p.sshPrefixes {
		if allowed.Addr().Is4() == prefix.Addr().Is4() && allowed.Contains(prefix.Addr()) && prefix.Bits() >= allowed.Bits() {
			return prefix, nil
		}
	}
	return netip.Prefix{}, denied("ssh_source_cidrs", "%s is outside the allowed sources: %s", prefix, joinPrefixes(p.sshPrefixes))
}

func joinPrefixes(prefixes []netip.Prefix) string {
	parts := make([]string, len(prefixes))
	for i, prefix := range prefixes {
		parts[i] = prefix.String()
	}
	return strings.Join(parts, ", ")
}

// UserData refuses user data unless the operator allows it: it is code that
// runs as root on the VM. It must not be empty and has a size limit.
func (p *Policy) UserData(data string) error {
	if err := p.Require(config.FeatureServerUserData); err != nil {
		return err
	}
	if data == "" {
		return invalid("user_data", "user data is empty")
	}
	if len(data) > MaxUserData {
		return invalid("user_data", "user data is larger than %d bytes", MaxUserData)
	}
	return nil
}

// Managed refuses to act on a resource this server did not create, unless the
// operator allows it.
func (p *Policy) Managed(managed bool) error {
	if managed || p.Enabled(config.FeatureManageUnmanaged) {
		return nil
	}
	return &Error{Code: CodeNotManaged, Rule: featureRule + config.FeatureManageUnmanaged, Message: "this resource was not created by this server, and the policy does not allow acting on it"}
}

// PerUser reports whether each resource belongs to the user who created it.
func (p *Policy) PerUser() bool { return p.cfg.Ownership != config.OwnershipShared }

// Owner refuses to let the caller change a resource marked as another user's,
// unless the operator allows it. A resource without a mark, made before marks
// existed, is anybody's. The answer never names the other user.
func (p *Policy) Owner(mark, caller string) error {
	if !p.PerUser() || mark == "" || mark == caller || p.Enabled(config.FeatureManageOthers) {
		return nil
	}
	return &Error{Code: CodeNotOwner, Rule: "ownership", Message: "this resource was created by another user, and the policy does not allow acting on it"}
}

// AllowedPublicKeyDirs are the directories a public key file may be read from.
func (p *Policy) AllowedPublicKeyDirs() []string { return slices.Clone(p.cfg.AllowedPublicKeyDirs) }

// RateLimit is the limit of mutating calls per minute (0: none).
func (p *Policy) RateLimit() int { return p.cfg.MaxMutationsPerMinute }

// truncate shortens text from the agent before it is quoted back.
func truncate(text string) string {
	text = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, text)
	if len(text) > 64 {
		return text[:64] + "..."
	}
	return text
}

// SSHSources are the prefixes SSH may be opened to, as configured.
func (p *Policy) SSHSources() []netip.Prefix { return slices.Clone(p.sshPrefixes) }

// Confirm checks the confirmation of a destructive call: it must repeat the
// name of what is destroyed, as the agent gave it or as it really is.
func (p *Policy) Confirm(confirmation string, names ...string) error {
	if confirmation != "" && slices.Contains(names, confirmation) {
		return nil
	}
	return &Error{Code: CodeConfirmation, Rule: "confirm_name", Message: "confirm_name must repeat the name of the resource to destroy exactly"}
}

// ---- existing ports and volumes -----------------------------------------------

// maxAttached is the most existing ports or volumes of one server: the server
// records their ids in a metadata value, which Nova limits to 255 characters.
const maxAttached = 6

// AllowsPort reports whether a port, by id or name, may be attached.
func (p *Policy) AllowsPort(id, name string) bool {
	return allows(p.cfg.AllowedPorts, id) || (len(p.cfg.AllowedPorts) > 0 && name != "" && slices.Contains(p.cfg.AllowedPorts, name))
}

// AllowsVolume reports whether a volume, by id or name, may be attached.
func (p *Policy) AllowsVolume(id, name string) bool {
	return allows(p.cfg.AllowedVolumes, id) || (len(p.cfg.AllowedVolumes) > 0 && name != "" && slices.Contains(p.cfg.AllowedVolumes, name))
}

// Attachments checks how many ports (new and existing) and existing volumes a
// server would have.
func (p *Policy) Attachments(nics, volumes int) error {
	limit := func(rule string, configured, n int) error {
		max := maxAttached
		if configured > 0 && configured < max {
			max = configured
		}
		if n > max {
			code := CodeQuota
			return &Error{Code: code, Rule: rule, Message: fmt.Sprintf("%d requested, at most %d allowed", n, max)}
		}
		return nil
	}
	if err := limit("max_nics_per_server", p.cfg.MaxNICsPerServer, nics); err != nil {
		return err
	}
	return limit("max_volumes_per_server", p.cfg.MaxVolumesPerServer, volumes)
}

var resourceRefPattern = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N} ._:/@+-]{0,127}$`)

// ResourceRef validates what the agent calls a port or a volume: an id or a
// name, short, printable, never starting with a space or a symbol.
func (p *Policy) ResourceRef(what, ref string) (string, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" || !utf8.ValidString(ref) || !resourceRefPattern.MatchString(ref) {
		return "", invalid(what, "a %s is given by its id or its name: up to 128 letters, digits, spaces and . _ : / @ + -", what)
	}
	return ref, nil
}
