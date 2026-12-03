package tools

import (
	"strconv"

	"github.com/dihedron/devstack-mcp-server/internal/devstack"
	"github.com/dihedron/devstack-mcp-server/internal/policy"
)

// volumeMetadata is the metadata key under which the server records the size of
// the boot volume it created: Nova does not know it.
const volumeMetadata = policy.ReservedMetadataPrefix + "volume-gb"

// usageOf is what the managed servers use, counted against the policy limits.
func (d Deps) usageOf(servers []devstack.Server) policy.Usage {
	var use policy.Usage
	for _, s := range servers {
		if !d.managed(s) {
			continue
		}
		use.Servers++
		use.VCPUs += s.FlavorVCPUs
		use.RAMMB += s.FlavorRAMMB
		if gb, err := strconv.Atoi(s.Metadata[volumeMetadata]); err == nil && gb > 0 {
			use.VolumeGB += gb
		}
	}
	return use
}
