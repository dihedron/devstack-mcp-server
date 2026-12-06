package serve

import (
	"math"
	"os"

	"github.com/dihedron/devstack-mcp-server/internal/tools"
)

// ownerMark is the mark of the user who runs the agent: the caller of a
// service, else the user of this process. It is empty where the platform has
// no user id.
func ownerMark(callerUID *uint32) string {
	if callerUID != nil {
		return tools.OwnerMark(*callerUID)
	}
	if uid := os.Getuid(); uid >= 0 && uid <= math.MaxUint32 {
		return tools.OwnerMark(uint32(uid))
	}
	return ""
}
