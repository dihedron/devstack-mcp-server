package tools

// Whose a resource is: the mark of the user who created it, written when it
// is made and checked before it is changed.

import (
	"fmt"
	"strings"

	"github.com/dihedron/devstack-mcp-server/internal/policy"
)

// OwnerMark is the mark of the user with this uid.
func OwnerMark(uid uint32) string { return fmt.Sprintf("uid-%d", uid) }

// mayChange refuses a resource of another user.
func (d Deps) mayChange(mark string) error { return d.Policy.Owner(mark, d.Owner) }

// mayAct is the check before a change: the resource is the server's own (or
// the operator allows others) and, if it is, the caller's.
func (d Deps) mayAct(managed bool, mark string) error {
	if err := d.Policy.Managed(managed); err != nil {
		return err
	}
	if managed {
		return d.mayChange(mark)
	}
	return nil
}

// ownerOf says what a read shows of a resource's mark: never the mark itself.
func (d Deps) ownerOf(mark string) string {
	switch mark {
	case "":
		return "nobody"
	case d.Owner:
		return "you"
	}
	return "other"
}

// withMark puts the caller's mark into the metadata of a new resource.
func (d Deps) withMark(metadata map[string]string) map[string]string {
	if d.Owner != "" {
		metadata[policy.UserKey] = d.Owner
	}
	return metadata
}

// tagMark is the mark in the "key=value" tags of a port or a group.
func tagMark(tags []string) string {
	for _, tag := range tags {
		if value, found := strings.CutPrefix(tag, policy.UserKey+"="); found {
			return value
		}
	}
	return ""
}

// markTag is the tag a new port or group gets.
func (d Deps) markTags(tags []string) []string {
	if d.Owner != "" {
		tags = append(tags, policy.UserKey+"="+d.Owner)
	}
	return tags
}
