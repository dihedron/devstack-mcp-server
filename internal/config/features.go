package config

import "slices"

// The features the operator switches on or off in the "features" map. What the
// map does not name is off.
const (
	FeatureServerCreate          = "server.create"
	FeatureServerDelete          = "server.delete"
	FeatureServerStart           = "server.start"
	FeatureServerStop            = "server.stop"
	FeatureServerReboot          = "server.reboot"
	FeatureServerPause           = "server.pause"
	FeatureServerUnpause         = "server.unpause"
	FeatureServerShelve          = "server.shelve"
	FeatureServerUnshelve        = "server.unshelve"
	FeatureServerFloatingIP      = "server.floating_ip"
	FeatureServerUserData        = "server.user_data"
	FeatureServerExistingPorts   = "server.existing_ports"
	FeatureServerExistingVolumes = "server.existing_volumes"
	FeatureServerMounts          = "server.mounts"
	FeaturePortCreate            = "port.create"
	FeaturePortDelete            = "port.delete"
	FeaturePortFixedIP           = "port.fixed_ip"
	FeaturePortAttach            = "port.attach"
	FeaturePortDetach            = "port.detach"
	FeatureVolumeCreate          = "volume.create"
	FeatureVolumeDelete          = "volume.delete"
	FeatureVolumeAttach          = "volume.attach"
	FeatureVolumeDetach          = "volume.detach"
	FeatureTagWrite              = "tag.write"
	FeatureKeypairCreate         = "keypair.create"
	FeatureKeypairImport         = "keypair.import"
	FeatureKeypairDelete         = "keypair.delete"
	FeatureManageUnmanaged       = "manage.unmanaged"
	FeatureSSHWorldOpen          = "ssh.world_open"
	FeatureSecurityGroupCreate   = "security_group.create"
	FeatureSecurityGroupDelete   = "security_group.delete"
	FeatureSecurityGroupRules    = "security_group.rules"
	FeatureIngressWorldOpen      = "ingress.world_open"
	FeatureManageOthers          = "manage.others"
)

// FeatureNames are all the features there are.
var FeatureNames = []string{
	FeatureServerCreate, FeatureServerDelete, FeatureServerStart, FeatureServerStop, FeatureServerReboot,
	FeatureServerPause, FeatureServerUnpause, FeatureServerShelve, FeatureServerUnshelve,
	FeatureServerFloatingIP, FeatureServerUserData, FeatureServerExistingPorts, FeatureServerExistingVolumes, FeatureServerMounts,
	FeaturePortCreate, FeaturePortDelete, FeaturePortFixedIP, FeaturePortAttach, FeaturePortDetach,
	FeatureVolumeCreate, FeatureVolumeDelete, FeatureVolumeAttach, FeatureVolumeDetach,
	FeatureTagWrite, FeatureKeypairCreate, FeatureKeypairImport, FeatureKeypairDelete,
	FeatureManageUnmanaged, FeatureSSHWorldOpen,
	FeatureSecurityGroupCreate, FeatureSecurityGroupDelete, FeatureSecurityGroupRules, FeatureIngressWorldOpen,
	FeatureManageOthers,
}

func knownFeature(name string) bool { return slices.Contains(FeatureNames, name) }
