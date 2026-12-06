package devstack

import "time"

// Image is a Glance image.
type Image struct {
	ID, Name, Status string
	MinDiskGB        int
	MinRAMMB         int
	// AdminUser is the image's os_admin_user property: the login name the image
	// says it has, if it says.
	AdminUser string
}

// Flavor is a Nova flavor.
type Flavor struct {
	ID, Name string
	VCPUs    int
	RAMMB    int
	DiskGB   int
}

// Network is a Neutron network with the CIDRs of its subnets.
type Network struct {
	ID, Name string
	External bool
	CIDRs    []string
}

// Keypair is a Nova key pair; the key material is deliberately not read.
type Keypair struct {
	Name, Type, Fingerprint string
}

// Address is an address of a server.
type Address struct {
	Network, Addr string
	// Floating says whether it is a floating address (else fixed).
	Floating bool
}

// Server is a Nova server with the names of its image and flavor resolved.
type Server struct {
	ID, Name, Status   string
	ImageID, ImageName string
	FlavorID           string
	FlavorName         string
	FlavorVCPUs        int
	FlavorRAMMB        int
	FlavorDiskGB       int
	KeyName            string
	Created            time.Time
	Metadata           map[string]string
	Addresses          []Address
	SecurityGroups     []string
	// Fault is the message of the server's fault, if it has one. It is text of
	// the cloud: untrusted.
	Fault string
}

// FloatingIP is a floating IP address.
type FloatingIP struct {
	ID, Address, NetworkID string
	// PortID is the port it is associated with, empty if it is free.
	PortID string
	// Managed says that this server allocated it: only those are released.
	Managed bool
}

// SSHAccess is what EnsureSSHAccess did, so that a rollback undoes exactly that.
type SSHAccess struct {
	// GroupID and GroupName identify the security group.
	GroupID, GroupName string
	// GroupCreated is true if this call created the group.
	GroupCreated bool
	// RuleIDs are the rules this call added.
	RuleIDs []string
}

// CreateServerOptions is what a new server is made of.
type CreateServerOptions struct {
	Name     string
	ImageID  string
	FlavorID string
	// PortIDs are the ports to boot on, in order; VolumeIDs are the data
	// volumes to attach. Nova never deletes either with the server.
	PortIDs          []string
	VolumeIDs        []string
	KeyName          string
	AvailabilityZone string
	UserData         string
	Metadata         map[string]string
	// BootVolumeGB, if positive, boots from a new volume of this size, deleted
	// with the server.
	BootVolumeGB int
}

// Port is a Neutron port.
type Port struct {
	ID string
	// Name is text of the cloud: untrusted.
	Name        string
	NetworkID   string
	FixedIPs    []string
	MAC, Status string
	// DeviceID and DeviceOwner say what the port is bound to.
	DeviceID, DeviceOwner string
	// Tags are text of the cloud: untrusted.
	Tags []string
	// SecurityGroups are the ids of the groups of the port.
	SecurityGroups []string
}

// Free reports whether nothing is bound to the port and it is down: only such
// a port can be given to a new server.
func (p Port) Free() bool { return p.DeviceID == "" && p.DeviceOwner == "" && p.Status == "DOWN" }

// Volume is a Cinder volume.
type Volume struct {
	ID string
	// Name is text of the cloud: untrusted.
	Name        string
	SizeGB      int
	Type        string
	Status      string
	Bootable    bool
	Multiattach bool
	// Attached is how many servers it is attached to.
	Attached int
	// Metadata is text of the cloud: untrusted.
	Metadata map[string]string
}

// Free reports whether the volume can be attached as a data disk: available,
// attached to nothing, not bootable (a system disk) and not shared.
func (v Volume) Free() bool {
	return v.Status == "available" && v.Attached == 0 && !v.Bootable && !v.Multiattach
}

// VolumeAttachment is a volume attached to a server.
type VolumeAttachment struct {
	VolumeID, Device string
}
