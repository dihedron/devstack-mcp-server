package fakecloud

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
)

// SecurityGroup is a Neutron security group with its rules.
type SecurityGroup struct {
	ID, Name, Description string
	Tags                  []string
	Rules                 []SecurityRule
}

// SecurityRule is an ingress or egress rule of a security group.
type SecurityRule struct {
	ID, Direction, Protocol, RemoteIPPrefix string
	RemoteGroupID, EtherType                string
	PortMin, PortMax                        int
}

// FloatingIP is a Neutron floating IP.
type FloatingIP struct {
	ID, Address, NetworkID, PortID, Description string
}

// Port is a Neutron port. A port made by the test (AddPort) is "existing": a
// server that is booted on it releases it when it is deleted; a port that a
// server made for itself goes with the server.
type Port struct {
	ID, Name, NetworkID, IP string
	// DeviceID and DeviceOwner say what the port is bound to; both empty is free.
	DeviceID, DeviceOwner string
	// Status is DOWN for a free port.
	Status string
	// Tags and SecurityGroups are the port's own.
	Tags, SecurityGroups []string
	existing             bool
}

// Volume is a Cinder volume.
type Volume struct {
	ID, Name   string
	SizeGB     int
	Type       string
	Status     string // available, in-use
	Bootable   bool
	Multiattch bool
	// AttachedTo is the id of the server the volume is attached to.
	AttachedTo string
	Metadata   map[string]string
	// deleteWithServer is what the boot request said about the volume.
	deleteWithServer bool
}

type failRule struct {
	method, prefix string
	status         int
}

// writeState is what the write operations create, on top of the seeded data.
type writeState struct {
	groups   []SecurityGroup
	floating []FloatingIP
	ports    []Port
	volumes  []Volume
	// taken says what somebody else grabs just before the next server is created
	takePorts   []string
	takeVolumes []string
	nextIP      int
	staleIPs    bool   // servers do not list their floating IPs yet
	buildPolls  int    // reads of a new server in BUILD before it settles
	failBuild   string // when set, new servers end in ERROR with this fault

	forbidFixedIPs, stickDetaches bool
}

// SetBuildPolls sets how many reads of a new server show it in BUILD before it
// settles (the default is 1: the first read still shows BUILD).
func (c *Cloud) SetBuildPolls(n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.state.buildPolls = n
}

// FailBuilds makes the servers created from now on end in ERROR with this fault.
func (c *Cloud) FailBuilds(fault string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.state.failBuild = fault
}

// StaleAddresses leaves floating IPs out of the servers' addresses, as Nova
// does until its network cache catches up with Neutron.
func (c *Cloud) StaleAddresses() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.state.staleIPs = true
}

// Keypairs, SecurityGroups, FloatingIPs are copies of what the cloud holds.
func (c *Cloud) Keypairs() []Keypair {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.data.keypairs)
}

// SecurityGroups is a copy of the security groups.
func (c *Cloud) SecurityGroups() []SecurityGroup {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := slices.Clone(c.state.groups)
	for i := range out {
		out[i].Rules = slices.Clone(out[i].Rules)
	}
	return out
}

// FloatingIPs is a copy of the floating IPs.
func (c *Cloud) FloatingIPs() []FloatingIP {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.state.floating)
}

// AddFloatingIP seeds a floating IP.
func (c *Cloud) AddFloatingIP(f FloatingIP) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.state.floating = append(c.state.floating, f)
}

// AddSecurityGroup seeds a security group.
func (c *Cloud) AddSecurityGroup(g SecurityGroup) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if g.ID == "" {
		g.ID = c.newID()
	}
	c.state.groups = append(c.state.groups, g)
}

// newID makes a UUID; c.mu must be held.
func (c *Cloud) newID() string {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		panic("fakecloud: no entropy")
	}
	raw[6] = raw[6]&0x0f | 0x40
	raw[8] = raw[8]&0x3f | 0x80
	h := hex.EncodeToString(raw)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

func (c *Cloud) ip(prefix string, base int) string {
	c.state.nextIP++
	return fmt.Sprintf("%s.%d", prefix, base+c.state.nextIP)
}

const (
	novaPrefix    = "/compute/v2.1/"
	neutronPrefix = "/network/v2.0/"
)

// serveWrite answers the requests that change the cloud, and the Neutron reads
// that go with them; it reports whether the request was one of them. A read of
// a server also moves a server in BUILD along.
func (c *Cloud) serveWrite(w http.ResponseWriter, r *http.Request, body []byte) bool {
	path := r.URL.Path
	reply := func(status int, v any) { writeJSON(w, status, v) }
	missing := func(what string) {
		reply(http.StatusNotFound, map[string]any{"itemNotFound": map[string]any{"code": 404, "message": what + " could not be found"}})
	}
	conflict := func(message string) {
		reply(http.StatusConflict, map[string]any{"conflictingRequest": map[string]any{"code": 409, "message": message}})
	}
	badRequest := func(message string) {
		reply(http.StatusBadRequest, map[string]any{"badRequest": map[string]any{"code": 400, "message": message}})
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.serveResources(w, r, body) {
		return true
	}

	switch {
	// ---- key pairs
	case r.Method == http.MethodPost && path == novaPrefix+"os-keypairs":
		var req struct {
			Keypair struct {
				Name      string `json:"name"`
				PublicKey string `json:"public_key"`
				Type      string `json:"type"`
			} `json:"keypair"`
		}
		if json.Unmarshal(body, &req) != nil {
			badRequest("malformed key pair")
			return true
		}
		k := req.Keypair
		if k.Name == "" || k.PublicKey == "" {
			badRequest("a key pair needs a name and a public key")
			return true
		}
		for _, existing := range c.data.keypairs {
			if existing.Name == k.Name {
				conflict("Key pair '" + k.Name + "' already exists.")
				return true
			}
		}
		sum := sha256.Sum256([]byte(k.PublicKey))
		fingerprint := hex.EncodeToString(sum[:16])
		typ := k.Type
		if typ == "" {
			typ = "ssh"
		}
		c.data.keypairs = append(c.data.keypairs, Keypair{Name: k.Name, Type: typ, Fingerprint: fingerprint, PublicKey: k.PublicKey})
		reply(200, map[string]any{"keypair": map[string]any{"name": k.Name, "type": typ, "fingerprint": fingerprint, "public_key": k.PublicKey, "user_id": "u-1"}})
	case r.Method == http.MethodDelete && strings.HasPrefix(path, novaPrefix+"os-keypairs/"):
		name := strings.TrimPrefix(path, novaPrefix+"os-keypairs/")
		for i, k := range c.data.keypairs {
			if k.Name == name {
				c.data.keypairs = slices.Delete(c.data.keypairs, i, i+1)
				w.WriteHeader(http.StatusAccepted)
				return true
			}
		}
		missing("Keypair " + name)

	// ---- servers
	case r.Method == http.MethodPost && path == novaPrefix+"servers":
		c.createServer(w, body, reply, badRequest)
	case r.Method == http.MethodGet && path == novaPrefix+"servers/detail":
		for i := range c.data.servers {
			c.settle(&c.data.servers[i])
		}
		return false
	case strings.HasPrefix(path, novaPrefix+"servers/"):
		id, action, _ := strings.Cut(strings.TrimPrefix(path, novaPrefix+"servers/"), "/")
		i := slices.IndexFunc(c.data.servers, func(s Server) bool { return s.ID == id })
		switch {
		case r.Method == http.MethodGet && action == "":
			if i >= 0 {
				c.settle(&c.data.servers[i])
			}
			return false
		case r.Method == http.MethodGet && action == "os-volume_attachments":
			if i < 0 {
				missing("Instance " + id)
				return true
			}
			out := []any{}
			for _, a := range c.data.servers[i].attachments {
				out = append(out, map[string]any{"id": a.volumeID, "volumeId": a.volumeID, "serverId": id, "device": a.device})
			}
			reply(200, map[string]any{"volumeAttachments": out})
		case r.Method == http.MethodDelete && action == "":
			if i < 0 {
				missing("Instance " + id)
				return true
			}
			c.data.servers = slices.Delete(c.data.servers, i, i+1)
			c.state.ports = slices.DeleteFunc(c.state.ports, func(p Port) bool { return p.DeviceID == id && !p.existing })
			c.release(id)
			for j := range c.state.floating {
				if c.state.floating[j].PortID != "" && !c.hasPort(c.state.floating[j].PortID) {
					c.state.floating[j].PortID = ""
				}
			}
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && action == "action":
			if isConsoleRead(r, body) {
				return false
			}
			if i < 0 {
				missing("Instance " + id)
				return true
			}
			var req map[string]json.RawMessage
			if json.Unmarshal(body, &req) != nil {
				badRequest("malformed action")
				return true
			}
			s := &c.data.servers[i]
			switch {
			case req["os-stop"] != nil:
				if s.Status != "ACTIVE" {
					conflict("Cannot 'stop' instance " + id + " while it is in vm_state " + strings.ToLower(s.Status))
					return true
				}
				s.Status = "SHUTOFF"
			case req["os-start"] != nil:
				if s.Status != "SHUTOFF" {
					conflict("Cannot 'start' instance " + id + " while it is in vm_state " + strings.ToLower(s.Status))
					return true
				}
				s.Status = "ACTIVE"
			case req["reboot"] != nil:
				var reboot struct {
					Type string `json:"type"`
				}
				_ = json.Unmarshal(req["reboot"], &reboot)
				if s.Status != "ACTIVE" && (s.Status != "SHUTOFF" || reboot.Type != "HARD") {
					conflict("Cannot 'reboot' instance " + id + " while it is in vm_state " + strings.ToLower(s.Status))
					return true
				}
				s.Status = "ACTIVE"
			case hasKey(req, "pause"):
				if !move(s, "PAUSED", "ACTIVE") {
					conflict("Cannot 'pause' instance " + id + " while it is in vm_state " + strings.ToLower(s.Status))
					return true
				}
			case hasKey(req, "unpause"):
				if !move(s, "ACTIVE", "PAUSED") {
					conflict("Cannot 'unpause' instance " + id + " while it is in vm_state " + strings.ToLower(s.Status))
					return true
				}
			case hasKey(req, "shelve"):
				if !move(s, "SHELVED_OFFLOADED", "ACTIVE", "SHUTOFF", "PAUSED") {
					conflict("Cannot 'shelve' instance " + id + " while it is in vm_state " + strings.ToLower(s.Status))
					return true
				}
			case hasKey(req, "unshelve"):
				if !move(s, "ACTIVE", "SHELVED_OFFLOADED") {
					conflict("Cannot 'unshelve' instance " + id + " while it is in vm_state " + strings.ToLower(s.Status))
					return true
				}
			default:
				badRequest("unsupported action")
				return true
			}
			w.WriteHeader(http.StatusAccepted)
		default:
			return false
		}

	// ---- security groups
	case r.Method == http.MethodGet && path == neutronPrefix+"security-groups":
		name := r.URL.Query().Get("name")
		out := []any{}
		for _, g := range c.state.groups {
			if name == "" || g.Name == name {
				out = append(out, groupJSON(g))
			}
		}
		reply(200, map[string]any{"security_groups": out})
	case r.Method == http.MethodPost && path == neutronPrefix+"security-groups":
		var req struct {
			Group struct {
				Name        string `json:"name"`
				Description string `json:"description"`
			} `json:"security_group"`
		}
		if json.Unmarshal(body, &req) != nil || req.Group.Name == "" {
			badRequest("a security group needs a name")
			return true
		}
		g := SecurityGroup{ID: c.newID(), Name: req.Group.Name, Description: req.Group.Description}
		c.state.groups = append(c.state.groups, g)
		reply(http.StatusCreated, map[string]any{"security_group": groupJSON(g)})
	case r.Method == http.MethodDelete && strings.HasPrefix(path, neutronPrefix+"security-groups/"):
		id := strings.TrimPrefix(path, neutronPrefix+"security-groups/")
		i := slices.IndexFunc(c.state.groups, func(g SecurityGroup) bool { return g.ID == id })
		if i < 0 {
			reply(http.StatusNotFound, map[string]any{"NeutronError": map[string]any{"message": "Security group not found"}})
			return true
		}
		if slices.ContainsFunc(c.state.ports, func(p Port) bool { return slices.Contains(p.SecurityGroups, id) }) {
			reply(http.StatusConflict, map[string]any{"NeutronError": map[string]any{"message": "Security Group " + id + " in use."}})
			return true
		}
		c.state.groups = slices.Delete(c.state.groups, i, i+1)
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPut && strings.HasPrefix(path, neutronPrefix+"security-groups/") && strings.HasSuffix(path, "/tags"):
		id := strings.TrimSuffix(strings.TrimPrefix(path, neutronPrefix+"security-groups/"), "/tags")
		i := slices.IndexFunc(c.state.groups, func(g SecurityGroup) bool { return g.ID == id })
		var req struct {
			Tags []string `json:"tags"`
		}
		if i < 0 || json.Unmarshal(body, &req) != nil {
			reply(http.StatusNotFound, map[string]any{"NeutronError": map[string]any{"message": "Security group not found"}})
			return true
		}
		c.state.groups[i].Tags = req.Tags
		reply(200, map[string]any{"tags": req.Tags})
	case r.Method == http.MethodPost && path == neutronPrefix+"security-group-rules":
		var req struct {
			Rule struct {
				GroupID        string `json:"security_group_id"`
				Direction      string `json:"direction"`
				Protocol       string `json:"protocol"`
				PortMin        int    `json:"port_range_min"`
				PortMax        int    `json:"port_range_max"`
				RemoteIPPrefix string `json:"remote_ip_prefix"`
				RemoteGroupID  string `json:"remote_group_id"`
				EtherType      string `json:"ethertype"`
			} `json:"security_group_rule"`
		}
		if json.Unmarshal(body, &req) != nil {
			badRequest("malformed rule")
			return true
		}
		i := slices.IndexFunc(c.state.groups, func(g SecurityGroup) bool { return g.ID == req.Rule.GroupID })
		if i < 0 {
			reply(http.StatusNotFound, map[string]any{"NeutronError": map[string]any{"message": "Security group not found"}})
			return true
		}
		if req.Rule.Protocol == "icmp" && req.Rule.EtherType == "IPv6" {
			req.Rule.Protocol = "ipv6-icmp" // as Neutron stores it
		}
		rule := SecurityRule{ID: c.newID(), Direction: req.Rule.Direction, Protocol: req.Rule.Protocol, RemoteIPPrefix: req.Rule.RemoteIPPrefix, RemoteGroupID: req.Rule.RemoteGroupID, EtherType: req.Rule.EtherType, PortMin: req.Rule.PortMin, PortMax: req.Rule.PortMax}
		c.state.groups[i].Rules = append(c.state.groups[i].Rules, rule)
		reply(http.StatusCreated, map[string]any{"security_group_rule": ruleJSON(rule, req.Rule.GroupID)})
	case r.Method == http.MethodDelete && strings.HasPrefix(path, neutronPrefix+"security-group-rules/"):
		id := strings.TrimPrefix(path, neutronPrefix+"security-group-rules/")
		for gi := range c.state.groups {
			for ri, rule := range c.state.groups[gi].Rules {
				if rule.ID == id {
					c.state.groups[gi].Rules = slices.Delete(c.state.groups[gi].Rules, ri, ri+1)
					w.WriteHeader(http.StatusNoContent)
					return true
				}
			}
		}
		reply(http.StatusNotFound, map[string]any{"NeutronError": map[string]any{"message": "Security group rule not found"}})

	// ---- ports and floating IPs
	case r.Method == http.MethodGet && path == neutronPrefix+"floatingips":
		q := r.URL.Query()
		out := []any{}
		for _, f := range c.state.floating {
			if (q.Get("port_id") == "" || f.PortID == q.Get("port_id")) && (q.Get("description") == "" || f.Description == q.Get("description")) {
				out = append(out, c.floatingJSON(f))
			}
		}
		reply(200, map[string]any{"floatingips": out})
	case r.Method == http.MethodPost && path == neutronPrefix+"floatingips":
		var req struct {
			Floating struct {
				NetworkID   string `json:"floating_network_id"`
				PortID      string `json:"port_id"`
				Description string `json:"description"`
			} `json:"floatingip"`
		}
		if json.Unmarshal(body, &req) != nil {
			badRequest("malformed floating IP")
			return true
		}
		external := false
		for _, n := range c.data.networks {
			if n.ID == req.Floating.NetworkID && n.External {
				external = true
			}
		}
		if !external {
			badRequest("the floating network is not an external network")
			return true
		}
		f := FloatingIP{ID: c.newID(), NetworkID: req.Floating.NetworkID, PortID: req.Floating.PortID, Description: req.Floating.Description, Address: c.ip("203.0.113", 100)}
		c.state.floating = append(c.state.floating, f)
		reply(http.StatusCreated, map[string]any{"floatingip": c.floatingJSON(f)})
	case (r.Method == http.MethodPut || r.Method == http.MethodDelete) && strings.HasPrefix(path, neutronPrefix+"floatingips/"):
		id := strings.TrimPrefix(path, neutronPrefix+"floatingips/")
		i := slices.IndexFunc(c.state.floating, func(f FloatingIP) bool { return f.ID == id })
		if i < 0 {
			reply(http.StatusNotFound, map[string]any{"NeutronError": map[string]any{"message": "Floating IP not found"}})
			return true
		}
		if r.Method == http.MethodDelete {
			c.state.floating = slices.Delete(c.state.floating, i, i+1)
			w.WriteHeader(http.StatusNoContent)
			return true
		}
		var req struct {
			Floating struct {
				PortID *string `json:"port_id"`
			} `json:"floatingip"`
		}
		if json.Unmarshal(body, &req) != nil {
			badRequest("malformed floating IP")
			return true
		}
		c.state.floating[i].PortID = ""
		if req.Floating.PortID != nil {
			c.state.floating[i].PortID = *req.Floating.PortID
		}
		reply(200, map[string]any{"floatingip": c.floatingJSON(c.state.floating[i])})
	default:
		return false
	}
	return true
}

// createServer handles POST /servers; c.mu is held.
func (c *Cloud) createServer(w http.ResponseWriter, body []byte, reply func(int, any), badRequest func(string)) {
	var req struct {
		Server struct {
			Name           string              `json:"name"`
			ImageRef       string              `json:"imageRef"`
			FlavorRef      string              `json:"flavorRef"`
			KeyName        string              `json:"key_name"`
			Metadata       map[string]string   `json:"metadata"`
			SecurityGroups []map[string]string `json:"security_groups"`
			Networks       []map[string]string `json:"networks"`
			UserData       string              `json:"user_data"`
			BlockDevices   []struct {
				UUID                string `json:"uuid"`
				SourceType          string `json:"source_type"`
				BootIndex           int    `json:"boot_index"`
				DeleteOnTermination bool   `json:"delete_on_termination"`
			} `json:"block_device_mapping_v2"`
		} `json:"server"`
	}
	if json.Unmarshal(body, &req) != nil || req.Server.Name == "" {
		badRequest("a server needs a name")
		return
	}
	s := req.Server
	// somebody else was quicker than the caller's check
	for _, id := range c.state.takePorts {
		if i := slices.IndexFunc(c.state.ports, func(p Port) bool { return p.ID == id }); i >= 0 {
			c.state.ports[i].DeviceID, c.state.ports[i].DeviceOwner, c.state.ports[i].Status = "someone-elses-server", "compute:nova", "ACTIVE"
		}
	}
	for _, id := range c.state.takeVolumes {
		if i := slices.IndexFunc(c.state.volumes, func(v Volume) bool { return v.ID == id }); i >= 0 {
			c.state.volumes[i].Status, c.state.volumes[i].AttachedTo = "in-use", "someone-elses-server"
		}
	}
	c.state.takePorts, c.state.takeVolumes = nil, nil
	if !slices.ContainsFunc(c.data.flavors, func(f Flavor) bool { return f.ID == s.FlavorRef }) {
		badRequest("Invalid flavorRef provided.")
		return
	}
	if s.ImageRef != "" && !slices.ContainsFunc(c.data.images, func(i Image) bool { return i.ID == s.ImageRef }) {
		badRequest("Invalid imageRef provided.")
		return
	}
	if s.KeyName != "" && !slices.ContainsFunc(c.data.keypairs, func(k Keypair) bool { return k.Name == s.KeyName }) {
		badRequest("Invalid key_name provided.")
		return
	}
	groups := []string{}
	for _, g := range s.SecurityGroups {
		if !slices.ContainsFunc(c.state.groups, func(have SecurityGroup) bool { return have.Name == g["name"] }) {
			badRequest("Security group " + g["name"] + " not found.")
			return
		}
		groups = append(groups, g["name"])
	}
	network := ""
	var portIDs []string
	for _, n := range s.Networks {
		if id := n["port"]; id != "" {
			i := slices.IndexFunc(c.state.ports, func(p Port) bool { return p.ID == id })
			if i < 0 {
				badRequest("Neither network nor port " + id + " could be found.")
				return
			}
			if c.state.ports[i].DeviceID != "" {
				reply(http.StatusConflict, map[string]any{"conflictingRequest": map[string]any{"code": 409, "message": "Port " + id + " is still in use."}})
				return
			}
			portIDs = append(portIDs, id)
			continue
		}
		network = n["uuid"]
		if !slices.ContainsFunc(c.data.networks, func(have Network) bool { return have.ID == network }) {
			badRequest("Network " + network + " could not be found.")
			return
		}
	}
	// as Nova: with a block device mapping, something must be the boot device
	if len(s.BlockDevices) > 0 {
		boot := false
		for _, b := range s.BlockDevices {
			boot = boot || b.BootIndex == 0
		}
		if !boot {
			badRequest("Block Device Mapping is Invalid: Boot sequence for the instance and image/block device mapping combination is not valid.")
			return
		}
	}
	var volumeIDs []string
	for _, b := range s.BlockDevices {
		if b.SourceType != "volume" {
			continue
		}
		i := slices.IndexFunc(c.state.volumes, func(v Volume) bool { return v.ID == b.UUID })
		if i < 0 || c.state.volumes[i].Status != "available" {
			badRequest("Invalid volume: Volume " + b.UUID + " status must be available or downloading to reserve.")
			return
		}
		volumeIDs = append(volumeIDs, b.UUID)
		c.state.volumes[i].deleteWithServer = b.DeleteOnTermination
	}
	polls := c.state.buildPolls
	if polls == 0 {
		polls = 1
	}
	server := Server{
		ID: c.newID(), Name: s.Name, Status: "BUILD", ImageID: s.ImageRef, FlavorID: s.FlavorRef, KeyName: s.KeyName,
		Created: time.Now().UTC(), Metadata: s.Metadata, SecurityGroups: groups, ConsoleLog: "booting\n",
		buildPolls: polls, networkID: network, failBuild: c.state.failBuild, UserData: s.UserData,
	}
	// the server takes its existing ports and volumes at once, as Nova does
	for _, id := range portIDs {
		i := slices.IndexFunc(c.state.ports, func(p Port) bool { return p.ID == id })
		c.state.ports[i].DeviceID, c.state.ports[i].DeviceOwner, c.state.ports[i].Status = server.ID, "compute:nova", "ACTIVE"
		server.portIDs = append(server.portIDs, id)
	}
	for n, id := range volumeIDs {
		i := slices.IndexFunc(c.state.volumes, func(v Volume) bool { return v.ID == id })
		c.state.volumes[i].Status, c.state.volumes[i].AttachedTo = "in-use", server.ID
		server.attachments = append(server.attachments, attachment{volumeID: id, device: "/dev/vd" + string(rune('b'+n))})
	}
	c.data.servers = append(c.data.servers, server)
	reply(http.StatusAccepted, map[string]any{"server": map[string]any{"id": server.ID, "security_groups": []any{}, "links": []any{}}})
}

// settle moves a server in BUILD one read closer to its end state; c.mu is held.
func (c *Cloud) settle(s *Server) {
	if s.Status != "BUILD" {
		return
	}
	if s.buildPolls > 1 {
		s.buildPolls--
		return
	}
	if s.failBuild != "" {
		s.Status, s.Fault = "ERROR", s.failBuild
		return
	}
	s.Status = "ACTIVE"
	for _, n := range c.data.networks {
		if n.ID == s.networkID {
			ip := c.ip("10.0.0", 10)
			s.Addresses = append(s.Addresses, Address{Network: n.Name, Addr: ip})
			c.state.ports = append(c.state.ports, Port{ID: c.newID(), DeviceID: s.ID, DeviceOwner: "compute:nova", NetworkID: n.ID, IP: ip, Status: "ACTIVE"})
		}
	}
	for _, id := range s.portIDs {
		for _, p := range c.state.ports {
			if p.ID == id {
				s.Addresses = append(s.Addresses, Address{Network: networkName(c.data.networks, p.NetworkID), Addr: p.IP})
			}
		}
	}
}

// release frees what a deleted server held: its existing ports are unbound and
// kept, its volumes are kept unless the boot request said to delete them.
func (c *Cloud) release(serverID string) {
	for i := range c.state.ports {
		if p := &c.state.ports[i]; p.DeviceID == serverID && p.existing {
			p.DeviceID, p.DeviceOwner, p.Status = "", "", "DOWN"
		}
	}
	kept := c.state.volumes[:0]
	for _, v := range c.state.volumes {
		if v.AttachedTo == serverID {
			if v.deleteWithServer {
				continue
			}
			v.Status, v.AttachedTo = "available", ""
		}
		kept = append(kept, v)
	}
	c.state.volumes = kept
}

func (c *Cloud) hasPort(id string) bool {
	return slices.ContainsFunc(c.state.ports, func(p Port) bool { return p.ID == id })
}

func groupJSON(g SecurityGroup) map[string]any {
	rules := []any{}
	for _, r := range g.Rules {
		rules = append(rules, ruleJSON(r, g.ID))
	}
	tags := g.Tags
	if tags == nil {
		tags = []string{}
	}
	return map[string]any{"id": g.ID, "name": g.Name, "description": g.Description, "tags": tags, "security_group_rules": rules, "project_id": "p-1", "tenant_id": "p-1"}
}

func ruleJSON(r SecurityRule, groupID string) map[string]any {
	etherType := r.EtherType
	if etherType == "" {
		etherType = "IPv4"
	}
	out := map[string]any{"id": r.ID, "security_group_id": groupID, "direction": r.Direction, "ethertype": etherType, "protocol": r.Protocol, "remote_ip_prefix": r.RemoteIPPrefix, "remote_group_id": r.RemoteGroupID}
	if r.PortMin != 0 {
		out["port_range_min"], out["port_range_max"] = r.PortMin, r.PortMax
	}
	return out
}

func (c *Cloud) floatingJSON(f FloatingIP) map[string]any {
	out := map[string]any{"id": f.ID, "floating_ip_address": f.Address, "floating_network_id": f.NetworkID, "description": f.Description, "status": "ACTIVE", "project_id": "p-1", "tenant_id": "p-1"}
	if f.PortID != "" {
		out["port_id"] = f.PortID
		for _, p := range c.state.ports {
			if p.ID == f.PortID {
				out["fixed_ip_address"] = p.IP
			}
		}
	} else {
		out["port_id"] = nil
	}
	return out
}

// PortOf returns the id of the port of a server, or "".
func (c *Cloud) PortOf(serverID string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, p := range c.state.ports {
		if p.DeviceID == serverID {
			return p.ID
		}
	}
	return ""
}

// AddPort seeds an existing port. A zero Status is DOWN, which is what a port
// that nothing is bound to has.
func (c *Cloud) AddPort(p Port) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if p.ID == "" {
		p.ID = c.newID()
	}
	if p.Status == "" {
		p.Status = "DOWN"
		if p.DeviceID != "" {
			p.Status = "ACTIVE"
		}
	}
	p.existing = true
	c.state.ports = append(c.state.ports, p)
}

// AddVolume seeds a volume. A zero Status is available.
func (c *Cloud) AddVolume(v Volume) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if v.ID == "" {
		v.ID = c.newID()
	}
	if v.Status == "" {
		v.Status = "available"
	}
	c.state.volumes = append(c.state.volumes, v)
}

// Ports and Volumes are copies of what the cloud holds.
func (c *Cloud) Ports() []Port {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.state.ports)
}

// Volumes is a copy of the volumes.
func (c *Cloud) Volumes() []Volume {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.state.volumes)
}

// TakeOnNextCreate makes somebody else take these ports and volumes (by id)
// just before the next server is created: the check of the caller was right
// when it was made and is wrong by the time the server is booted.
func (c *Cloud) TakeOnNextCreate(ports, volumes []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.state.takePorts, c.state.takeVolumes = ports, volumes
}

// hasKey reports whether a request names an action; its value may be null.
func hasKey(req map[string]json.RawMessage, key string) bool {
	_, found := req[key]
	return found
}

// move takes a server to a state if it is in one of those it can come from.
func move(s *Server, to string, from ...string) bool {
	if !slices.Contains(from, s.Status) {
		return false
	}
	s.Status = to
	return true
}
