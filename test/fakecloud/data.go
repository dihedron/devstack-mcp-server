package fakecloud

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"
)

// Image is a Glance image.
type Image struct {
	ID, Name, Status string
	MinDiskGB        int
	MinRAMMB         int
	// Properties are extra image properties, such as os_admin_user.
	Properties map[string]string
}

// Flavor is a Nova flavor.
type Flavor struct {
	ID, Name string
	VCPUs    int
	RAMMB    int
	DiskGB   int
}

// Network is a Neutron network with its subnets' CIDRs.
type Network struct {
	ID, Name string
	External bool
	CIDRs    []string
}

// Keypair is a Nova key pair.
type Keypair struct {
	Name, Type, Fingerprint, PublicKey string
}

// Address is an address of a server.
type Address struct {
	Network, Addr string
	// Floating says whether it is a floating address (else fixed).
	Floating bool
}

// Server is a Nova server.
type Server struct {
	ID, Name, Status string
	ImageID          string
	FlavorID         string
	KeyName          string
	Created          time.Time
	Metadata         map[string]string
	Addresses        []Address
	SecurityGroups   []string
	// Fault is the message of the server's fault, if it has one.
	Fault string
	// ConsoleLog is what the server printed on its console.
	ConsoleLog string
	// UserData is what the boot request carried, still base64 encoded.
	UserData string

	// buildPolls is how many reads of a BUILD server are left before it
	// becomes ACTIVE (or ERROR); networkID is where it will get its address.
	buildPolls  int
	networkID   string
	failBuild   string
	portIDs     []string
	attachments []attachment
}

// attachment is a volume attached to a server.
type attachment struct{ volumeID, device string }

type data struct {
	images   []Image
	flavors  []Flavor
	networks []Network
	keypairs []Keypair
	servers  []Server
}

// AddImage, AddFlavor, AddNetwork, AddKeypair and AddServer seed the cloud.
func (c *Cloud) AddImage(i Image) {
	c.mu.Lock()
	c.data.images = append(c.data.images, i)
	c.mu.Unlock()
}
func (c *Cloud) AddFlavor(f Flavor) {
	c.mu.Lock()
	c.data.flavors = append(c.data.flavors, f)
	c.mu.Unlock()
}
func (c *Cloud) AddNetwork(n Network) {
	c.mu.Lock()
	c.data.networks = append(c.data.networks, n)
	c.mu.Unlock()
}
func (c *Cloud) AddKeypair(k Keypair) {
	c.mu.Lock()
	c.data.keypairs = append(c.data.keypairs, k)
	c.mu.Unlock()
}

// AddServer seeds a server; a zero Created is now.
func (c *Cloud) AddServer(s Server) {
	if s.Created.IsZero() {
		s.Created = time.Now().UTC()
	}
	if s.Status == "" {
		s.Status = "ACTIVE"
	}
	c.mu.Lock()
	c.data.servers = append(c.data.servers, s)
	c.mu.Unlock()
}

// Servers is a copy of the servers, for tests that check what a call did.
func (c *Cloud) Servers() []Server {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.data.servers)
}

// serveData answers the read requests for the seeded resources; it reports
// whether the request was one of them.
func (c *Cloud) serveData(w http.ResponseWriter, r *http.Request, body []byte) bool {
	c.mu.Lock()
	d := data{
		images: slices.Clone(c.data.images), flavors: slices.Clone(c.data.flavors), networks: slices.Clone(c.data.networks),
		keypairs: slices.Clone(c.data.keypairs), servers: slices.Clone(c.data.servers),
	}
	// a floating IP shows among the addresses of the server whose port it is on
	for i := range d.servers {
		for _, p := range c.state.ports {
			if p.DeviceID != d.servers[i].ID {
				continue
			}
			for _, f := range c.state.floating {
				if f.PortID == p.ID && !c.state.staleIPs {
					d.servers[i].Addresses = append(slices.Clone(d.servers[i].Addresses), Address{Network: networkName(d.networks, p.NetworkID), Addr: f.Address, Floating: true})
				}
			}
		}
	}
	c.mu.Unlock()
	path := r.URL.Path

	switch {
	case r.Method == http.MethodGet && path == "/image/v2/images":
		out := []any{}
		for _, i := range d.images {
			image := map[string]any{"id": i.ID, "name": i.Name, "status": i.Status, "min_disk": i.MinDiskGB, "min_ram": i.MinRAMMB, "visibility": "public", "tags": []string{}}
			for k, v := range i.Properties {
				image[k] = v
			}
			out = append(out, image)
		}
		writeJSON(w, 200, map[string]any{"images": out, "first": "/v2/images", "schema": "/v2/schemas/images"})
	case r.Method == http.MethodGet && path == "/compute/v2.1/flavors/detail":
		out := []any{}
		for _, f := range d.flavors {
			out = append(out, map[string]any{"id": f.ID, "name": f.Name, "vcpus": f.VCPUs, "ram": f.RAMMB, "disk": f.DiskGB,
				"swap": "", "OS-FLV-EXT-DATA:ephemeral": 0, "os-flavor-access:is_public": true, "rxtx_factor": 1.0})
		}
		writeJSON(w, 200, map[string]any{"flavors": out})
	case r.Method == http.MethodGet && path == "/network/v2.0/networks":
		out := []any{}
		for _, n := range d.networks {
			subnets := []string{}
			for i := range n.CIDRs {
				subnets = append(subnets, n.ID+"-subnet-"+string(rune('a'+i)))
			}
			out = append(out, map[string]any{"id": n.ID, "name": n.Name, "status": "ACTIVE", "router:external": n.External, "subnets": subnets, "admin_state_up": true})
		}
		writeJSON(w, 200, map[string]any{"networks": out})
	case r.Method == http.MethodGet && path == "/network/v2.0/subnets":
		out := []any{}
		for _, n := range d.networks {
			for i, cidr := range n.CIDRs {
				out = append(out, map[string]any{"id": n.ID + "-subnet-" + string(rune('a'+i)), "network_id": n.ID, "cidr": cidr, "ip_version": 4})
			}
		}
		writeJSON(w, 200, map[string]any{"subnets": out})
	case r.Method == http.MethodGet && path == "/compute/v2.1/os-keypairs":
		out := []any{}
		for _, k := range d.keypairs {
			out = append(out, map[string]any{"keypair": map[string]any{"name": k.Name, "type": k.Type, "fingerprint": k.Fingerprint, "public_key": k.PublicKey}})
		}
		writeJSON(w, 200, map[string]any{"keypairs": out})
	case r.Method == http.MethodGet && path == "/compute/v2.1/servers/detail":
		out := []any{}
		for _, s := range d.servers {
			out = append(out, serverJSON(s))
		}
		writeJSON(w, 200, map[string]any{"servers": out})
	case strings.HasPrefix(path, "/compute/v2.1/servers/"):
		return c.serveServer(w, r, body, d.servers, strings.TrimPrefix(path, "/compute/v2.1/servers/"))
	default:
		return false
	}
	return true
}

// serveServer answers GET /servers/{id} and the console output action.
func (c *Cloud) serveServer(w http.ResponseWriter, r *http.Request, body []byte, servers []Server, rest string) bool {
	id, action, _ := strings.Cut(rest, "/")
	var server *Server
	for i := range servers {
		if servers[i].ID == id {
			server = &servers[i]
		}
	}
	notFound := func() {
		writeJSON(w, http.StatusNotFound, map[string]any{"itemNotFound": map[string]any{"code": 404, "message": "Instance could not be found"}})
	}
	switch {
	case r.Method == http.MethodGet && action == "":
		if server == nil {
			notFound()
			return true
		}
		writeJSON(w, 200, map[string]any{"server": serverJSON(*server)})
	case r.Method == http.MethodPost && action == "action":
		var req struct {
			Console *struct {
				Length int `json:"length"`
			} `json:"os-getConsoleOutput"`
		}
		if json.Unmarshal(body, &req) != nil || req.Console == nil {
			return false // a state-changing action: not served by the read-only fake
		}
		if server == nil {
			notFound()
			return true
		}
		lines := strings.Split(strings.TrimRight(server.ConsoleLog, "\n"), "\n")
		if n := req.Console.Length; n > 0 && n < len(lines) {
			lines = lines[len(lines)-n:]
		}
		writeJSON(w, 200, map[string]any{"output": strings.Join(lines, "\n")})
	default:
		return false
	}
	return true
}

func serverJSON(s Server) map[string]any {
	addresses := map[string]any{}
	for _, a := range s.Addresses {
		kind := "fixed"
		if a.Floating {
			kind = "floating"
		}
		list, _ := addresses[a.Network].([]any)
		addresses[a.Network] = append(list, map[string]any{"addr": a.Addr, "version": 4, "OS-EXT-IPS:type": kind, "OS-EXT-IPS-MAC:mac_addr": "fa:16:3e:00:00:01"})
	}
	groups := []any{}
	for _, g := range s.SecurityGroups {
		groups = append(groups, map[string]any{"name": g})
	}
	var image any = ""
	if s.ImageID != "" {
		image = map[string]any{"id": s.ImageID}
	}
	out := map[string]any{
		"id": s.ID, "name": s.Name, "status": s.Status, "tenant_id": "p-1", "user_id": "u-1",
		"created": s.Created.UTC().Format(time.RFC3339), "updated": s.Created.UTC().Format(time.RFC3339),
		"flavor": map[string]any{"id": s.FlavorID}, "image": image, "key_name": s.KeyName,
		"metadata": nonNil(s.Metadata), "addresses": addresses, "security_groups": groups,
		"OS-EXT-STS:vm_state": "active",
	}
	if s.KeyName == "" {
		out["key_name"] = nil
	}
	if s.Fault != "" {
		out["fault"] = map[string]any{"code": 500, "message": s.Fault, "created": s.Created.UTC().Format(time.RFC3339)}
	}
	return out
}

func nonNil(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}

func networkName(networks []Network, id string) string {
	for _, n := range networks {
		if n.ID == id {
			return n.Name
		}
	}
	return id
}
