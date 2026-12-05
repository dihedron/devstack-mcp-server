package fakecloud

// Ports, volumes, their tags and metadata, and what is attached to a server.

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
)

const volumePrefix = "/volume/v3/p-1/volumes"

// ForbidFixedIPs makes the cloud refuse a chosen address, as Neutron does on a
// network the project does not own.
func (c *Cloud) ForbidFixedIPs() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.state.forbidFixedIPs = true
}

// StickDetaches makes the guest never release what is detached.
func (c *Cloud) StickDetaches() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.state.stickDetaches = true
}

func portBody(p Port) map[string]any {
	status := p.Status
	if status == "" {
		status = "ACTIVE"
	}
	tags := p.Tags
	if tags == nil {
		tags = []string{}
	}
	return map[string]any{"id": p.ID, "name": p.Name, "device_id": p.DeviceID, "device_owner": p.DeviceOwner, "network_id": p.NetworkID, "status": status,
		"mac_address": "fa:16:3e:00:00:02", "tags": tags, "security_groups": p.SecurityGroups,
		"fixed_ips": []any{map[string]any{"ip_address": p.IP, "subnet_id": p.NetworkID + "-subnet-a"}}}
}

func volumeBody(v Volume) map[string]any {
	attachments := []any{}
	if v.AttachedTo != "" {
		attachments = append(attachments, map[string]any{"server_id": v.AttachedTo, "volume_id": v.ID})
	}
	return map[string]any{"id": v.ID, "name": v.Name, "size": v.SizeGB, "status": v.Status, "volume_type": v.Type, "metadata": v.Metadata,
		"bootable": fmt.Sprint(v.Bootable), "multiattach": v.Multiattch, "attachments": attachments}
}

// serveResources answers for ports, volumes, metadata and attachments; c.mu is
// held.
func (c *Cloud) serveResources(w http.ResponseWriter, r *http.Request, body []byte) bool {
	path := r.URL.Path
	reply := func(status int, v any) { writeJSON(w, status, v) }
	fail := func(status int, message string) {
		reply(status, map[string]any{"error": map[string]any{"code": status, "message": message}})
	}
	done := func(status int) { w.WriteHeader(status) }
	switch {
	case path == neutronPrefix+"ports" && r.Method == http.MethodGet:
		device := r.URL.Query().Get("device_id")
		out := []any{}
		for _, p := range c.state.ports {
			if device == "" || p.DeviceID == device {
				out = append(out, portBody(p))
			}
		}
		reply(200, map[string]any{"ports": out})
	case path == neutronPrefix+"ports" && r.Method == http.MethodPost:
		var req struct {
			Port struct {
				Name      string `json:"name"`
				NetworkID string `json:"network_id"`
				FixedIPs  []struct {
					IP string `json:"ip_address"`
				} `json:"fixed_ips"`
				SecurityGroups []string `json:"security_groups"`
			} `json:"port"`
		}
		if json.Unmarshal(body, &req) != nil {
			fail(400, "malformed port")
			return true
		}
		p := Port{ID: c.newID(), Name: req.Port.Name, NetworkID: req.Port.NetworkID, Status: "DOWN", SecurityGroups: req.Port.SecurityGroups, existing: true}
		if len(req.Port.FixedIPs) > 0 {
			if c.state.forbidFixedIPs {
				fail(403, "rule:create_port:fixed_ips:ip_address is disallowed by policy")
				return true
			}
			p.IP = req.Port.FixedIPs[0].IP
			if slices.ContainsFunc(c.state.ports, func(o Port) bool { return o.NetworkID == p.NetworkID && o.IP == p.IP }) {
				fail(409, "IP address "+p.IP+" already allocated")
				return true
			}
		} else {
			p.IP = c.ip("10.0.0", 100)
		}
		c.state.ports = append(c.state.ports, p)
		reply(201, map[string]any{"port": portBody(p)})
	case strings.HasPrefix(path, neutronPrefix+"ports/"):
		id, rest, _ := strings.Cut(strings.TrimPrefix(path, neutronPrefix+"ports/"), "/")
		i := slices.IndexFunc(c.state.ports, func(p Port) bool { return p.ID == id })
		if i < 0 {
			fail(404, "Port not found")
			return true
		}
		p := &c.state.ports[i]
		kind, tag, _ := strings.Cut(rest, "/")
		switch {
		case rest == "" && r.Method == http.MethodDelete:
			c.state.ports = slices.Delete(c.state.ports, i, i+1)
			done(204)
		case kind == "tags" && tag == "" && r.Method == http.MethodPut:
			var req struct {
				Tags []string `json:"tags"`
			}
			_ = json.Unmarshal(body, &req)
			p.Tags = req.Tags
			reply(200, map[string]any{"tags": p.Tags})
		case kind == "tags" && r.Method == http.MethodPut:
			if !slices.Contains(p.Tags, tag) {
				p.Tags = append(p.Tags, tag)
			}
			done(201)
		case kind == "tags" && r.Method == http.MethodDelete:
			p.Tags = slices.DeleteFunc(p.Tags, func(t string) bool { return t == tag })
			done(204)
		default:
			return false
		}
	case path == volumePrefix+"/detail" && r.Method == http.MethodGet:
		out := []any{}
		for _, v := range c.state.volumes {
			out = append(out, volumeBody(v))
		}
		reply(200, map[string]any{"volumes": out})
	case path == volumePrefix && r.Method == http.MethodPost:
		var req struct {
			Volume struct {
				Name     string            `json:"name"`
				Size     int               `json:"size"`
				Type     string            `json:"volume_type"`
				Metadata map[string]string `json:"metadata"`
			} `json:"volume"`
		}
		if json.Unmarshal(body, &req) != nil || req.Volume.Size <= 0 {
			fail(400, "malformed volume")
			return true
		}
		v := Volume{ID: c.newID(), Name: req.Volume.Name, SizeGB: req.Volume.Size, Type: req.Volume.Type, Status: "available", Metadata: req.Volume.Metadata}
		c.state.volumes = append(c.state.volumes, v)
		reply(202, map[string]any{"volume": volumeBody(v)})
	case strings.HasPrefix(path, volumePrefix+"/"):
		id := strings.TrimPrefix(path, volumePrefix+"/")
		i := slices.IndexFunc(c.state.volumes, func(v Volume) bool { return v.ID == id })
		if i < 0 {
			fail(404, "Volume not found")
			return true
		}
		v := &c.state.volumes[i]
		switch r.Method {
		case http.MethodGet:
			reply(200, map[string]any{"volume": volumeBody(*v)})
		case http.MethodDelete:
			if v.Status != "available" {
				fail(400, "Volume status must be available")
				return true
			}
			c.state.volumes = slices.Delete(c.state.volumes, i, i+1)
			done(202)
		case http.MethodPut:
			var req struct {
				Volume struct {
					Metadata map[string]string `json:"metadata"`
				} `json:"volume"`
			}
			_ = json.Unmarshal(body, &req)
			v.Metadata = maps.Clone(req.Volume.Metadata)
			reply(200, map[string]any{"volume": volumeBody(*v)})
		default:
			return false
		}
	case strings.HasPrefix(path, novaPrefix+"servers/"):
		id, rest, _ := strings.Cut(strings.TrimPrefix(path, novaPrefix+"servers/"), "/")
		kind, item, _ := strings.Cut(rest, "/")
		i := slices.IndexFunc(c.data.servers, func(s Server) bool { return s.ID == id })
		if i < 0 || (kind != "metadata" && kind != "os-volume_attachments" && kind != "os-interface") || r.Method == http.MethodGet {
			return false
		}
		s := &c.data.servers[i]
		switch kind {
		case "metadata":
			if r.Method == http.MethodDelete {
				delete(s.Metadata, item)
				done(204)
				return true
			}
			var req struct {
				Metadata map[string]string `json:"metadata"`
			}
			_ = json.Unmarshal(body, &req)
			if s.Metadata == nil {
				s.Metadata = map[string]string{}
			}
			maps.Copy(s.Metadata, req.Metadata)
			reply(200, map[string]any{"metadata": s.Metadata})
		case "os-volume_attachments":
			c.serveVolumeAttachment(r, body, s, item, reply, fail, done)
		case "os-interface":
			c.serveInterface(r, body, s, item, reply, fail, done)
		}
	default:
		return false
	}
	return true
}

type replyFunc = func(int, any)

func (c *Cloud) serveVolumeAttachment(r *http.Request, body []byte, s *Server, item string, reply replyFunc, fail func(int, string), done func(int)) {
	if r.Method == http.MethodPost {
		var req struct {
			Attachment struct {
				VolumeID string `json:"volumeId"`
			} `json:"volumeAttachment"`
		}
		_ = json.Unmarshal(body, &req)
		i := slices.IndexFunc(c.state.volumes, func(v Volume) bool { return v.ID == req.Attachment.VolumeID })
		if i < 0 || c.state.volumes[i].Status != "available" {
			fail(409, "the volume is not available")
			return
		}
		c.state.volumes[i].Status, c.state.volumes[i].AttachedTo = "in-use", s.ID
		device := fmt.Sprintf("/dev/vd%c", 'b'+len(s.attachments))
		s.attachments = append(s.attachments, attachment{volumeID: req.Attachment.VolumeID, device: device})
		reply(200, map[string]any{"volumeAttachment": map[string]any{"volumeId": req.Attachment.VolumeID, "serverId": s.ID, "device": device}})
		return
	}
	if !c.state.stickDetaches {
		for i := range c.state.volumes {
			if v := &c.state.volumes[i]; v.ID == item && v.AttachedTo == s.ID {
				v.Status, v.AttachedTo = "available", ""
			}
		}
		s.attachments = slices.DeleteFunc(s.attachments, func(a attachment) bool { return a.volumeID == item })
	}
	done(202)
}

func (c *Cloud) serveInterface(r *http.Request, body []byte, s *Server, item string, reply replyFunc, fail func(int, string), done func(int)) {
	if r.Method == http.MethodPost {
		var req struct {
			Attachment struct {
				PortID string `json:"port_id"`
			} `json:"interfaceAttachment"`
		}
		_ = json.Unmarshal(body, &req)
		i := slices.IndexFunc(c.state.ports, func(p Port) bool { return p.ID == req.Attachment.PortID })
		if i < 0 || c.state.ports[i].DeviceID != "" {
			fail(409, "the port is in use")
			return
		}
		p := &c.state.ports[i]
		p.DeviceID, p.DeviceOwner, p.Status = s.ID, "compute:nova", "ACTIVE"
		s.Addresses = append(s.Addresses, Address{Network: networkName(c.data.networks, p.NetworkID), Addr: p.IP})
		reply(200, map[string]any{"interfaceAttachment": map[string]any{"port_id": p.ID, "net_id": p.NetworkID}})
		return
	}
	if !c.state.stickDetaches {
		for i := range c.state.ports {
			if p := &c.state.ports[i]; p.ID == item && p.DeviceID == s.ID {
				p.DeviceID, p.DeviceOwner, p.Status = "", "", "DOWN"
				s.Addresses = slices.DeleteFunc(s.Addresses, func(a Address) bool { return a.Addr == p.IP })
			}
		}
	}
	done(202)
}
