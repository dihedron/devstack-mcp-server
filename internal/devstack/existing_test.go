package devstack

import (
	"context"
	"testing"
	"time"

	"github.com/dihedron/devstack-mcp-server/test/fakecloud"
)

func TestPortsAndVolumes(t *testing.T) {
	client, fake := seeded(t)
	fake.AddPort(fakecloud.Port{ID: "p-free", Name: "spare", NetworkID: "net-1", IP: "10.0.0.50"})
	fake.AddPort(fakecloud.Port{ID: "p-bound", NetworkID: "net-1", IP: "10.0.0.51", DeviceID: "some-server", DeviceOwner: "compute:nova"})
	fake.AddVolume(fakecloud.Volume{ID: "v-free", Name: "data", SizeGB: 10, Type: "ssd"})
	fake.AddVolume(fakecloud.Volume{ID: "v-used", SizeGB: 5, Status: "in-use", AttachedTo: "some-server"})
	fake.AddVolume(fakecloud.Volume{ID: "v-boot", SizeGB: 5, Bootable: true})
	fake.AddVolume(fakecloud.Volume{ID: "v-shared", SizeGB: 5, Multiattch: true})
	ctx := context.Background()

	ports, err := client.Ports(ctx)
	if err != nil || len(ports) != 2 {
		t.Fatalf("ports: %v %+v", err, ports)
	}
	if p := ports[0]; p.ID != "p-free" || p.Name != "spare" || p.NetworkID != "net-1" || len(p.FixedIPs) != 1 || p.FixedIPs[0] != "10.0.0.50" || !p.Free() {
		t.Errorf("free port: %+v", p)
	}
	if ports[1].Free() {
		t.Errorf("a bound port is not free: %+v", ports[1])
	}

	volumes, err := client.Volumes(ctx)
	if err != nil || len(volumes) != 4 {
		t.Fatalf("volumes: %v %+v", err, volumes)
	}
	free := map[string]bool{}
	for _, v := range volumes {
		free[v.ID] = v.Free()
	}
	if !free["v-free"] || free["v-used"] || free["v-boot"] || free["v-shared"] {
		t.Errorf("which are free: %v", free)
	}
	if v := volumes[0]; v.SizeGB != 10 || v.Type != "ssd" || v.Name != "data" || v.Status != "available" {
		t.Errorf("volume: %+v", v)
	}
}

func TestServerOnExistingPortsAndVolumes(t *testing.T) {
	client, fake := seeded(t)
	fake.AddPort(fakecloud.Port{ID: "p-free", NetworkID: "net-1", IP: "10.0.0.50"})
	fake.AddVolume(fakecloud.Volume{ID: "v-free", SizeGB: 10})
	ctx := context.Background()

	id, err := client.CreateServer(ctx, CreateServerOptions{
		Name: "mcp-x", ImageID: "img-1", FlavorID: "f-1", PortIDs: []string{"p-free"}, VolumeIDs: []string{"v-free"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Wait(ctx, id, time.Millisecond, func(s Server) bool { return s.Status == "ACTIVE" }, nil); err != nil {
		t.Fatal(err)
	}
	bound, err := client.ServerPorts(ctx, id)
	if err != nil || len(bound) != 1 || bound[0].ID != "p-free" {
		t.Fatalf("the ports of the server: %v %+v", err, bound)
	}
	attached, err := client.ServerVolumes(ctx, id)
	if err != nil || len(attached) != 1 || attached[0].VolumeID != "v-free" || attached[0].Device != "/dev/vdb" {
		t.Fatalf("the volumes of the server: %v %+v", err, attached)
	}

	// the port is taken now: another server cannot have it
	_, err = client.CreateServer(ctx, CreateServerOptions{Name: "mcp-y", ImageID: "img-1", FlavorID: "f-1", PortIDs: []string{"p-free"}})
	if e, isCloud := err.(*Error); !isCloud || e.Code != CodeConflict {
		t.Errorf("a port in use is a conflict: %v", err)
	}

	// deleting the server frees what it was given and deletes neither
	if err := client.DeleteServer(ctx, id); err != nil {
		t.Fatal(err)
	}
	ports, _ := client.Ports(ctx)
	volumes, _ := client.Volumes(ctx)
	if len(ports) != 1 || !ports[0].Free() || len(volumes) != 1 || !volumes[0].Free() {
		t.Errorf("after the delete: %+v %+v", ports, volumes)
	}
}
