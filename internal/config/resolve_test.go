package config

import (
	"strings"
	"testing"
)

func TestResolve(t *testing.T) {
	_, path := fixture(t, validConfigYAML)
	resolved, err := Resolve(Options{Config: path})
	if err != nil {
		t.Fatal(err)
	}
	if resolved.Cloud.Name != "mycloud" || resolved.Config.Cloud != "mycloud" {
		t.Errorf("unexpected: %+v", resolved)
	}
	// --cloud overrides the file
	resolved, err = Resolve(Options{Config: path, Cloud: "other"})
	if err != nil || resolved.Cloud.Name != "other" {
		t.Errorf("the flag must override the file: %v", err)
	}
	if _, err = Resolve(Options{Config: path, Cloud: "nope"}); err == nil || !strings.Contains(err.Error(), "nope") {
		t.Errorf("an unknown cloud is an error: %v", err)
	}
	// the cloud named by the file need not be there when --cloud names another
	_, path = fixture(t, "cloud: gone\n")
	if _, err = Resolve(Options{Config: path, Cloud: "mycloud"}); err != nil {
		t.Errorf("--cloud replaces the name in the file: %v", err)
	}
	if _, err = Resolve(Options{Config: path}); err == nil {
		t.Error("a cloud that is not in clouds.yaml is an error")
	}
}
