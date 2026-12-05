package config

import (
	"strings"
	"testing"
)

// F-2: the feature map is strict, absent means false, and JSON is accepted.
func TestFeatures(t *testing.T) {
	cfg, err := Parse([]byte("cloud: c\nfeatures:\n  server.create: true\n  server.delete: false\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Features[FeatureServerCreate] || cfg.Features[FeatureServerDelete] || cfg.Features[FeatureVolumeCreate] {
		t.Errorf("features: %v", cfg.Features)
	}
	cfg, err = Parse([]byte(`{"cloud": "c", "features": {"volume.create": true}}`))
	if err != nil || !cfg.Features[FeatureVolumeCreate] {
		t.Errorf("JSON: %v %v", cfg, err)
	}
	for text, want := range map[string]string{
		"cloud: c\nfeatures:\n  server.destroy: true\n": "server.destroy",
		"cloud: c\nfeatures:\n  server.create: maybe\n": "line 3",
		"cloud: c\npolicy:\n  allow_delete: true\n":     "allow_delete",
	} {
		if _, err := Parse([]byte(text)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want an error about %q", text, err, want)
		}
	}
}
