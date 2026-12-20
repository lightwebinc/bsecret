package module

import (
	"runtime/debug"
	"testing"
)

func TestDepVersion(t *testing.T) {
	cases := []struct {
		name string
		deps []*debug.Module
		want string
	}{
		{"absent", []*debug.Module{{Path: "github.com/lightwebinc/borg", Version: "v0.15.0"}}, "unversioned"},
		{"tagged", []*debug.Module{{Path: "github.com/lightwebinc/borg", Version: "v0.15.0"}, {Path: modulePath, Version: "v0.14.0"}}, modulePath + " v0.14.0"},
		{"replaced", []*debug.Module{{Path: modulePath, Version: "v0.13.0", Replace: &debug.Module{Path: "../bsecret"}}}, modulePath + " v0.13.0"},
		{"replaced by a directory", []*debug.Module{{Path: modulePath, Version: "v0.13.0", Replace: &debug.Module{Path: "../bsecret", Version: "(devel)"}}}, modulePath + " v0.13.0"},
		{"replaced versioned", []*debug.Module{{Path: modulePath, Version: "v0.13.0", Replace: &debug.Module{Path: "example.com/fork", Version: "v0.13.1"}}}, modulePath + " v0.13.1"},
		{"devel", []*debug.Module{{Path: modulePath, Version: "(devel)"}}, "unversioned"},
	}
	for _, c := range cases {
		if got := depVersion(c.deps); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
	// The test binary builds this module as its main module, not a dependency.
	if Build != "unversioned" {
		t.Errorf("Build in a test binary: got %q, want unversioned", Build)
	}
}
