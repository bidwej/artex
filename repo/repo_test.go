// Repo-hygiene guards for the ARTEX tree. These complement the sandbox
// guards (./sandbox) by policing the repository itself; they never touch
// the network or the runtime topology.
package repo

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true,
	".venv": true, "dist": true,
}

// bannedPowerShell is the set of PowerShell file extensions refused in the
// tree: operator tooling must be cross-platform (Go commands or POSIX
// shell), not Windows-only.
var bannedPowerShell = map[string]bool{
	".ps1": true, ".psm1": true, ".psd1": true,
}

// repoRoot locates the checkout root via go.mod.
func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found above working directory")
		}
		dir = parent
	}
}

// TestNoPowerShellScripts fails if any PowerShell script exists in the
// tracked tree. Use Go (cmd/) or POSIX shell for anything that must run
// on more than one platform.
func TestNoPowerShellScripts(t *testing.T) {
	root := repoRoot(t)
	var found []string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if bannedPowerShell[strings.ToLower(filepath.Ext(path))] {
			found = append(found, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(found) > 0 {
		t.Errorf("PowerShell scripts are banned (platform-specific); rewrite as Go or POSIX shell:\n  %s",
			strings.Join(found, "\n  "))
	}
}
