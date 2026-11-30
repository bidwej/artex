// Command guardtask installs, removes, or smoke-runs the daily ARTEX
// runtime egress guard (ADR-0002) using the platform scheduler:
// schtasks on Windows, the user's crontab elsewhere. It must be run from
// anywhere inside the repository checkout.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

const taskName = "ARTEX Runtime Egress Guard"

const guardCommand = "ARTEX_RUNTIME_GUARD=1 go test -tags guard ./sandbox/ -run TestRuntimeEgress -count=1"

func main() {
	op := "install"
	if len(os.Args) > 1 {
		op = os.Args[1]
	}
	root, err := repoRoot()
	if err != nil {
		fatal(err)
	}
	switch op {
	case "install":
		if err := install(root); err != nil {
			fatal(err)
		}
		fmt.Println("smoke-testing the guard once (this boots the sandbox for real)...")
		if err := runGuard(root); err != nil {
			fatal(fmt.Errorf("guard smoke test failed: %w", err))
		}
		fmt.Println("guard passed; daily schedule is active")
	case "remove":
		if err := remove(); err != nil {
			fatal(err)
		}
		fmt.Println("daily guard schedule removed")
	case "run":
		if err := runGuard(root); err != nil {
			fatal(err)
		}
		fmt.Println("guard passed")
	default:
		fmt.Fprintf(os.Stderr, "usage: guardtask [install|remove|run] (default install)\n")
		os.Exit(2)
	}
}

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "guardtask: %v\n", err)
	os.Exit(1)
}

// repoRoot walks up from the working directory to the nearest go.mod that
// names the ARTEX module.
func repoRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		data, err := os.ReadFile(filepath.Join(dir, "go.mod"))
		if err == nil && strings.Contains(string(data), "Autumn-27/artex") {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("not run from inside the ARTEX checkout")
		}
		dir = parent
	}
}

// runGuard executes the guard once in the repository root, streaming output.
func runGuard(root string) error {
	cmd := exec.Command("go", "test", "-tags", "guard", "./sandbox/", "-run", "TestRuntimeEgress", "-count=1", "-v")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "ARTEX_RUNTIME_GUARD=1")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}

func install(root string) error {
	if runtime.GOOS == "windows" {
		return installWindows(root)
	}
	return installCron(root)
}

func remove() error {
	if runtime.GOOS == "windows" {
		// schtasks /Delete exits non-zero if absent; treat that as success.
		out, err := exec.Command("schtasks", "/Delete", "/TN", taskName, "/F").CombinedOutput()
		if err != nil && !strings.Contains(string(out), "cannot find") {
			return fmt.Errorf("schtasks /Delete: %v: %s", err, out)
		}
		fmt.Println("scheduled task deleted (or was not present)")
		return nil
	}
	return removeCron()
}

// installWindows registers a daily 06:17 task that runs the guard through
// Git Bash (off the hour/half-hour to avoid colliding with other schedulers).
func installWindows(root string) error {
	bash := `C:\Program Files\Git\bin\bash.exe`
	if _, err := os.Stat(bash); err != nil {
		var lookErr error
		bash, lookErr = exec.LookPath("bash.exe")
		if lookErr != nil {
			return fmt.Errorf("Git for Windows bash not found; install Git or add bash.exe to PATH")
		}
	}
	unixRoot := filepath.ToSlash(root)
	if vol := filepath.VolumeName(root); vol != "" {
		unixRoot = "/" + strings.ToLower(strings.TrimSuffix(vol, ":")) + strings.TrimPrefix(unixRoot, vol)
	}
	tr := fmt.Sprintf(`"%s" -lc "cd %s && %s"`, bash, unixRoot, guardCommand)
	out, err := exec.Command("schtasks", "/Create", "/TN", taskName, "/SC", "DAILY", "/ST", "06:17", "/F", "/TR", tr).CombinedOutput()
	if err != nil {
		return fmt.Errorf("schtasks /Create: %v: %s", err, out)
	}
	return nil
}

// installCron appends the guard line to the user's crontab (deduplicated).
func installCron(root string) error {
	goBin, err := exec.LookPath("go")
	if err != nil {
		return fmt.Errorf("go not found on PATH: %w", err)
	}
	line := fmt.Sprintf("17 6 * * * cd %s && ARTEX_RUNTIME_GUARD=1 %s test -tags guard ./sandbox/ -run TestRuntimeEgress -count=1 # %s", root, goBin, taskName)
	existing, _ := exec.Command("crontab", "-l").Output()
	var kept []string
	for _, l := range strings.Split(strings.TrimRight(string(existing), "\n"), "\n") {
		if l != "" && !strings.Contains(l, taskName) {
			kept = append(kept, l)
		}
	}
	newTab := strings.Join(append(kept, line), "\n") + "\n"
	cmd := exec.Command("crontab", "-")
	cmd.Stdin = strings.NewReader(newTab)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("installing crontab: %v: %s", err, out)
	}
	return nil
}

func removeCron() error {
	existing, err := exec.Command("crontab", "-l").Output()
	if err != nil {
		fmt.Println("no crontab entry (nothing to remove)")
		return nil
	}
	var kept []string
	for _, l := range strings.Split(strings.TrimRight(string(existing), "\n"), "\n") {
		if l != "" && !strings.Contains(l, taskName) {
			kept = append(kept, l)
		}
	}
	newTab := strings.Join(kept, "\n")
	if newTab != "" {
		newTab += "\n"
	}
	cmd := exec.Command("crontab", "-")
	cmd.Stdin = strings.NewReader(newTab)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("updating crontab: %v: %s", err, out)
	}
	fmt.Println("crontab entry removed")
	return nil
}
