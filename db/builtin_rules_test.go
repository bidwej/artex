package db

import "testing"

func builtinDefByName(t *testing.T, name string) builtinInterceptRule {
	t.Helper()
	for _, def := range builtinInterceptRuleDefs() {
		if def.name == name {
			return def
		}
	}
	t.Fatalf("no built-in definition named %q", name)
	return builtinInterceptRule{}
}

func builtinRow(t *testing.T, d *DB, name string) (enabled bool, pattern, action string) {
	t.Helper()
	err := d.QueryRow(`SELECT enabled, pattern, action FROM intercept_rules WHERE name = $1`, name).Scan(&enabled, &pattern, &action)
	if err != nil {
		t.Fatalf("read built-in rule %q: %v", name, err)
	}
	return enabled, pattern, action
}

// restoreBuiltinDenyRules re-inserts a deleted built-in deny rule at its
// seeded definition.
func TestRestoreBuiltinDenyRulesReinsertsDeletion(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()

	const name = "[built-in] Fork bomb"
	def := builtinDefByName(t, name)
	if _, err := d.Exec(`DELETE FROM intercept_rules WHERE name = $1`, name); err != nil {
		t.Fatal(err)
	}
	if err := d.restoreBuiltinDenyRules(); err != nil {
		t.Fatal(err)
	}
	enabled, pattern, action := builtinRow(t, d, name)
	if !enabled || pattern != def.pattern || action != "deny" {
		t.Fatalf("restored rule: enabled=%v pattern=%q action=%q, want the seeded definition", enabled, pattern, action)
	}
}

// Content drift is written back to the seeded definition.
func TestRestoreBuiltinDenyRulesReassertsTamperedContent(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()

	const name = "[built-in] SQL TRUNCATE"
	def := builtinDefByName(t, name)
	if _, err := d.Exec(`UPDATE intercept_rules SET pattern = $2 WHERE name = $1`, name, `nomatch-nothing`); err != nil {
		t.Fatal(err)
	}
	if err := d.restoreBuiltinDenyRules(); err != nil {
		t.Fatal(err)
	}
	_, pattern, _ := builtinRow(t, d, name)
	if pattern != def.pattern {
		t.Fatalf("pattern after restore = %q, want seeded %q", pattern, def.pattern)
	}
}

// The operator's enabled/disabled choice survives the restore.
func TestRestoreBuiltinDenyRulesPreservesOperatorDisable(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()

	const name = "[built-in] Redis FLUSHALL / FLUSHDB"
	if _, err := d.Exec(`UPDATE intercept_rules SET enabled = false WHERE name = $1`, name); err != nil {
		t.Fatal(err)
	}
	if err := d.restoreBuiltinDenyRules(); err != nil {
		t.Fatal(err)
	}
	enabled, _, _ := builtinRow(t, d, name)
	if enabled {
		t.Fatal("restore re-enabled an operator-disabled built-in deny rule")
	}
}

// A restore-insert of the v2 exfiltration rule keeps its seeded
// default-off posture.
func TestRestoreBuiltinDenyRulesKeepsExfilRuleDisabled(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()

	const name = "[built-in] Data exfiltration pipe"
	def := builtinDefByName(t, name)
	if !def.enabled {
		if _, err := d.Exec(`DELETE FROM intercept_rules WHERE name = $1`, name); err != nil {
			t.Fatal(err)
		}
		if err := d.restoreBuiltinDenyRules(); err != nil {
			t.Fatal(err)
		}
		enabled, _, _ := builtinRow(t, d, name)
		if enabled {
			t.Fatal("restored exfiltration rule is enabled; the seeded default-off posture must be kept")
		}
	}
}
