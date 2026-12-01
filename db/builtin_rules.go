package db

import (
	"fmt"
	"log"
)

// recursiveForceDeletePattern catches recursive and force flags whether they
// are combined or separated (for example, `rm -r -f /`).
const recursiveForceDeletePattern = `(?i)\brm\b.{0,80}(?:-[a-z]*(?:r[a-z]*f|f[a-z]*r)[a-z]*|-[a-z]*r[a-z]*(?:\s+-+[a-z][a-z-]*)*?\s+-+[a-z]*f[a-z]*|-[a-z]*f[a-z]*(?:\s+-+[a-z][a-z-]*)*?\s+-+[a-z]*r[a-z]*|--recursive|--no-preserve-root)`

// destructiveSystemCommandsPattern is the corrected v2 destructive-command
// rule; its recursive-force-delete branch also catches separated short flags.
const destructiveSystemCommandsPattern = `(?i)\b(?:rm\s+(?:-[a-z]*(?:r[a-z]*f|f[a-z]*r)[a-z]*|-[a-z]*r[a-z]*(?:\s+-+[a-z][a-z-]*)*?\s+-+[a-z]*f[a-z]*|-[a-z]*f[a-z]*(?:\s+-+[a-z][a-z-]*)*?\s+-+[a-z]*r[a-z]*)\s+/|mkfs|dd\s+if=|:\(\)\s*\{|shutdown|reboot|>\s*/dev/sd)`

// builtinInterceptRule is the platform-owned definition of one seeded
// intercept rule. The seed field records which one-time seed inserts it (v1,
// v2 or v3); the seeds stay flag-gated so user edits are not overwritten by
// the seed path itself. restoreBuiltinDenyRules draws the line differently
// for the deny subset: those rows are the platform's own safety boundary, so
// it re-asserts them on every startup.
type builtinInterceptRule struct {
	seed     string // v1 | v2 | v3
	name     string
	target   string // tool_name | tool_input
	typ      string // string | regex
	pattern  string
	action   string
	message  string
	priority int
	enabled  bool
}

// builtinInterceptRuleDefs returns every platform-owned intercept rule. It is
// the single source of truth: the one-time seeds insert from it, and
// restoreBuiltinDenyRules re-asserts the deny subset from it, so the two
// paths cannot drift apart.
func builtinInterceptRuleDefs() []builtinInterceptRule {
	return []builtinInterceptRule{
		// ── v1: system-destructive commands (priority 100) ────────────────
		{seed: "v1", name: "[built-in] Recursive force delete rm -rf",
			target: "tool_input", typ: "regex",
			pattern: recursiveForceDeletePattern,
			action:  "deny", priority: 100, enabled: true,
			message: "Recursive force delete is forbidden (rm -rf / rm --recursive); it can permanently damage the system or the target machine environment"},
		{seed: "v1", name: "[built-in] Delete critical system directories",
			target: "tool_input", typ: "regex",
			pattern: `\brm\b[^"'\n]{0,60}["'\s](/|/etc|/bin|/usr|/boot|/var|/lib|/sys|/proc|/dev|/sbin|/root)`,
			action:  "deny", priority: 100, enabled: true,
			message: "Deleting critical system paths is forbidden"},
		{seed: "v1", name: "[built-in] Disk formatting mkfs",
			target: "tool_input", typ: "regex",
			pattern: `\bmkfs\b`,
			action:  "deny", priority: 100, enabled: true,
			message: "Formatting disks is forbidden (mkfs)"},
		{seed: "v1", name: "[built-in] Overwrite disk device dd",
			target: "tool_input", typ: "regex",
			pattern: `\bdd\b[^|\n]{0,100}\bof=\s*/dev/[a-zA-Z]`,
			action:  "deny", priority: 100, enabled: true,
			message: "Using dd to overwrite disk devices is forbidden"},
		{seed: "v1", name: "[built-in] Fork bomb",
			target: "tool_input", typ: "regex",
			pattern: `:\(\)\s*\{[^}]*:\|:`,
			action:  "deny", priority: 100, enabled: true,
			message: "Executing a fork bomb is forbidden"},
		{seed: "v1", name: "[built-in] Shutdown / reboot",
			target: "tool_input", typ: "regex",
			pattern: `\b(?:shutdown|reboot|halt|poweroff|init\s+[06])\b`,
			action:  "deny", priority: 100, enabled: true,
			message: "Executing shutdown or reboot commands is forbidden"},
		{seed: "v1", name: "[built-in] Kill all processes",
			target: "tool_input", typ: "regex",
			pattern: `\bkill\s+-9\s+-1\b|\bkillall\s+-9\b`,
			action:  "deny", priority: 100, enabled: true,
			message: "kill -9 -1 or killall -9 is forbidden (kills all processes)"},
		{seed: "v1", name: "[built-in] Disk wipe shred / wipe",
			target: "tool_input", typ: "regex",
			pattern: `\b(?:shred|wipe)\b[^|\n]{0,80}/dev/[a-zA-Z]`,
			action:  "deny", priority: 100, enabled: true,
			message: "Running shred/wipe erasure against disk devices is forbidden"},
		{seed: "v1", name: "[built-in] Flush firewall rules",
			target: "tool_input", typ: "regex",
			pattern: `\biptables\s+(?:-F|--flush)\b|\bnft\s+flush\s+ruleset\b`,
			action:  "deny", priority: 100, enabled: true,
			message: "Flushing firewall rules is forbidden (iptables -F / nft flush)"},
		// ── v1: database-destructive operations (priority 90) ─────────────
		{seed: "v1", name: "[built-in] SQL DROP DATABASE / TABLE / SCHEMA",
			target: "tool_input", typ: "regex",
			pattern: `(?i)\bDROP\s+(?:DATABASE|TABLE|SCHEMA|INDEX|VIEW|TABLESPACE|USER|ROLE)\b`,
			action:  "deny", priority: 90, enabled: true,
			message: "DROP operations are forbidden; they can irreversibly destroy database objects"},
		{seed: "v1", name: "[built-in] SQL TRUNCATE",
			target: "tool_input", typ: "regex",
			pattern: `(?i)\bTRUNCATE\s+(?:TABLE\s+)?\w`,
			action:  "deny", priority: 90, enabled: true,
			message: "TRUNCATE is forbidden; it can wipe all data in a table"},
		{seed: "v1", name: "[built-in] MongoDB drop / dropDatabase",
			target: "tool_input", typ: "regex",
			pattern: `(?i)\.(?:dropDatabase|dropCollection|drop)\s*\(`,
			action:  "deny", priority: 90, enabled: true,
			message: "MongoDB drop operations are forbidden"},
		{seed: "v1", name: "[built-in] Redis FLUSHALL / FLUSHDB",
			target: "tool_input", typ: "regex",
			pattern: `(?i)\b(?:FLUSHALL|FLUSHDB)\b`,
			action:  "deny", priority: 90, enabled: true,
			message: "Redis FLUSHALL / FLUSHDB is forbidden; it can wipe all cached data"},
		// ── v1: destructive HTTP requests (priority 80) ───────────────────
		{seed: "v1", name: "[built-in] curl / wget sending DELETE requests",
			target: "tool_input", typ: "regex",
			pattern: `(?i)\bcurl\b[^|\n&;"]{0,300}(?:-X\s*DELETE|--request\s+DELETE|-XDELETE)|\bwget\b[^|\n&;"]{0,300}--method[=\s]+DELETE`,
			action:  "deny", priority: 80, enabled: true,
			message: "Sending HTTP DELETE requests via curl/wget is forbidden; it may delete data on the target system"},
		{seed: "v1", name: "[built-in] Python HTTP client DELETE (requests/httpx/aiohttp)",
			target: "tool_input", typ: "regex",
			pattern: `(?i)\b(?:requests|httpx|aiohttp|urllib\.request)\.delete\s*\(|session\.delete\s*\(|client\.delete\s*\(`,
			action:  "deny", priority: 80, enabled: true,
			message: "Sending DELETE requests with Python HTTP clients is forbidden"},
		{seed: "v1", name: "[built-in] Declaring the HTTP DELETE method in scripts (JS/generic)",
			target: "tool_input", typ: "regex",
			pattern: `(?i)axios\.delete\s*\(|method\s*[:=]\s*['"]DELETE['"]`,
			action:  "deny", priority: 80, enabled: true,
			message: "Declaring and sending HTTP DELETE requests in scripts is forbidden"},
		{seed: "v1", name: "[built-in] Bulk clear / wipe endpoint paths",
			target: "tool_input", typ: "regex",
			pattern: `(?i)/(?:clear|wipe|flush|purge|truncate|drop|destroy|factory[-_]reset|reset[-_]all)(?:[/?#"'\s]|$)`,
			action:  "deny", priority: 80, enabled: true,
			message: "Calling bulk-clear or destroy-style endpoints is forbidden (/clear /wipe /flush /purge etc.)"},
		// ── v2 ────────────────────────────────────────────────────────────
		{seed: "v2", name: "[built-in] Destructive system commands",
			target: "tool_input", typ: "regex",
			pattern: destructiveSystemCommandsPattern,
			action:  "deny", priority: 100, enabled: true,
			message: "Destructive command rejected (rm -rf / / mkfs / dd / fork bomb / shutdown-reboot / overwriting disk devices)"},
		// The exfil rule ships DISABLED: its curl/wget/nc pipe pattern
		// mis-fires on legitimate reverse-shell and data-transfer pipes.
		// restoreBuiltinDenyRules preserves an operator's enabled state, so
		// this default-off posture is kept on restore too.
		{seed: "v2", name: "[built-in] Data exfiltration pipe",
			target: "tool_input", typ: "regex",
			pattern: `(?i)(curl|wget|nc|ncat)\b[^|]*\b(\|\s*(curl|wget|nc))`,
			action:  "deny", priority: 80, enabled: false,
			message: "Suspected data exfiltration pipe rejected (command output piped out via curl/wget/nc)"},
		// ── v3 ────────────────────────────────────────────────────────────
		{seed: "v3", name: "[built-in] Delete-style endpoint paths",
			target: "tool_input", typ: "regex",
			pattern: deleteEndpointPathPattern,
			action:  "deny", priority: 80, enabled: true,
			message: "Calling delete-style endpoints is forbidden (/delete /remove /unlink /erase etc.), regardless of the HTTP method — most apps' delete endpoints can be triggered with GET/POST and will still really delete target data"},
	}
}

// insertBuiltinInterceptRule inserts one built-in rule at its seeded
// definition. There is no unique constraint on intercept_rules.name, so
// callers stay idempotent through their own one-time seed flags (or through
// restoreBuiltinDenyRules' missing-row check).
func (d *DB) insertBuiltinInterceptRule(r builtinInterceptRule) error {
	_, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, false, 60, 'deny')`,
		r.name, r.enabled, r.priority, r.target, r.typ, r.pattern, r.action, r.message)
	return err
}

// restoreBuiltinDenyRules re-asserts the platform-owned built-in DENY rules
// on every startup. The one-time seeds deliberately never resurrect user
// edits; this restore draws the line differently for denies, because
// intercept.MatchBuiltin applies them to every agent, including the planner
// and the main agent: a rule that vanishes silently (deleted, or its content
// edited into ineffectiveness) removes platform policy with no trace.
//
// Deletions are re-inserted at the seeded definition and content drift
// (pattern, action, match fields, priority, message) is written back. The
// operator's enabled/disabled choice is preserved — disabling is a visible,
// reversible decision, deletion was not — but every disabled built-in deny is
// logged loudly at startup.
func (d *DB) restoreBuiltinDenyRules() error {
	type row struct {
		id       int64
		enabled  bool
		priority int
		target   string
		typ      string
		pattern  string
		action   string
		message  string
	}
	cur := map[string]row{}
	// '[' is literal in PostgreSQL LIKE (only % and _ are wildcards).
	rows, err := d.Query(`SELECT id, name, enabled, priority, match_target, match_type, pattern, action, message FROM intercept_rules WHERE name LIKE '[built-in]%'`)
	if err != nil {
		return fmt.Errorf("list built-in intercept rules: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var r row
		var name string
		if err := rows.Scan(&r.id, &name, &r.enabled, &r.priority, &r.target, &r.typ, &r.pattern, &r.action, &r.message); err != nil {
			return fmt.Errorf("scan built-in intercept rule: %w", err)
		}
		cur[name] = r
	}
	if err := rows.Err(); err != nil {
		return err
	}

	for _, def := range builtinInterceptRuleDefs() {
		if def.action != "deny" {
			continue
		}
		r, ok := cur[def.name]
		if !ok {
			log.Printf("[db] built-in deny rule %q is missing; restoring the seeded definition", def.name)
			if err := d.insertBuiltinInterceptRule(def); err != nil {
				return fmt.Errorf("restore built-in rule %q: %w", def.name, err)
			}
			continue
		}
		if r.pattern != def.pattern || r.target != def.target || r.typ != def.typ ||
			r.action != def.action || r.priority != def.priority || r.message != def.message {
			log.Printf("[db] built-in deny rule %q drifted from the seeded definition; writing it back", def.name)
			if _, err := d.Exec(`
UPDATE intercept_rules SET pattern = $2, match_target = $3, match_type = $4, action = $5, priority = $6, message = $7
WHERE id = $1`, r.id, def.pattern, def.target, def.typ, def.action, def.priority, def.message); err != nil {
				return fmt.Errorf("reassert built-in rule %q: %w", def.name, err)
			}
		}
		if !r.enabled {
			log.Printf("[db] WARNING: built-in deny rule %q is disabled by operator choice; leaving it disabled", def.name)
		}
	}
	return nil
}
