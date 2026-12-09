package main

import (
	"context"
	"regexp"
)

// ── rules ──

func (db *Database) reloadRules(ctx context.Context) error {
	rules := db.meta.RulesEnabled()
	for i := range rules {
		rules[i].Enabled = 1
		if rules[i].IsRegex != 0 && rules[i].Pattern != "" {
			if rx, err := regexp.Compile(`(?i)` + rules[i].Pattern); err == nil {
				rules[i].compiledRe = rx
			}
		}
	}

	db.rulesMu.Lock()
	db.rulesCache = rules
	db.rulesMu.Unlock()
	return nil
}
