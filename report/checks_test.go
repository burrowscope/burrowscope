// SPDX-FileCopyrightText: 2026 HNY Labs LLC
// SPDX-License-Identifier: FSL-1.1-ALv2

package report

import "testing"

func TestChecksListsEveryRule(t *testing.T) {
	cs := Checks()
	if len(cs) != len(rules) {
		t.Fatalf("%d checks for %d rules", len(cs), len(rules))
	}
	views := map[string]bool{}
	for _, s := range specs {
		views[s.id] = true
	}
	seen := map[string]bool{}
	for i, c := range cs {
		if seen[c.Rule] {
			t.Errorf("rule %s listed twice", c.Rule)
		}
		seen[c.Rule] = true
		if c.Title == "" || c.Title[0] < 'A' || c.Title[0] > 'Z' {
			t.Errorf("%s: title %q", c.Rule, c.Title)
		}
		if !views[c.View] {
			t.Errorf("%s: view %q is not a view", c.Rule, c.View)
		}
		if i > 0 && c.Severity == ToneCrit && cs[i-1].Severity != ToneCrit {
			t.Errorf("%s: critical checks must come first", c.Rule)
		}
	}
	if cs[0].Title != "Datastores below 10% free" {
		t.Errorf("first check %q", cs[0].Title)
	}
}
