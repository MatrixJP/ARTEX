package db

import "testing"

// A task created against an explicit domain/IP target is scoped even with no
// company link, so the target gate applies to it by default. URL and keyword
// shapes name no address space and must not turn the gate on.
func TestTaskInterceptRulesNameTarget(t *testing.T) {
	for _, tc := range []struct {
		name  string
		rules []TaskInterceptRuleInput
		want  bool
	}{
		{"exact domain", []TaskInterceptRuleInput{{Kind: "exact_domain", Pattern: "example.com"}}, true},
		{"domain suffix", []TaskInterceptRuleInput{{Kind: "domain_suffix", Pattern: "example.com"}}, true},
		{"exact ip", []TaskInterceptRuleInput{{Kind: "exact_ip", Pattern: "10.0.0.5"}}, true},
		{"cidr", []TaskInterceptRuleInput{{Kind: "cidr", Pattern: "10.0.0.0/16"}}, true},
		{"url only", []TaskInterceptRuleInput{{Kind: "exact_url", Pattern: "https://example.com/x"}}, false},
		{"keyword only", []TaskInterceptRuleInput{{Kind: "keyword", Pattern: "example"}}, false},
		{"empty pattern", []TaskInterceptRuleInput{{Kind: "exact_domain", Pattern: "  "}}, false},
		{"no rules", nil, false},
	} {
		if got := taskInterceptRulesNameTarget(tc.rules); got != tc.want {
			t.Errorf("%s: got %v want %v", tc.name, got, tc.want)
		}
	}
}
