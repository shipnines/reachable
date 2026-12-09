package checks

import "testing"

func TestSelect(t *testing.T) {
	all := All()
	got, err := Select(all, []string{"network"}, []string{"network.egress", "network.expect_deny"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID() != "network.unauth_services" {
		t.Fatalf("got %v", got)
	}
	if _, err := Select(all, []string{"nope"}, nil); err == nil {
		t.Fatal("expected error for unknown check")
	}
	got, _ = Select(all, nil, nil)
	if len(got) != len(all) {
		t.Fatalf("empty include should select all")
	}
}

func TestCheckIDsUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range All() {
		if seen[c.ID()] {
			t.Fatalf("duplicate check id %s", c.ID())
		}
		seen[c.ID()] = true
	}
}
