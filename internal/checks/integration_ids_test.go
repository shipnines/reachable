package checks

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestIntegrationExpectationsUseKnownChecks keeps test/integration/*.txt in
// sync with the registry: every expected or forbidden finding ID must
// belong to a registered check, so a rename fails here and not only in the
// (slow) kind job.
func TestIntegrationExpectationsUseKnownChecks(t *testing.T) {
	files, err := filepath.Glob("../../test/integration/*.txt")
	if err != nil || len(files) == 0 {
		t.Fatalf("no expectation files: %v", err)
	}
	var ids []string
	for _, c := range All() {
		ids = append(ids, c.ID())
	}
	for _, f := range files {
		fh, err := os.Open(f)
		if err != nil {
			t.Fatal(err)
		}
		s := bufio.NewScanner(fh)
		for s.Scan() {
			line := strings.TrimSpace(strings.SplitN(s.Text(), "#", 2)[0])
			if line == "" {
				continue
			}
			ok := false
			for _, id := range ids {
				if strings.HasPrefix(line, id+".") {
					ok = true
				}
			}
			if !ok {
				t.Errorf("%s: %q does not belong to any registered check", filepath.Base(f), line)
			} else if !cataloged(line) {
				t.Errorf("%s: %q is not a finding ID listed in the check catalog", filepath.Base(f), line)
			}
		}
		fh.Close()
	}
	// The socket finding ID is derived from the path; pin it.
	if got := "host.runtime_socket." + slug("/run/containerd/containerd.sock"); got != "host.runtime_socket.run_containerd_containerd_sock" {
		t.Errorf("socket finding ID changed: %s", got)
	}
}

// cataloged reports whether id is a documented finding ID, either listed
// exactly or covered by a path-derived family such as
// "host.runtime_socket.<socket path>".
func cataloged(id string) bool {
	for _, d := range docs {
		for _, f := range d.Findings {
			if f == id {
				return true
			}
			if i := strings.Index(f, "<"); i >= 0 && strings.HasPrefix(id, f[:i]) {
				return true
			}
		}
	}
	return false
}
