package report

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/shipnines/reachable/internal/check"
)

// FuzzMergeReports feeds untrusted report JSON (merge reads reports
// collected from many pods) through ReadReport, Merge, the baseline diff
// and every writer. Nothing may panic, and remote text must not start a
// Markdown line of its own.
func FuzzMergeReports(f *testing.F) {
	var seed bytes.Buffer
	_ = podReport("shop", "api", check.Finding{ID: "network.unauth_services.reachable", Severity: check.Info, Title: "t", Evidence: "10.0.0.5:6379, 10.0.0.6:5432 (+1 more)"},
		check.Finding{ID: "network.expect_deny.connected", Severity: check.High, Subject: "db:5432"}).WriteJSON(&seed)
	f.Add(seed.Bytes())
	f.Add([]byte(`{"tool":"reachable","results":[{"check":"x","status":"error"},{"findings":[{"id":"network.unauth_services.reachable","severity":"high","evidence":":, a:b (","targets":["","|\n## x"]}]}]}`))
	f.Add([]byte(`{"tool":"reachable","context":{"namespace":"a\n# b","hostname":"|"}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := ReadReport(bytes.NewReader(data))
		if err != nil {
			return
		}
		base, err := ReadReport(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		r.ApplyBaseline(base)
		_ = r.WriteMarkdown(io.Discard)
		_ = r.WriteJSON(io.Discard)
		_ = r.WriteText(io.Discard, true)
		m := Merge([]*Report{r, base}, time.Unix(0, 0))
		var md bytes.Buffer
		if err := m.WriteMarkdown(&md); err != nil {
			t.Fatal(err)
		}
		if err := m.WriteJSON(io.Discard); err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(md.String(), "\n") {
			if strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "# reachable cluster report") &&
				!strings.HasPrefix(line, "## ") && !strings.HasPrefix(line, "### ") {
				t.Fatalf("unexpected heading line %q", line)
			}
		}
	})
}
