// Command check compares a reachable JSON report with the finding IDs the
// demo lab must produce: go run ./lab/check lab/expected.json lab/out/report.json
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: check EXPECTED.json REPORT.json")
		os.Exit(64)
	}
	os.Exit(run(os.Args[1], os.Args[2], os.Stdout))
}

func run(expectedPath, reportPath string, out io.Writer) int {
	var expected struct {
		Findings []string `json:"findings"`
	}
	if err := readJSON(expectedPath, &expected); err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	var rep struct {
		Tool    string `json:"tool"`
		Results []struct {
			Findings []struct {
				ID string `json:"id"`
			} `json:"findings"`
		} `json:"results"`
	}
	if err := readJSON(reportPath, &rep); err != nil || rep.Tool != "reachable" {
		fmt.Fprintf(out, "%s: not a reachable JSON report (%v); it starts with %q\n", reportPath, err, head(reportPath, 120))
		return 1
	}
	got := map[string]bool{}
	for _, r := range rep.Results {
		for _, f := range r.Findings {
			got[f.ID] = true
		}
	}
	var missing []string
	for _, id := range expected.Findings {
		if !got[id] {
			missing = append(missing, id)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		fmt.Fprintf(out, "lab: %d expected finding(s) missing: %v\n", len(missing), missing)
		return 1
	}
	fmt.Fprintf(out, "lab: all %d expected findings present\n", len(expected.Findings))
	return 0
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// head returns the first n bytes of a file, for diagnosing a report that
// has other output mixed in.
func head(path string, n int) string {
	b, _ := os.ReadFile(path)
	if len(b) > n {
		b = b[:n]
	}
	return string(b)
}
