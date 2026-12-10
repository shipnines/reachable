// Command check compares a reachable JSON report with what the demo lab
// must produce: go run ./lab/check lab/expected.json lab/out/report.json
//
// expected.json lists
//   - findings: IDs that must appear anywhere;
//   - open: services left open, each with the finding it must get at its address;
//   - protected: the same services with authentication on; they must get no
//     network.unauth_services finding at their address (other than the
//     ones in allow), and must have accepted the connection, so a service
//     that was down does not pass as protected;
//   - quiet_hosts: negative controls answering 200 on every probe port;
//     no network.unauth_services finding may name them, and at least
//     min_ports of their ports must have accepted the connection.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strings"
)

type expectation struct {
	Findings []string `json:"findings"`
	Open     []struct {
		Target string `json:"target"`
		ID     string `json:"id"`
	} `json:"open"`
	Protected []struct {
		Target string   `json:"target"`
		Allow  []string `json:"allow"`
	} `json:"protected"`
	QuietHosts []struct {
		Host     string `json:"host"`
		MinPorts int    `json:"min_ports"`
	} `json:"quiet_hosts"`
}

type finding struct {
	ID      string   `json:"id"`
	Subject string   `json:"subject"`
	Targets []string `json:"targets"`
}

const (
	unauthPrefix = "network.unauth_services."
	reachableID  = "network.unauth_services.reachable"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: check EXPECTED.json REPORT.json")
		os.Exit(64)
	}
	os.Exit(run(os.Args[1], os.Args[2], os.Stdout))
}

func run(expectedPath, reportPath string, out io.Writer) int {
	var exp expectation
	if err := readJSON(expectedPath, &exp); err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	var rep struct {
		Tool    string `json:"tool"`
		Results []struct {
			Check    string    `json:"check"`
			Status   string    `json:"status"`
			Note     string    `json:"note"`
			Findings []finding `json:"findings"`
		} `json:"results"`
	}
	if err := readJSON(reportPath, &rep); err != nil || rep.Tool != "reachable" {
		fmt.Fprintf(out, "%s: not a reachable JSON report (%v); it starts with %q\n", reportPath, err, head(reportPath, 120))
		return 1
	}
	ids := map[string]bool{}
	bySubject := map[string][]string{} // subject -> unauth finding IDs (without reachable)
	connected := map[string]bool{}
	for _, r := range rep.Results {
		for _, f := range r.Findings {
			ids[f.ID] = true
			if f.ID == reachableID {
				for _, t := range f.Targets {
					connected[t] = true
				}
				continue
			}
			if strings.HasPrefix(f.ID, unauthPrefix) && f.Subject != "" {
				bySubject[f.Subject] = append(bySubject[f.Subject], f.ID)
			}
		}
	}

	var problems []string
	// Silence from a protected service or a control only counts if the
	// probing check ran to the end.
	for _, r := range rep.Results {
		if r.Check == "network.unauth_services" && r.Status != "findings" && r.Status != "ok" {
			problems = append(problems, fmt.Sprintf("network.unauth_services did not complete: %s %s", r.Status, r.Note))
		}
	}
	for _, id := range exp.Findings {
		if !ids[id] {
			problems = append(problems, "missing finding "+id)
		}
	}
	for _, o := range exp.Open {
		if !contains(bySubject[o.Target], o.ID) {
			problems = append(problems, fmt.Sprintf("missed: %s at %s (got %v)", o.ID, o.Target, bySubject[o.Target]))
		}
	}
	for _, p := range exp.Protected {
		for _, id := range bySubject[p.Target] {
			if !contains(p.Allow, id) {
				problems = append(problems, fmt.Sprintf("false positive: %s at protected %s", id, p.Target))
			}
		}
		if !connected[p.Target] {
			problems = append(problems, fmt.Sprintf("protected %s did not accept the connection (not tested)", p.Target))
		}
	}
	for _, q := range exp.QuietHosts {
		for subject, fids := range bySubject {
			if host, _, err := net.SplitHostPort(subject); err == nil && host == q.Host {
				for _, id := range fids {
					problems = append(problems, fmt.Sprintf("false positive: %s at control %s", id, subject))
				}
			}
		}
		n := 0
		for t := range connected {
			if host, _, err := net.SplitHostPort(t); err == nil && host == q.Host {
				n++
			}
		}
		if n < q.MinPorts {
			problems = append(problems, fmt.Sprintf("control %s: %d ports accepted the connection, want at least %d (not tested)", q.Host, n, q.MinPorts))
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		fmt.Fprintf(out, "lab: %d problem(s):\n  %s\n", len(problems), strings.Join(problems, "\n  "))
		return 1
	}
	fmt.Fprintf(out, "lab: %d findings, %d open services found, %d protected services quiet, %d controls quiet\n",
		len(exp.Findings), len(exp.Open), len(exp.Protected), len(exp.QuietHosts))
	return 0
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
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
