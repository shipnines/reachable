package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestDockerfileRequirements guards the image properties promised in the
// README and PLAN: static binary, distroless non-root runtime, UID 65532,
// and nothing that would need capabilities (setcap, setuid bits).
func TestDockerfileRequirements(t *testing.T) {
	b, err := os.ReadFile("../../Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	df := string(b)
	stages := regexp.MustCompile(`(?m)^FROM\s`).FindAllStringIndex(df, -1)
	if len(stages) < 2 {
		t.Fatal("Dockerfile must be multi-stage")
	}
	final := df[stages[len(stages)-1][0]:]
	for _, want := range []string{
		"FROM gcr.io/distroless/static-debian12:nonroot",
		"USER 65532:65532",
		`ENTRYPOINT ["/reachable"]`,
	} {
		if !strings.Contains(final, want) {
			t.Errorf("final stage missing %q", want)
		}
	}
	if !strings.Contains(df, "CGO_ENABLED=0") {
		t.Error("binary must be built with CGO_ENABLED=0 (static)")
	}
	for _, bad := range []string{"setcap", "chmod u+s", "chmod +s", "USER root", "USER 0"} {
		if strings.Contains(df, bad) {
			t.Errorf("Dockerfile contains %q", bad)
		}
	}
	if strings.Contains(final, "RUN ") {
		t.Error("final stage must not RUN anything (distroless has no shell)")
	}
}
