package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

func readRepoFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile("../../" + path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestReleaseConfig guards the release pipeline promised in PLAN item 20:
// static binaries for linux amd64/arm64 and darwin, checksums, the version
// stamped into main.version, and an image pushed to ghcr.io — triggered
// only by v* tags, never by branch pushes.
func TestReleaseConfig(t *testing.T) {
	gr := readRepoFile(t, ".goreleaser.yaml")
	for _, want := range []string{
		"version: 2",
		"main: ./cmd/reachable",
		"CGO_ENABLED=0",
		"-X main.version={{ .Version }}",
		"- linux", "- darwin", "- amd64", "- arm64",
		"checksum:", "algorithm: sha256",
		"- LICENSE",
	} {
		if !strings.Contains(gr, want) {
			t.Errorf(".goreleaser.yaml missing %q", want)
		}
	}
	if strings.Contains(gr, "- windows") {
		t.Error(".goreleaser.yaml: windows is not a supported target")
	}

	wf := readRepoFile(t, ".github/workflows/release.yml")
	on := wf[strings.Index(wf, "\non:"):strings.Index(wf, "\npermissions:")]
	if !regexp.MustCompile(`tags:\s*\["v\*"\]`).MatchString(on) {
		t.Errorf("release workflow must trigger on v* tags, got:%s", on)
	}
	for _, bad := range []string{"branches", "pull_request", "schedule", "workflow_dispatch"} {
		if strings.Contains(on, bad) {
			t.Errorf("release workflow must only run on tags, found %q trigger", bad)
		}
	}
	for _, want := range []string{
		"goreleaser/goreleaser-action@", // pinned to a commit SHA
		"registry: ghcr.io",
		"IMAGE: ghcr.io/${{ github.repository }}",
		"platforms: linux/amd64,linux/arm64",
		"packages: write",
		"--cap-drop=ALL",
	} {
		if !strings.Contains(wf, want) {
			t.Errorf("release workflow missing %q", want)
		}
	}
	// Release jobs can write packages and releases: a moved tag in a
	// third-party action must not be able to change what runs there.
	pinned := regexp.MustCompile(`@[0-9a-f]{40}\b`)
	for _, line := range strings.Split(wf, "\n") {
		_, ref, ok := strings.Cut(line, "uses: ")
		if !ok || strings.HasPrefix(strings.TrimSpace(ref), "actions/") {
			continue
		}
		if !pinned.MatchString(ref) {
			t.Errorf("third-party action not pinned to a commit SHA: %s", strings.TrimSpace(ref))
		}
	}
	// Default token scope stays read-only; jobs widen it individually.
	top := wf[strings.Index(wf, "\npermissions:"):strings.Index(wf, "\njobs:")]
	if !strings.Contains(top, "contents: read") || strings.Contains(top, "write") {
		t.Errorf("top-level permissions must be read-only, got:%s", top)
	}
	// Nothing in the pipeline may create tags or push to branches.
	for _, bad := range []string{"git tag", "git push", "create-release", "--force"} {
		if strings.Contains(wf, bad) {
			t.Errorf("release workflow contains %q", bad)
		}
	}
}
