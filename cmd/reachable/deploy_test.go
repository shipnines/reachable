package main

import (
	"os"
	"regexp"
	"testing"
)

// The plain manifests are what the Quick start applies, so their image
// must be a tag the release pipeline publishes: the chart's appVersion
// (bumped with every release), not a development tag that never exists.
func TestDeployManifestsUseReleasedImage(t *testing.T) {
	chart, err := os.ReadFile("../../deploy/helm/reachable/Chart.yaml")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^appVersion:\s*"?([^"\s]+)"?`).FindSubmatch(chart)
	if m == nil {
		t.Fatal("no appVersion in Chart.yaml")
	}
	want := "ghcr.io/shipnines/reachable:" + string(m[1])
	imageRe := regexp.MustCompile(`image:\s*(\S+)`)
	for _, f := range []string{"../../deploy/job.yaml", "../../deploy/cronjob.yaml"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		imgs := imageRe.FindAllSubmatch(b, -1)
		if len(imgs) == 0 {
			t.Errorf("%s: no image", f)
		}
		for _, img := range imgs {
			if string(img[1]) != want {
				t.Errorf("%s: image %s, want %s (Chart.yaml appVersion)", f, img[1], want)
			}
		}
	}
}
