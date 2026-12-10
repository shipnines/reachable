package checks

import "testing"

func TestCgroupLooksContainerized(t *testing.T) {
	cases := []struct {
		name, content string
		want          bool
	}{
		{"docker v1", "12:pids:/docker/3f2a9c\n11:memory:/docker/3f2a9c\n", true},
		{"kubepods v2", "0::/kubepods.slice/kubepods-besteffort.slice/cri-containerd-ab12.scope\n", true},
		{"cri-o", "0::/machine.slice/crio-91ef.scope\n", true},
		{"podman", "0::/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-77aa.scope\n", true},
		{"host init", "0::/init.scope\n", false},
		{"container namespace root", "0::/\n", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := testEnv(t)
			writeFile(t, env, "/proc/1/cgroup", tc.content)
			if got := cgroupLooksContainerized(env); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
	if cgroupLooksContainerized(testEnv(t)) {
		t.Fatal("missing /proc/1/cgroup must not mean container")
	}
}
