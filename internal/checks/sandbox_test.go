package checks

import (
	"context"
	"errors"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

func sandboxEnv(t *testing.T, status string) *check.Env {
	t.Helper()
	env := testEnv(t)
	env.Context.InContainer = true
	writeFile(t, env, "/proc/self/status", status)
	return env
}

func TestSandboxUnconfined(t *testing.T) {
	env := sandboxEnv(t, "Uid:\t1000\t1000\t1000\t1000\nNoNewPrivs:\t0\nSeccomp:\t0\n")
	writeFile(t, env, "/proc/self/attr/current", "unconfined\n")
	fs, err := Sandbox{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"host.sandbox.no_seccomp", "host.sandbox.apparmor_unconfined", "host.sandbox.privilege_escalation"} {
		if !hasFinding(fs, id) {
			t.Errorf("missing %s in %v", id, findingIDs(fs))
		}
	}
}

func TestSandboxHardened(t *testing.T) {
	env := sandboxEnv(t, "Uid:\t1000\t1000\t1000\t1000\nNoNewPrivs:\t1\nSeccomp:\t2\n")
	writeFile(t, env, "/proc/self/attr/apparmor/current", "cri-containerd.apparmor.d (enforce)\n")
	fs, err := Sandbox{}.Run(context.Background(), env)
	if err != nil || len(fs) != 0 {
		t.Fatalf("expected clean, got %v %v", findingIDs(fs), err)
	}
}

func TestSandboxRootSkipsNoNewPrivs(t *testing.T) {
	env := sandboxEnv(t, "Uid:\t0\t0\t0\t0\nNoNewPrivs:\t0\nSeccomp:\t2\n")
	fs, _ := Sandbox{}.Run(context.Background(), env)
	if hasFinding(fs, "host.sandbox.privilege_escalation") {
		t.Fatal("no_new_privs reported for a root process (it is already root)")
	}
}

func TestSandboxSELinux(t *testing.T) {
	env := sandboxEnv(t, "Uid:\t0\t0\t0\t0\nSeccomp:\t2\n")
	writeFile(t, env, "/proc/self/attr/current", "system_u:system_r:spc_t:s0\x00")
	fs, _ := Sandbox{}.Run(context.Background(), env)
	if !hasFinding(fs, "host.sandbox.selinux_unconfined") {
		t.Fatalf("spc_t not reported: %v", findingIDs(fs))
	}

	writeFile(t, env, "/proc/self/attr/current", "system_u:system_r:container_t:s0:c12,c34")
	fs, _ = Sandbox{}.Run(context.Background(), env)
	if len(fs) != 0 {
		t.Fatalf("container_t reported: %v", findingIDs(fs))
	}
}

func TestSandboxAppArmorComplain(t *testing.T) {
	env := sandboxEnv(t, "Uid:\t0\t0\t0\t0\nSeccomp:\t2\n")
	writeFile(t, env, "/proc/self/attr/current", "docker-default (complain)")
	fs, _ := Sandbox{}.Run(context.Background(), env)
	if !hasFinding(fs, "host.sandbox.apparmor_unconfined") {
		t.Fatalf("complain mode not reported: %v", findingIDs(fs))
	}
}

func TestSandboxSkips(t *testing.T) {
	var skip *check.SkipError
	if _, err := (Sandbox{}).Run(context.Background(), testEnv(t)); !errors.As(err, &skip) {
		t.Fatalf("outside container: expected skip, got %v", err)
	}
	env := testEnv(t)
	env.Context.InContainer = true
	if _, err := (Sandbox{}).Run(context.Background(), env); !errors.As(err, &skip) {
		t.Fatalf("no /proc: expected skip, got %v", err)
	}
}
