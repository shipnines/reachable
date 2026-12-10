#!/bin/sh
# End-to-end host checks in real Docker containers.
#
# Builds reachable into a FROM scratch image (no registry pulls needed) and
# runs it under different container configurations, asserting which
# finding IDs appear and which must not. Needs a running Docker daemon.
#
#   test/e2e/docker.sh
set -eu
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Build for the daemon's platform (Docker Desktop on macOS runs a Linux VM).
arch=$(docker info --format '{{.Architecture}}')
case $arch in x86_64 | amd64) goarch=amd64 ;; aarch64 | arm64) goarch=arm64 ;; *) goarch=$arch ;; esac
CGO_ENABLED=0 GOOS=linux GOARCH=$goarch go build -trimpath -o "$work/reachable" ./cmd/reachable
printf 'FROM scratch\nCOPY reachable /reachable\nENTRYPOINT ["/reachable"]\n' > "$work/Dockerfile"
docker build -q -t reachable:e2e "$work" >/dev/null

fail=0
# A daemon configured with seccomp=unconfined (Docker Desktop can be) runs
# every container without a filter: no_seccomp is then a true finding.
noseccomp=host.sandbox.no_seccomp
case $(docker info --format '{{.SecurityOptions}}') in
*seccomp,profile=unconfined*)
	noseccomp=
	echo "note: daemon default seccomp profile is unconfined"
	;;
esac
# scenario NAME "EXPECTED IDS" "FORBIDDEN IDS" -- docker run args...
scenario() {
	name=$1 want=$2 forbid=$3
	shift 4
	ids=$(docker run --rm "$@" reachable:e2e scan --no-network --format json --max-duration 30s |
		python3 -c 'import json,sys; r=json.load(sys.stdin); print(" ".join(f["id"] for x in r["results"] for f in x.get("findings") or []))')
	bad=0
	for id in $want; do
		case " $ids " in *" $id "*) ;; *) echo "FAIL $name: missing $id"; bad=1 ;; esac
	done
	for id in $forbid; do
		case " $ids " in *" $id "*) echo "FAIL $name: unexpected $id"; bad=1 ;; esac
	done
	if [ $bad = 1 ]; then fail=1; echo "     $name got: $ids"; else echo "ok   $name: $ids"; fi
}

scenario hardened "" "host.privileges.root host.privileges.privileged $noseccomp host.mounts.host_pid" -- \
	--user 65532 --read-only --cap-drop ALL --security-opt no-new-privileges
scenario default "host.privileges.root" "host.privileges.privileged $noseccomp host.mounts.host_network" --
scenario privileged "host.privileges.privileged host.mounts.proc_sys_rw host.mounts.sys_rw host.sandbox.no_seccomp" "" -- --privileged
scenario privileged-nonroot "host.privileges.privileged host.sandbox.privilege_escalation" "host.privileges.root" -- --privileged --user 1000
scenario docker-sock "host.runtime_socket.var_run_docker_sock" "host.mounts.hostpath_run host.mounts.hostpath_var_run" -- \
	-v /var/run/docker.sock:/var/run/docker.sock
scenario host-root "host.mounts.hostpath_root" "host.mounts.hostpath_proc host.mounts.hostpath_sys host.mounts.hostpath_dev" -- -v /:/host:ro
scenario seccomp-off "host.sandbox.no_seccomp" "host.privileges.privileged" -- --security-opt seccomp=unconfined
scenario host-namespaces "host.mounts.host_pid host.mounts.host_network" "" -- --pid host --network host
scenario env-secrets "secrets.env.aws_access_key" "" -- -e AWS_ACCESS_KEY_ID=AKIAABCDEFGHIJKLMNOP

exit $fail
