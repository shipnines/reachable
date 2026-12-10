package checks

// Container-escape kernel CVEs, matched by version only. Ranges are
// upstream (kernel.org mainline and stable); distributions backport fixes
// without changing the upstream version, which is why host.kernel words
// every match as "verify". Keep entries to bugs with public container
// escape or local-root exploits.
//
// introduced: first mainline release with the bug.
// fixed:      first mainline release with the fix.
// stable:     first fixed release in each older stable branch that got the
//             fix. Branches between introduced and fixed that are missing
//             here are treated as never fixed (an over-report, never a miss).

type kernelCVE struct {
	id         string // CVE ID
	name       string
	introduced string
	fixed      string
	stable     []string
	impact     string
}

var kernelCVEs = []kernelCVE{
	{
		// Sources: https://cert.europa.eu/publications/security-advisories/2022-014/
		// (affected 5.8+, fixed 5.16.11, 5.15.25, 5.10.102); fix 9d2231c5d74e
		// is in 5.17; nluedtke/linux_kernel_cves data/5.15 (5.15.25).
		id: "CVE-2022-0847", name: "Dirty Pipe",
		introduced: "5.8", fixed: "5.17",
		stable: []string{"5.16.11", "5.15.25", "5.10.102"},
		impact: "Overwrites read-only files through the page cache, including files of the container image shared with other containers and, with a host-mounted binary, the node.",
	},
	{
		// Sources: https://lists.opensuse.org/archives/list/factory@lists.opensuse.org/thread/N5TJSU3VENCJJS4RTNTKHIREMB3FXGQS
		// (fixed 5.16.2, 5.15.16, 5.10.93, 5.4.173); Snyk: affected before
		// v5.17-rc1; bug added with the fs_context API in 5.1.
		id: "CVE-2022-0185", name: "fs_context heap overflow",
		introduced: "5.1", fixed: "5.17",
		stable: []string{"5.16.2", "5.15.16", "5.10.93", "5.4.173"},
		impact: "Heap overflow in legacy_parse_param reachable with CAP_SYS_ADMIN in a user namespace; public exploits escape Kubernetes pods where unprivileged user namespaces are allowed.",
	},
	{
		// Sources: https://security-tracker.debian.org/tracker/CVE-2023-0386
		// (fix 4f11ada10d0a in 6.2-rc6); unprivileged overlayfs mounts came
		// in 5.11. Stable: nluedtke/linux_kernel_cves data/6.1 (6.1.9,
		// 42fea1c35254) and data/5.15 (5.15.91, e91308e63710); NVD
		// configuration via https://cvemon.intruder.io/cves/CVE-2023-0386
		// agrees. Other branches (5.16-6.0) were end of life unfixed.
		id: "CVE-2023-0386", name: "OverlayFS setuid copy-up",
		introduced: "5.11", fixed: "6.2",
		stable: []string{"6.1.9", "5.15.91"},
		impact: "A setuid file from a FUSE mount is copied up into an overlay with its setuid bit, giving root to any local user; container runtimes use overlayfs for every container.",
	},
	{
		// Sources: https://cveawg.mitre.org/api/cve/CVE-2024-1086 (3.15 up
		// to 6.8); https://cvemon.intruder.io/cves/CVE-2024-1086 (6.7.3,
		// 6.6.15, 6.1.76, 5.15.149). Older branches' backports not verified.
		id: "CVE-2024-1086", name: "nf_tables use-after-free",
		introduced: "3.15", fixed: "6.8",
		stable: []string{"6.7.3", "6.6.15", "6.1.76", "5.15.149"},
		impact: "Use-after-free in nf_tables (nft_verdict_init) with a public, reliable local-root exploit; reachable from a container when unprivileged user namespaces are allowed. Exploited in the wild (CISA KEV).",
	},
}
