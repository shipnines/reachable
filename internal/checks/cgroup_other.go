//go:build !unix

package checks

// accessWritable has no access(2) to ask outside Unix; cgroups do not exist there.
func accessWritable(string) bool { return false }
