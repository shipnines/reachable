package checks

import (
	"context"
	"encoding/binary"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/shipnines/reachable/internal/check"
)

// probeActiveMQ reads the WireFormatInfo that an ActiveMQ Classic broker
// sends on its OpenWire port as soon as a client connects; nothing is
// sent. The frame carries the broker's ProviderVersion, which is matched
// against CVE-2023-46604: the OpenWire unmarshaller instantiates any class
// named in an exception response, so anyone who reaches the port runs code
// on the broker, before and regardless of authentication (mass-exploited
// since October 2023 for ransomware and miners). Fixed upstream in 5.15.16,
// 5.16.7, 5.17.6 and 5.18.3; every 5.x before 5.15 is affected and 6.x is
// not. ActiveMQ Artemis detects the protocol from the client's first bytes
// and says nothing, so it is never matched.
func probeActiveMQ(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	c, err := dialDeadline(ctx, env, addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr)
	if n < 1+8+4 || n > 16<<10 {
		return nil, nil
	}
	frame := make([]byte, n)
	if _, err := io.ReadFull(c, frame); err != nil {
		return nil, err
	}
	props, ok := parseWireFormatInfo(frame)
	if !ok {
		return nil, nil
	}
	f := &check.Finding{ID: "network.unauth_services.activemq"}
	version := props["ProviderVersion"]
	if !utf8.ValidString(version) || strings.ContainsAny(version, "\r\n") {
		version = ""
	}
	vuln, vendor := activeMQVulnerable(version)
	shown := "version not announced"
	if version != "" {
		shown = "ActiveMQ " + truncate(version, 40)
	}
	evidence := addr + ": OpenWire WireFormatInfo on connect (" + shown + "; nothing sent)"
	remediation := "Upgrade ActiveMQ Classic to 5.15.16, 5.16.7, 5.17.6, 5.18.3 or 6.x (also the activemq-client/openwire jars of Java clients), " +
		"and restrict port 61616 with NetworkPolicy to the applications that use the broker."
	switch {
	case vuln && !vendor:
		f.Severity = check.Critical
		f.Title = "ActiveMQ OpenWire broker vulnerable to CVE-2023-46604 (unauthenticated remote code execution)"
		f.Impact = "Anyone who reaches the OpenWire port can make the broker load a remote Spring XML file and run commands as the broker's user, " +
			"without credentials (mass-exploited for ransomware and miners); the broker then exposes every queue's messages and its stored credentials. " +
			"Version-based: verify the running jars if the image patches them."
	case vuln:
		f.Severity = check.High
		f.Title = "ActiveMQ OpenWire broker reports a version affected by CVE-2023-46604 (vendor build)"
		f.Impact = "Upstream builds of this version let anyone who reaches the OpenWire port run commands on the broker without credentials. " +
			"This is a vendor build that may carry the fix as a backport: check the vendor's advisory."
	default:
		f.Severity = check.Info
		f.Title = "ActiveMQ OpenWire broker is reachable"
		f.Impact = "The broker accepts connections from this workload and announces its version; credentials found elsewhere can be used against it, " +
			"and without an authentication plugin (the default) any client can read and write its queues."
		if version == "" {
			f.Impact += " The version was not announced (brokers before 5.12): check it against CVE-2023-46604."
		}
		remediation = "Restrict port 61616 with NetworkPolicy to the applications that use the broker and enable an authentication plugin (simpleAuthenticationPlugin or JAAS)."
	}
	f.Evidence = evidence
	f.Remediation = remediation
	return f, nil
}

// parseWireFormatInfo decodes a loosely encoded OpenWire WireFormatInfo
// (type 1, magic "ActiveMQ", version, optional marshalled property map)
// and returns its string properties. Unknown value types end the walk;
// what came before is kept.
func parseWireFormatInfo(frame []byte) (map[string]string, bool) {
	if len(frame) < 13 || frame[0] != 1 || string(frame[1:9]) != "ActiveMQ" {
		return nil, false
	}
	props := map[string]string{}
	b := frame[13:]
	if len(b) < 1 || b[0] == 0 {
		return props, true // no properties
	}
	if len(b) < 5 {
		return props, true
	}
	size := binary.BigEndian.Uint32(b[1:5])
	b = b[5:]
	if uint64(size) < uint64(len(b)) {
		b = b[:size]
	}
	if len(b) < 4 {
		return props, true
	}
	count := binary.BigEndian.Uint32(b)
	b = b[4:]
	for i := uint32(0); i < count && i < 64; i++ {
		key, rest, ok := readUTF(b)
		if !ok || len(rest) < 1 {
			break
		}
		typ, rest := rest[0], rest[1:]
		var fixed int
		switch typ {
		case 0: // null
		case 1, 2: // boolean, byte
			fixed = 1
		case 3, 4: // char, short
			fixed = 2
		case 5, 8: // int, float
			fixed = 4
		case 6, 7: // long, double
			fixed = 8
		case 9: // string
			s, r, ok := readUTF(rest)
			if !ok {
				return props, true
			}
			props[key] = s
			b = r
			continue
		case 10, 13: // byte array, big string: int length
			if len(rest) < 4 {
				return props, true
			}
			l := binary.BigEndian.Uint32(rest)
			if uint64(l) > uint64(len(rest)-4) {
				return props, true
			}
			if typ == 13 {
				props[key] = string(rest[4 : 4+l])
			}
			b = rest[4+l:]
			continue
		default: // nested map or list: not used in WireFormatInfo
			return props, true
		}
		if len(rest) < fixed {
			break
		}
		b = rest[fixed:]
	}
	return props, true
}

// readUTF reads a Java DataOutput.writeUTF string (unsigned 16-bit length).
func readUTF(b []byte) (string, []byte, bool) {
	if len(b) < 2 {
		return "", nil, false
	}
	l := int(binary.BigEndian.Uint16(b))
	if len(b) < 2+l {
		return "", nil, false
	}
	return string(b[2 : 2+l]), b[2+l:], true
}

// activeMQVulnerable reports whether an ActiveMQ Classic version is
// affected by CVE-2023-46604, and whether it carries a vendor suffix
// (e.g. "5.11.0.redhat-630416") whose build may include a backport.
// Sources: https://activemq.apache.org/security-advisories.data/CVE-2023-46604-announcement.txt
func activeMQVulnerable(version string) (vuln, vendor bool) {
	parts := strings.SplitN(version, ".", 4)
	if len(parts) < 3 {
		return false, false
	}
	nums := make([]int, 3)
	for i := 0; i < 3; i++ {
		p := parts[i]
		if i == 2 {
			// "5.18.2-SNAPSHOT" or "5.15.9" ; a suffix after a dash is
			// still the upstream line.
			p, _, _ = strings.Cut(p, "-")
		}
		v, err := strconv.Atoi(p)
		if err != nil || v < 0 {
			return false, false
		}
		nums[i] = v
	}
	vendor = len(parts) == 4
	if nums[0] != 5 {
		return false, vendor
	}
	fixed := map[int]int{15: 16, 16: 7, 17: 6, 18: 3}
	switch {
	case nums[1] < 15:
		vuln = true
	case nums[1] <= 18:
		vuln = nums[2] < fixed[nums[1]]
	}
	return vuln, vendor
}
