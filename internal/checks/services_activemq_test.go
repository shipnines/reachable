package checks

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

// owProp is one entry of an OpenWire primitive map.
type owProp struct {
	key string
	typ byte
	val []byte // already encoded
}

func owUTF(s string) []byte {
	b := binary.BigEndian.AppendUint16(nil, uint16(len(s)))
	return append(b, s...)
}

func owString(k, v string) owProp { return owProp{k, 9, owUTF(v)} }

// wireFormatInfo builds the frame a broker sends on connect.
func wireFormatInfo(magic string, props []owProp) []byte {
	var m bytes.Buffer
	_ = binary.Write(&m, binary.BigEndian, uint32(len(props)))
	for _, p := range props {
		m.Write(owUTF(p.key))
		m.WriteByte(p.typ)
		m.Write(p.val)
	}
	var body bytes.Buffer
	body.WriteByte(1) // WIREFORMAT_INFO
	body.WriteString(magic)
	_ = binary.Write(&body, binary.BigEndian, uint32(12))
	if props != nil {
		body.WriteByte(1)
		_ = binary.Write(&body, binary.BigEndian, uint32(m.Len()))
		body.Write(m.Bytes())
	} else {
		body.WriteByte(0)
	}
	out := binary.BigEndian.AppendUint32(nil, uint32(body.Len()))
	return append(out, body.Bytes()...)
}

// bannerServer writes banner to every connection and closes it.
func bannerServer(t *testing.T, banner []byte) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write(banner)
			_ = c.Close()
		}
	}()
	return ln.Addr().String()
}

func brokerProps(version string) []owProp {
	return []owProp{
		{"TcpNoDelayEnabled", 1, []byte{1}},
		{"SizePrefixDisabled", 1, []byte{0}},
		{"CacheSize", 5, []byte{0, 0, 4, 0}},
		owString("ProviderName", "ActiveMQ"),
		{"MaxInactivityDuration", 6, []byte{0, 0, 0, 0, 0, 0, 0x75, 0x30}},
		owString("ProviderVersion", version),
		owString("PlatformDetails", "JVM: 11.0.20, secret-host-detail"),
	}
}

func TestProbeActiveMQ(t *testing.T) {
	cases := []struct {
		name    string
		banner  []byte
		sev     check.Severity
		inEvid  string
		inTitle string
	}{
		{"5.15.9", wireFormatInfo("ActiveMQ", brokerProps("5.15.9")), check.Critical, "ActiveMQ 5.15.9", "CVE-2023-46604"},
		{"5.18.2", wireFormatInfo("ActiveMQ", brokerProps("5.18.2")), check.Critical, "5.18.2", "CVE-2023-46604"},
		{"5.9.0", wireFormatInfo("ActiveMQ", brokerProps("5.9.0")), check.Critical, "5.9.0", "CVE-2023-46604"},
		{"5.17.5", wireFormatInfo("ActiveMQ", brokerProps("5.17.5")), check.Critical, "5.17.5", "CVE-2023-46604"},
		{"5.18.3 fixed", wireFormatInfo("ActiveMQ", brokerProps("5.18.3")), check.Info, "5.18.3", "reachable"},
		{"5.15.16 fixed", wireFormatInfo("ActiveMQ", brokerProps("5.15.16")), check.Info, "5.15.16", "reachable"},
		{"5.19.0", wireFormatInfo("ActiveMQ", brokerProps("5.19.0")), check.Info, "5.19.0", "reachable"},
		{"6.1.2", wireFormatInfo("ActiveMQ", brokerProps("6.1.2")), check.Info, "6.1.2", "reachable"},
		{"vendor build", wireFormatInfo("ActiveMQ", brokerProps("5.11.0.redhat-630416")), check.High, "redhat", "vendor build"},
		{"no properties", wireFormatInfo("ActiveMQ", nil), check.Info, "version not announced", "reachable"},
		{"big string version", wireFormatInfo("ActiveMQ", []owProp{
			{"StackTraceEnabled", 1, []byte{1}},
			{"ProviderVersion", 13, append([]byte{0, 0, 0, 6}, "5.16.6"...)},
		}), check.Critical, "5.16.6", "CVE-2023-46604"},
		{"version with newline", wireFormatInfo("ActiveMQ", brokerProps("5.15.9\nInjected")), check.Info, "version not announced", "reachable"},
		{"unknown type before version", wireFormatInfo("ActiveMQ", []owProp{
			{"Nested", 11, []byte{0, 0, 0, 0}}, owString("ProviderVersion", "5.15.9"),
		}), check.Info, "version not announced", "reachable"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			addr := bannerServer(t, c.banner)
			f, err := probeActiveMQ(context.Background(), testEnv(t), addr)
			if err != nil || f == nil {
				t.Fatalf("got %v, %v", f, err)
			}
			if f.ID != "network.unauth_services.activemq" || f.Severity != c.sev {
				t.Errorf("got %s %v, want %v", f.ID, f.Severity, c.sev)
			}
			if !strings.Contains(f.Evidence, c.inEvid) || !strings.Contains(f.Title, c.inTitle) {
				t.Errorf("title %q / evidence %q, want %q / %q", f.Title, f.Evidence, c.inTitle, c.inEvid)
			}
			if strings.Contains(f.Evidence, "secret") || strings.ContainsAny(f.Evidence, "\r\n") {
				t.Errorf("evidence %q", f.Evidence)
			}
		})
	}
}

func TestProbeActiveMQLookalikes(t *testing.T) {
	valid := wireFormatInfo("ActiveMQ", brokerProps("5.15.9"))
	wrongType := append([]byte(nil), valid...)
	wrongType[4] = 2
	for name, banner := range map[string][]byte{
		"wrong magic":       wireFormatInfo("ActiveMX", brokerProps("5.15.9")),
		"wrong command":     wrongType,
		"http":              []byte("HTTP/1.1 400 Bad Request\r\n\r\n"),
		"mysql greeting":    {0x0a, 0, 0, 0, 10, '8', '.', '0', 0},
		"short frame":       {0, 0, 0, 4, 1, 'A', 'c', 't'},
		"oversized length":  {0x7f, 0xff, 0xff, 0xff, 1},
		"truncated payload": valid[:20],
		"empty":             {},
	} {
		addr := bannerServer(t, banner)
		if f, _ := probeActiveMQ(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("%s: unexpected finding %+v", name, f)
		}
	}
}

func TestActiveMQVulnerable(t *testing.T) {
	for v, want := range map[string][2]bool{
		"5.15.15": {true, false}, "5.15.16": {false, false}, "5.16.6": {true, false}, "5.16.7": {false, false},
		"5.17.5": {true, false}, "5.17.6": {false, false}, "5.18.2": {true, false}, "5.18.3": {false, false},
		"5.14.5": {true, false}, "5.0.0": {true, false}, "6.0.0": {false, false}, "5.18.2-SNAPSHOT": {true, false},
		"5.11.0.redhat-630416": {true, true}, "5.19.0": {false, false}, "": {false, false}, "5.x": {false, false},
		"2.31.2": {false, false}, "5.-1.0": {false, false},
	} {
		vuln, vendor := activeMQVulnerable(v)
		if [2]bool{vuln, vendor} != want {
			t.Errorf("%q: got %v %v, want %v", v, vuln, vendor, want)
		}
	}
}

// FuzzWireFormatInfo: the parser must never panic on hostile frames.
func FuzzWireFormatInfo(f *testing.F) {
	f.Add(wireFormatInfo("ActiveMQ", brokerProps("5.15.9"))[4:])
	f.Add(wireFormatInfo("ActiveMQ", nil)[4:])
	f.Add([]byte{1})
	f.Fuzz(func(t *testing.T, frame []byte) {
		props, _ := parseWireFormatInfo(frame)
		_, _ = activeMQVulnerable(props["ProviderVersion"])
	})
}
