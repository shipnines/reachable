package checks

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

// fcgiRecord builds a FastCGI record of type typ with content body.
func fcgiRecord(typ byte, body []byte) []byte {
	pad := (8 - len(body)%8) % 8
	r := []byte{fcgiVersion1, typ, 0, 0, byte(len(body) >> 8), byte(len(body)), byte(pad), 0}
	r = append(r, body...)
	return append(r, make([]byte, pad)...)
}

func fcgiPairs(kv ...string) []byte {
	var b []byte
	for i := 0; i+1 < len(kv); i += 2 {
		b = append(b, byte(len(kv[i])), byte(len(kv[i+1])))
		b = append(b, kv[i]...)
		b = append(b, kv[i+1]...)
	}
	return b
}

// fcgiFake reads one record, keeps it, and answers reply (nil: close).
type fcgiFake struct {
	mu   sync.Mutex
	got  []byte
	typ  byte
	body []byte
}

func (f *fcgiFake) serve(reply []byte) func(net.Conn) {
	return func(c net.Conn) {
		var h [8]byte
		if _, err := io.ReadFull(c, h[:]); err != nil {
			return
		}
		body := make([]byte, int(binary.BigEndian.Uint16(h[4:6]))+int(h[6]))
		if _, err := io.ReadFull(c, body); err != nil {
			return
		}
		f.mu.Lock()
		f.got = append(append([]byte(nil), h[:]...), body...)
		f.typ, f.body = h[1], body[:binary.BigEndian.Uint16(h[4:6])]
		f.mu.Unlock()
		if reply != nil {
			_, _ = c.Write(reply)
		}
	}
}

func TestProbeFastCGI(t *testing.T) {
	for name, c := range map[string]struct {
		reply []byte
		evid  string
	}{
		"php-fpm": {fcgiRecord(fcgiGetValuesResult, fcgiPairs("FCGI_MAX_CONNS", "5", "FCGI_MAX_REQS", "5", "FCGI_MPXS_CONNS", "0")), "FCGI_MAX_CONNS=5"},
		"libfcgi": {fcgiRecord(fcgiGetValuesResult, fcgiPairs("FCGI_MPXS_CONNS", "0")), "1 management value(s)"},
		"empty":   {fcgiRecord(fcgiGetValuesResult, nil), "no values"},
		"odd max": {fcgiRecord(fcgiGetValuesResult, fcgiPairs("FCGI_MAX_CONNS", "x\nsecret", "FCGI_MPXS_CONNS", "0")), "2 management value(s)"},
		"long length": {fcgiRecord(fcgiGetValuesResult, append([]byte{0x80, 0, 0, 14, 1}, "FCGI_MAX_CONNS9"...)),
			"FCGI_MAX_CONNS=9"},
	} {
		fake := &fcgiFake{}
		f, err := probeFastCGI(context.Background(), testEnv(t), fakeTCP(t, fake.serve(c.reply)))
		if err != nil || f == nil || f.ID != "network.unauth_services.fastcgi" || f.Severity != check.Critical {
			t.Fatalf("%s: got %+v, %v", name, f, err)
		}
		if !strings.Contains(f.Evidence, c.evid) || strings.ContainsAny(f.Evidence, "\n\r") || strings.Contains(f.Evidence, "secret") {
			t.Errorf("%s: evidence %q", name, f.Evidence)
		}
		fake.mu.Lock()
		typ, body := fake.typ, fake.body
		fake.mu.Unlock()
		if typ != fcgiGetValues {
			t.Fatalf("%s: sent record type %d, want FCGI_GET_VALUES only", name, typ)
		}
		asked, err := parseFCGIPairs(body)
		if err != nil || len(asked) != 3 {
			t.Fatalf("%s: sent pairs %v, %v", name, asked, err)
		}
		for k, v := range asked {
			if v != "" || !strings.HasPrefix(k, "FCGI_M") {
				t.Errorf("%s: sent %q=%q", name, k, v)
			}
		}
	}
}

func TestProbeFastCGINotOpen(t *testing.T) {
	for name, reply := range map[string][]byte{
		"allowed_clients close": nil,
		"http":                  []byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"),
		"end request":           fcgiRecord(3, []byte{0, 0, 0, 0, 3, 0, 0, 0}),
		"unknown type":          fcgiRecord(11, []byte{0, 0, 0, 0, 0, 0, 0, 0}),
		"version 2":             append([]byte{2}, fcgiRecord(fcgiGetValuesResult, nil)[1:]...),
		"request id":            append([]byte{1, fcgiGetValuesResult, 0, 1}, fcgiRecord(fcgiGetValuesResult, nil)[4:]...),
		"foreign names":         fcgiRecord(fcgiGetValuesResult, fcgiPairs("X", "1")),
		"cut pairs":             fcgiRecord(fcgiGetValuesResult, []byte{14, 1, 'F', 'C'}),
		"cut body":              fcgiRecord(fcgiGetValuesResult, fcgiPairs("FCGI_MAX_CONNS", "5"))[:12],
		"short header":          {1, fcgiGetValuesResult, 0},
	} {
		if f, _ := probeFastCGI(context.Background(), testEnv(t), fakeTCP(t, (&fcgiFake{}).serve(reply))); f != nil {
			t.Errorf("%s: unexpected finding %+v", name, f)
		}
	}
}

func TestFCGIGetValuesRecord(t *testing.T) {
	rec := fcgiGetValuesRecord(fcgiManagementNames)
	if len(rec)%8 != 0 || rec[0] != fcgiVersion1 || rec[1] != fcgiGetValues || rec[2] != 0 || rec[3] != 0 {
		t.Fatalf("record header % x", rec[:8])
	}
	n := int(binary.BigEndian.Uint16(rec[4:6]))
	if 8+n+int(rec[6]) != len(rec) {
		t.Fatalf("lengths: content %d padding %d total %d", n, rec[6], len(rec))
	}
	got, err := parseFCGIPairs(rec[8 : 8+n])
	if err != nil || len(got) != len(fcgiManagementNames) {
		t.Fatalf("pairs %v, %v", got, err)
	}
}

func FuzzFCGIPairs(f *testing.F) {
	f.Add(fcgiPairs("FCGI_MAX_CONNS", "5"))
	f.Add([]byte{0x80, 0, 0, 1, 0x80, 0, 0, 1, 'a', 'b'})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := parseFCGIPairs(b)
		if err != nil && m != nil {
			t.Fatal("error with a result")
		}
		total := 0
		for k, v := range m {
			total += len(k) + len(v)
		}
		if total > len(b) {
			t.Fatalf("decoded %d bytes from %d", total, len(b))
		}
	})
}
