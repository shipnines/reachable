package checks

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"math"
	"net"
	"strings"
	"sync"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

// fakeTCP runs handler for every accepted connection.
func fakeTCP(t *testing.T, handler func(net.Conn)) string {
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
			go func() { defer c.Close(); handler(c) }()
		}
	}()
	return ln.Addr().String()
}

// --- PostgreSQL ---

type pgFake struct {
	mu        sync.Mutex
	params    map[string]string
	sawSecret bool
}

func (f *pgFake) handler(reply []byte) func(net.Conn) {
	return func(c net.Conn) {
		var n uint32
		if err := binary.Read(c, binary.BigEndian, &n); err != nil || n < 8 || n > 4096 {
			return
		}
		body := make([]byte, n-4)
		if _, err := io.ReadFull(c, body); err != nil {
			return
		}
		parts := strings.Split(string(body[4:]), "\x00")
		f.mu.Lock()
		f.params = map[string]string{}
		for i := 0; i+1 < len(parts); i += 2 {
			if parts[i] == "" {
				break
			}
			f.params[parts[i]] = parts[i+1]
			if strings.Contains(strings.ToLower(parts[i]), "pass") {
				f.sawSecret = true
			}
		}
		f.mu.Unlock()
		_, _ = c.Write(reply)
		_, _ = io.Copy(io.Discard, c)
	}
}

func pgAuth(code uint32) []byte {
	b := []byte{'R', 0, 0, 0, 8, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(b[5:], code)
	return b
}

func TestProbePostgres(t *testing.T) {
	env := testEnv(t)

	trust := &pgFake{}
	f, err := probePostgres(context.Background(), env, fakeTCP(t, trust.handler(pgAuth(0))))
	if err != nil || f == nil || f.Severity != check.Critical {
		t.Fatalf("trust auth not reported: %+v %v", f, err)
	}
	trust.mu.Lock()
	if trust.params["user"] != "postgres" || trust.sawSecret {
		t.Errorf("unexpected startup params %v (secret sent: %v)", trust.params, trust.sawSecret)
	}
	trust.mu.Unlock()

	for name, reply := range map[string][]byte{
		"scram":    pgAuth(10),
		"md5":      pgAuth(5),
		"password": pgAuth(3),
		"error":    append([]byte{'E', 0, 0, 0, 9}, []byte("FATAL\x00\x00\x00\x00")...),
		// 'R' with code 0 but the wrong length is not AuthenticationOk.
		"bad-length": {'R', 0, 0, 0, 0x40, 0, 0, 0, 0},
	} {
		fake := &pgFake{}
		f, _ := probePostgres(context.Background(), env, fakeTCP(t, fake.handler(reply)))
		if f != nil {
			t.Errorf("%s: reported %+v", name, f)
		}
	}
}

// --- MongoDB ---

func bsonRaw(elems ...[]byte) []byte {
	var b bytes.Buffer
	for _, e := range elems {
		b.Write(e)
	}
	out := make([]byte, 4)
	binary.LittleEndian.PutUint32(out, uint32(4+b.Len()+1))
	out = append(out, b.Bytes()...)
	return append(out, 0)
}

func elemDouble(key string, v float64) []byte {
	b := append([]byte{0x01}, append([]byte(key), 0)...)
	var x [8]byte
	binary.LittleEndian.PutUint64(x[:], math.Float64bits(v))
	return append(b, x[:]...)
}

func elemArray(key string, docs ...[]byte) []byte {
	var items [][]byte
	for i, d := range docs {
		items = append(items, append(append([]byte{0x03}, append([]byte{byte('0' + i)}, 0)...), d...))
	}
	return append(append([]byte{0x04}, append([]byte(key), 0)...), bsonRaw(items...)...)
}

func elemString(key, v string) []byte {
	b := append([]byte{0x02}, append([]byte(key), 0)...)
	var n [4]byte
	binary.LittleEndian.PutUint32(n[:], uint32(len(v)+1))
	b = append(b, n[:]...)
	return append(append(b, v...), 0)
}

type mongoFake struct {
	mu      sync.Mutex
	command string
}

func (f *mongoFake) handler(reply []byte) func(net.Conn) {
	return func(c net.Conn) {
		hdr := make([]byte, 16)
		if _, err := io.ReadFull(c, hdr); err != nil {
			return
		}
		body := make([]byte, binary.LittleEndian.Uint32(hdr)-16)
		if _, err := io.ReadFull(c, body); err != nil {
			return
		}
		first := ""
		_ = bsonTop(body[5:], func(k string, _ byte, _ []byte) {
			if first == "" {
				first = k
			}
		})
		f.mu.Lock()
		f.command = first
		f.mu.Unlock()
		_, _ = c.Write(mongoMsg(99, reply))
	}
}

func TestProbeMongo(t *testing.T) {
	env := testEnv(t)
	open := &mongoFake{}
	reply := bsonRaw(
		elemArray("databases", bsonDoc("name", "admin"), bsonDoc("name", "shop"), bsonDoc("name", "users")),
		elemDouble("ok", 1),
	)
	f, err := probeMongo(context.Background(), env, fakeTCP(t, open.handler(reply)))
	if err != nil || f == nil {
		t.Fatalf("open mongo not reported: %+v %v", f, err)
	}
	if !strings.Contains(f.Evidence, "3 databases") || strings.Contains(f.Evidence, "shop") {
		t.Errorf("evidence = %q", f.Evidence)
	}
	open.mu.Lock()
	if open.command != "listDatabases" {
		t.Errorf("sent command %q", open.command)
	}
	open.mu.Unlock()

	locked := &mongoFake{}
	denied := bsonRaw(elemDouble("ok", 0), elemString("errmsg", "command listDatabases requires authentication"))
	f, _ = probeMongo(context.Background(), env, fakeTCP(t, locked.handler(denied)))
	if f != nil {
		t.Fatalf("auth-protected mongo reported: %+v", f)
	}
}

func TestBsonTopRejectsGarbage(t *testing.T) {
	for _, doc := range [][]byte{nil, {1, 0, 0}, {50, 0, 0, 0, 0}, {9, 0, 0, 0, 0x99, 'a', 0, 0, 0}} {
		if err := bsonTop(doc, func(string, byte, []byte) {}); err == nil {
			t.Errorf("accepted %v", doc)
		}
	}
}

// --- MySQL ---

func mysqlPacket(payload []byte) []byte {
	n := len(payload)
	return append([]byte{byte(n), byte(n >> 8), byte(n >> 16), 0}, payload...)
}

func TestProbeMySQL(t *testing.T) {
	env := testEnv(t)
	greeting := mysqlPacket(append([]byte{10}, []byte("8.0.36\x00\x01\x02\x03\x04salt1234\x00")...))
	addr := fakeTCP(t, func(c net.Conn) {
		_, _ = c.Write(greeting)
		_, _ = io.Copy(io.Discard, c)
	})
	f, err := probeMySQL(context.Background(), env, addr)
	if err != nil || f == nil || f.Severity != check.Info || !strings.Contains(f.Evidence, `"8.0.36"`) {
		t.Fatalf("greeting not reported: %+v %v", f, err)
	}

	long := mysqlPacket(append(append([]byte{10}, bytes.Repeat([]byte("v"), 500)...), 0, 1, 2, 3))
	addr = fakeTCP(t, func(c net.Conn) {
		_, _ = c.Write(long)
		_, _ = io.Copy(io.Discard, c)
	})
	if f, _ := probeMySQL(context.Background(), env, addr); f == nil || len(f.Evidence) > 200 {
		t.Fatalf("long version not capped: %+v", f)
	}

	refused := mysqlPacket(append([]byte{0xff, 0x6a, 0x04}, []byte("Host is not allowed")...))
	addr = fakeTCP(t, func(c net.Conn) { _, _ = c.Write(refused) })
	if f, _ := probeMySQL(context.Background(), env, addr); f != nil {
		t.Fatalf("error packet reported: %+v", f)
	}
}

func TestDataStoreProbesRegistered(t *testing.T) {
	want := map[string]int{"postgres": 5432, "mongodb": 27017, "mysql": 3306}
	for _, p := range probes {
		if port, ok := want[p.name]; ok {
			if !containsInt(p.ports, port) {
				t.Errorf("%s not on port %d", p.name, port)
			}
			delete(want, p.name)
		}
	}
	if len(want) > 0 {
		t.Fatalf("probes missing: %v", want)
	}
}

// TestProbePostgresQuietOnPasswordAuth guards against noise in the
// server's logs: when a password is requested the probe must read the
// whole request and close without sending anything else (a Terminate
// mid-auth logs "FATAL: expected SASL response").
func TestProbePostgresQuietOnPasswordAuth(t *testing.T) {
	env := testEnv(t)
	// AuthenticationSASL with one mechanism: 'R', len, code 10, "SCRAM-SHA-256\0\0"
	mech := []byte("SCRAM-SHA-256\x00\x00")
	reply := []byte{'R', 0, 0, 0, 0, 0, 0, 0, 10}
	binary.BigEndian.PutUint32(reply[1:5], uint32(8+len(mech)))
	reply = append(reply, mech...)

	got := make(chan []byte, 1)
	addr := fakeTCP(t, func(c net.Conn) {
		var n uint32
		if err := binary.Read(c, binary.BigEndian, &n); err != nil {
			return
		}
		if _, err := io.CopyN(io.Discard, c, int64(n-4)); err != nil {
			return
		}
		_, _ = c.Write(reply)
		rest, _ := io.ReadAll(c) // until the client closes
		got <- rest
	})
	f, err := probePostgres(context.Background(), env, addr)
	if err != nil || f != nil {
		t.Fatalf("SCRAM server reported: %+v %v", f, err)
	}
	if rest := <-got; len(rest) != 0 {
		t.Fatalf("probe sent %q after a password request; it must just close", rest)
	}
}

// TestBsonOK: MongoDB answers ok as a double, but drivers and proxies
// (mongos, FerretDB) also send int32, int64 or bool.
func TestBsonOK(t *testing.T) {
	f64 := func(v float64) []byte {
		b := make([]byte, 8)
		binary.LittleEndian.PutUint64(b, math.Float64bits(v))
		return b
	}
	i32 := func(v int32) []byte { b := make([]byte, 4); binary.LittleEndian.PutUint32(b, uint32(v)); return b }
	i64 := func(v int64) []byte { b := make([]byte, 8); binary.LittleEndian.PutUint64(b, uint64(v)); return b }
	cases := []struct {
		name string
		typ  byte
		val  []byte
		want bool
	}{
		{"double 1", 0x01, f64(1), true},
		{"double 0", 0x01, f64(0), false},
		{"int32 1", 0x10, i32(1), true},
		{"int32 0", 0x10, i32(0), false},
		{"int64 1", 0x12, i64(1), true},
		{"int64 -1", 0x12, i64(-1), false},
		{"bool true", 0x08, []byte{1}, true},
		{"bool false", 0x08, []byte{0}, false},
		{"string", 0x02, []byte{2, 0, 0, 0, '1', 0}, false},
	}
	for _, tc := range cases {
		if got := bsonOK(tc.typ, tc.val); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}
