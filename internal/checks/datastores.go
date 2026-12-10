package checks

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"time"

	"github.com/shipnines/reachable/internal/check"
)

// Data-store probes. Each opens one connection, sends at most one request
// that carries no credentials, reads one reply and closes.

func dialDeadline(ctx context.Context, env *check.Env, addr string) (net.Conn, error) {
	dctx, cancel := context.WithTimeout(ctx, env.Timeout)
	defer cancel()
	c, err := env.Dial(dctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	return &armedConn{Conn: c, stop: armConn(ctx, env, c)}, nil
}

// armedConn ends armConn's context watch when the connection is closed.
type armedConn struct {
	net.Conn
	stop func() bool
}

func (c *armedConn) Close() error {
	c.stop()
	return c.Conn.Close()
}

// armConn bounds a raw probe connection by env.Timeout and by ctx: the
// deadline is the earlier of the two, and cancelling ctx (a per-target
// cap, the check budget, Ctrl-C) unblocks a pending read or write at once.
// Call the returned function once done with c; a closed c needs no call.
func armConn(ctx context.Context, env *check.Env, c net.Conn) (stop func() bool) {
	d := time.Now().Add(env.Timeout)
	if cd, ok := ctx.Deadline(); ok && cd.Before(d) {
		d = cd
	}
	_ = c.SetDeadline(d)
	return context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) })
}

// --- PostgreSQL -----------------------------------------------------------

// postgresStartup builds a protocol 3.0 StartupMessage for user/database.
func postgresStartup(user, database string) []byte {
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, int32(196608)) // protocol 3.0
	for _, s := range []string{"user", user, "database", database, "application_name", "reachable"} {
		body.WriteString(s)
		body.WriteByte(0)
	}
	body.WriteByte(0)
	msg := make([]byte, 4, 4+body.Len())
	binary.BigEndian.PutUint32(msg, uint32(4+body.Len()))
	return append(msg, body.Bytes()...)
}

// probePostgres reports trust authentication: the server accepts the
// connection as "postgres" without asking for a password. No password is
// ever sent; the connection is closed right after the auth reply.
func probePostgres(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	c, err := dialDeadline(ctx, env, addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if _, err := c.Write(postgresStartup("postgres", "postgres")); err != nil {
		return nil, err
	}
	hdr := make([]byte, 9)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return nil, err
	}
	if hdr[0] != 'R' { // 'E' = error (no pg_hba entry, SSL required, ...)
		return nil, nil
	}
	length := binary.BigEndian.Uint32(hdr[1:5])
	code := binary.BigEndian.Uint32(hdr[5:9])
	// AuthenticationOk is exactly 'R', length 8, code 0; 3/5/10 = password,
	// md5, SCRAM. Anything else is not a PostgreSQL trust reply.
	if code != 0 || length != 8 {
		// Read the rest of the request (e.g. the SASL mechanism list) and
		// close cleanly: the server treats EOF during authentication as a
		// silent disconnect. Sending Terminate here logs "FATAL: expected
		// SASL response", and closing with unread data sends a reset that
		// logs "could not receive data from client"; both look like an
		// attack in the database's logs.
		if hdr[0] == 'R' && length > 8 && length <= 1024 {
			_, _ = io.CopyN(io.Discard, c, int64(length-8))
		}
		return nil, nil
	}
	_, _ = c.Write([]byte{'X', 0, 0, 0, 4}) // Terminate a session that did start
	return &check.Finding{
		ID:          "network.unauth_services.postgres",
		Severity:    check.Critical,
		Title:       "PostgreSQL accepts the postgres superuser without a password",
		Impact:      "pg_hba.conf uses trust auth for this client: an attacker gets superuser on the database, can read every table and on most setups run OS commands via COPY ... PROGRAM.",
		Evidence:    addr + ": StartupMessage user=postgres -> AuthenticationOk (no password requested)",
		Remediation: "Replace trust with scram-sha-256 in pg_hba.conf and restrict which networks may connect.",
	}, nil
}

// --- MongoDB --------------------------------------------------------------

const mongoOpMsg = 2013

// bsonDoc encodes a flat BSON document from ordered key/values. Supports
// int32, bool and string values, which is all the probe needs.
func bsonDoc(kv ...any) []byte {
	var b bytes.Buffer
	for i := 0; i+1 < len(kv); i += 2 {
		key := kv[i].(string)
		switch v := kv[i+1].(type) {
		case int32:
			b.WriteByte(0x10)
			b.WriteString(key)
			b.WriteByte(0)
			_ = binary.Write(&b, binary.LittleEndian, v)
		case bool:
			b.WriteByte(0x08)
			b.WriteString(key)
			b.WriteByte(0)
			if v {
				b.WriteByte(1)
			} else {
				b.WriteByte(0)
			}
		case string:
			b.WriteByte(0x02)
			b.WriteString(key)
			b.WriteByte(0)
			_ = binary.Write(&b, binary.LittleEndian, int32(len(v)+1))
			b.WriteString(v)
			b.WriteByte(0)
		}
	}
	out := make([]byte, 4, 4+b.Len()+1)
	binary.LittleEndian.PutUint32(out, uint32(4+b.Len()+1))
	out = append(out, b.Bytes()...)
	return append(out, 0)
}

func mongoMsg(requestID int32, doc []byte) []byte {
	body := make([]byte, 0, 5+len(doc))
	body = append(body, 0, 0, 0, 0) // flagBits
	body = append(body, 0)          // section kind 0: body
	body = append(body, doc...)
	hdr := make([]byte, 16)
	binary.LittleEndian.PutUint32(hdr[0:], uint32(16+len(body)))
	binary.LittleEndian.PutUint32(hdr[4:], uint32(requestID))
	binary.LittleEndian.PutUint32(hdr[12:], mongoOpMsg)
	return append(hdr, body...)
}

// bsonTop walks the top-level elements of a BSON document and calls fn
// with each key, type and raw value bytes.
func bsonTop(doc []byte, fn func(key string, typ byte, val []byte)) error {
	if len(doc) < 5 {
		return errors.New("bson: short document")
	}
	n := int(binary.LittleEndian.Uint32(doc))
	if n > len(doc) || n < 5 {
		return errors.New("bson: bad length")
	}
	p := 4
	for p < n-1 {
		typ := doc[p]
		p++
		end := bytes.IndexByte(doc[p:n], 0)
		if end < 0 {
			return errors.New("bson: unterminated key")
		}
		key := string(doc[p : p+end])
		p += end + 1
		var size int
		switch typ {
		case 0x01, 0x09, 0x11, 0x12: // double, datetime, timestamp, int64
			size = 8
		case 0x10: // int32
			size = 4
		case 0x08: // bool
			size = 1
		case 0x07: // objectid
			size = 12
		case 0x0A: // null
			size = 0
		case 0x13: // decimal128
			size = 16
		case 0x02, 0x0D, 0x0E: // string, js, symbol
			if p+4 > n {
				return errors.New("bson: truncated")
			}
			size = 4 + int(binary.LittleEndian.Uint32(doc[p:]))
		case 0x03, 0x04: // document, array
			if p+4 > n {
				return errors.New("bson: truncated")
			}
			size = int(binary.LittleEndian.Uint32(doc[p:]))
		case 0x05: // binary
			if p+4 > n {
				return errors.New("bson: truncated")
			}
			size = 5 + int(binary.LittleEndian.Uint32(doc[p:]))
		default:
			return fmt.Errorf("bson: unsupported type 0x%02x", typ)
		}
		if size < 0 || p+size > n {
			return errors.New("bson: truncated value")
		}
		fn(key, typ, doc[p:p+size])
		p += size
	}
	return nil
}

func bsonOK(typ byte, val []byte) bool {
	switch typ {
	case 0x01:
		return math.Float64frombits(binary.LittleEndian.Uint64(val)) == 1
	case 0x10:
		return int32(binary.LittleEndian.Uint32(val)) == 1
	case 0x12:
		return int64(binary.LittleEndian.Uint64(val)) == 1
	case 0x08:
		return val[0] == 1
	}
	return false
}

// probeMongo sends one listDatabases (names only) to the admin database.
func probeMongo(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	c, err := dialDeadline(ctx, env, addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	req := mongoMsg(1, bsonDoc("listDatabases", int32(1), "nameOnly", true, "$db", "admin"))
	if _, err := c.Write(req); err != nil {
		return nil, err
	}
	hdr := make([]byte, 16)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return nil, err
	}
	size := int(binary.LittleEndian.Uint32(hdr))
	if size < 16+5+5 || size > 1<<20 || binary.LittleEndian.Uint32(hdr[12:]) != mongoOpMsg {
		return nil, nil
	}
	body := make([]byte, size-16)
	if _, err := io.ReadFull(c, body); err != nil {
		return nil, err
	}
	if body[4] != 0 { // expect a kind-0 section right after flagBits
		return nil, nil
	}
	ok, dbs := false, -1
	err = bsonTop(body[5:], func(key string, typ byte, val []byte) {
		switch key {
		case "ok":
			ok = bsonOK(typ, val)
		case "databases":
			if typ == 0x04 {
				dbs = 0
				_ = bsonTop(val, func(string, byte, []byte) { dbs++ })
			}
		}
	})
	if err != nil || !ok {
		return nil, nil // ok:0 = "requires authentication"
	}
	ev := addr + ": listDatabases without credentials -> ok"
	if dbs >= 0 {
		ev += fmt.Sprintf(" (%d databases; names not recorded)", dbs)
	}
	return &check.Finding{
		ID:          "network.unauth_services.mongodb",
		Severity:    check.Critical,
		Title:       "MongoDB answers queries without authentication",
		Impact:      "An attacker can read, modify and delete every database on this server.",
		Evidence:    ev,
		Remediation: "Enable authorization (security.authorization: enabled), create users, and restrict network access.",
	}, nil
}

// --- MySQL ----------------------------------------------------------------

// probeMySQL only reads the server greeting; it never attempts to log in.
func probeMySQL(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	c, err := dialDeadline(ctx, env, addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return nil, err
	}
	n := int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
	if n < 2 || n > 1024 {
		return nil, nil
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(c, payload); err != nil {
		return nil, err
	}
	if payload[0] != 10 { // 0xff = error packet (host not allowed, too many connections)
		return nil, nil
	}
	end := bytes.IndexByte(payload[1:], 0)
	if end < 0 {
		return nil, nil
	}
	version := string(payload[1 : 1+end])
	if len(version) > 64 {
		version = version[:64]
	}
	return &check.Finding{
		ID:          "network.unauth_services.mysql",
		Severity:    check.Info,
		Title:       "MySQL/MariaDB is reachable",
		Impact:      "The server accepts connections from this workload and reveals its version; credentials found elsewhere can be used against it.",
		Evidence:    fmt.Sprintf("%s: server greeting, version %q (no login attempted)", addr, version),
		Remediation: "Restrict which workloads can reach the database with NetworkPolicy / security groups.",
	}, nil
}
