package checks

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// FastCGI record types (FastCGI 1.0 specification, section 8).
const (
	fcgiVersion1        = 1
	fcgiGetValues       = 9
	fcgiGetValuesResult = 10
)

// fcgiManagementNames are the three variables every FastCGI library
// answers in FCGI_GET_VALUES (PHP-FPM, libfcgi/fcgiwrap).
var fcgiManagementNames = []string{"FCGI_MAX_CONNS", "FCGI_MAX_REQS", "FCGI_MPXS_CONNS"}

// probeFastCGI sends one FCGI_GET_VALUES management record, the
// specification's capability query, and reads the FCGI_GET_VALUES_RESULT.
// No request is begun, no script named and no parameter sent: nothing runs.
//
// A FastCGI port answering another pod is code execution: the caller sets
// every CGI parameter itself, so PHP-FPM runs PHP_VALUE
// auto_prepend_file=php://input against any .php file on disk, and
// fcgiwrap runs whatever SCRIPT_FILENAME names. PHP-FPM with
// listen.allowed_clients closes the connection unanswered and is not
// reported.
func probeFastCGI(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	dctx, cancel := context.WithTimeout(ctx, env.Timeout)
	defer cancel()
	c, err := env.Dial(dctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	defer armConn(ctx, env, c)()
	if _, err := c.Write(fcgiGetValuesRecord(fcgiManagementNames)); err != nil {
		return nil, err
	}
	vals, err := readFCGIGetValuesResult(c)
	if isTimeout(err) {
		return nil, err // silent: the port's other probes would wait as long
	}
	if err != nil {
		return nil, nil // closed (allowed_clients), or not FastCGI
	}
	known := 0
	for _, n := range fcgiManagementNames {
		if _, ok := vals[n]; ok {
			known++
		}
	}
	if len(vals) > 0 && known == 0 {
		return nil, nil // answered names nobody asked for: not a FastCGI library
	}
	note := "no values"
	if v, ok := vals["FCGI_MAX_CONNS"]; ok && isDecimal(v) {
		note = "FCGI_MAX_CONNS=" + v
	} else if known > 0 {
		note = fmt.Sprintf("%d management value(s)", known)
	}
	return &check.Finding{
		ID:       "network.unauth_services.fastcgi",
		Severity: check.Critical,
		Title:    "FastCGI responder (PHP-FPM, fcgiwrap) accepts connections from this pod",
		Impact: "Speaking FastCGI directly, the caller sets every CGI parameter the web server normally controls: PHP-FPM runs " +
			"attacker PHP through PHP_VALUE (auto_prepend_file=php://input) against any .php file on disk, and fcgiwrap runs " +
			"whatever SCRIPT_FILENAME names, as the application's user with its credentials and network access.",
		Evidence:    addr + ": FCGI_GET_VALUES answered (" + note + "; no request begun, nothing executed)",
		Remediation: "Bind PHP-FPM to 127.0.0.1 or a unix socket shared only with the web server container (listen = /run/php/fpm.sock), or set listen.allowed_clients; never expose port 9000 in a Service, and restrict it with NetworkPolicy.",
	}, nil
}

// fcgiGetValuesRecord builds an FCGI_GET_VALUES record (request id 0)
// asking for names with empty values.
func fcgiGetValuesRecord(names []string) []byte {
	var body bytes.Buffer
	for _, n := range names {
		body.WriteByte(byte(len(n))) // names here are < 128 bytes
		body.WriteByte(0)
		body.WriteString(n)
	}
	pad := (8 - body.Len()%8) % 8
	rec := []byte{fcgiVersion1, fcgiGetValues, 0, 0, byte(body.Len() >> 8), byte(body.Len()), byte(pad), 0}
	rec = append(rec, body.Bytes()...)
	return append(rec, make([]byte, pad)...)
}

// readFCGIGetValuesResult reads one FCGI_GET_VALUES_RESULT record and
// decodes its name-value pairs. Any other first record is an error.
func readFCGIGetValuesResult(r io.Reader) (map[string]string, error) {
	var h [8]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	if h[0] != fcgiVersion1 || h[1] != fcgiGetValuesResult || h[2] != 0 || h[3] != 0 {
		return nil, errors.New("not an FCGI_GET_VALUES_RESULT record")
	}
	n := int(binary.BigEndian.Uint16(h[4:6]))
	body := make([]byte, n) // at most 64 KiB by the header's width
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return parseFCGIPairs(body)
}

// parseFCGIPairs decodes FastCGI name-value pairs: each length is one byte,
// or four bytes with the top bit set.
func parseFCGIPairs(b []byte) (map[string]string, error) {
	length := func() (int, error) {
		if len(b) == 0 {
			return 0, io.ErrUnexpectedEOF
		}
		if b[0]&0x80 == 0 {
			l := int(b[0])
			b = b[1:]
			return l, nil
		}
		if len(b) < 4 {
			return 0, io.ErrUnexpectedEOF
		}
		l := int(binary.BigEndian.Uint32(b[:4]) & 0x7fffffff)
		b = b[4:]
		return l, nil
	}
	out := map[string]string{}
	for len(b) > 0 {
		nl, err := length()
		if err != nil {
			return nil, err
		}
		vl, err := length()
		if err != nil {
			return nil, err
		}
		if nl > len(b) || vl > len(b)-nl {
			return nil, io.ErrUnexpectedEOF
		}
		out[string(b[:nl])] = string(b[nl : nl+vl])
		b = b[nl+vl:]
	}
	return out, nil
}

func isDecimal(s string) bool {
	if s == "" || len(s) > 9 {
		return false
	}
	return strings.Trim(s, "0123456789") == ""
}
