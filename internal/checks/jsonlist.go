package checks

import (
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
)

// jsonList decodes a JSON array element by element: the top-level array
// when key is "", otherwise the array under that top-level key. Probe
// replies are read up to a fixed limit (get), so a long model or kernel
// list arrives cut off and does not parse as a whole; decoding one element
// at a time keeps the elements before the cut. complete is false when the
// body ended inside the array (or the object around it); that is accepted
// only when the body is as long as the read limit, so a short broken reply
// is not taken for a cut one. ok is false when the body does not have the
// expected shape. A null array is not a list.
func jsonList(body, key string) (elems []json.RawMessage, complete, ok bool) {
	elems, complete, ok = decodeJSONList(body, key)
	if !ok || (!complete && len(body) < probeBodyLimit) {
		return nil, false, false
	}
	return elems, complete, ok
}

func decodeJSONList(body, key string) (elems []json.RawMessage, complete, ok bool) {
	dec := json.NewDecoder(strings.NewReader(body))
	if key != "" {
		if !expectDelim(dec, '{') {
			return nil, false, false
		}
		for {
			if !dec.More() {
				return nil, false, false // key absent
			}
			tok, err := dec.Token()
			if err != nil {
				return nil, false, false
			}
			if name, _ := tok.(string); name == key {
				break
			}
			var skip json.RawMessage
			if dec.Decode(&skip) != nil {
				return nil, false, false
			}
		}
	}
	if !expectDelim(dec, '[') {
		return nil, false, false
	}
	for dec.More() {
		var e json.RawMessage
		if err := dec.Decode(&e); err != nil {
			// Cut off inside an element: keep what came before.
			return elems, false, len(elems) > 0 && truncatedJSON(err)
		}
		elems = append(elems, e)
	}
	if _, err := dec.Token(); err != nil { // closing ']'
		return elems, false, truncatedJSON(err)
	}
	if key != "" {
		// The rest of the object: other keys may follow the array.
		for dec.More() {
			var skip json.RawMessage
			if _, err := dec.Token(); err != nil {
				return elems, false, truncatedJSON(err)
			}
			if err := dec.Decode(&skip); err != nil {
				return elems, false, truncatedJSON(err)
			}
		}
		if _, err := dec.Token(); err != nil {
			return elems, false, truncatedJSON(err)
		}
	}
	return elems, true, true
}

func expectDelim(dec *json.Decoder, d json.Delim) bool {
	tok, err := dec.Token()
	got, isDelim := tok.(json.Delim)
	return err == nil && isDelim && got == d
}

// truncatedJSON reports whether a decode error means the input ended
// early rather than that it is not JSON.
func truncatedJSON(err error) bool {
	return errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF)
}

// jsonObjectHas reports whether raw is a JSON object with every key present
// and, for keys given a non-empty want value, that string value.
func jsonObjectHas(raw json.RawMessage, keys map[string]string) bool {
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil || obj == nil {
		return false
	}
	for k, want := range keys {
		v, ok := obj[k]
		if !ok || string(v) == "null" {
			return false
		}
		if want != "" {
			var s string
			if json.Unmarshal(v, &s) != nil || s != want {
				return false
			}
		}
	}
	return true
}

// jsonElemsHave reports whether every element satisfies jsonObjectHas.
func jsonElemsHave(elems []json.RawMessage, keys map[string]string) bool {
	for _, e := range elems {
		if !jsonObjectHas(e, keys) {
			return false
		}
	}
	return true
}

// countNote formats an element count for evidence: "(3 model(s))", or
// "(at least 3 model(s); reply cut at the read limit)".
func countNote(n int, complete bool, noun string) string {
	if complete {
		return "(" + strconv.Itoa(n) + " " + noun + ")"
	}
	return "(at least " + strconv.Itoa(n) + " " + noun + "; reply cut at the read limit)"
}

// jsonNestedList is jsonList for an array nested under a chain of object
// keys (e.g. "result", "collections"). The complete top-level members other
// than path[0] are passed to member, before or after the array, so callers
// can check the reply's other markers; members after a cut are never seen.
// The cut rules are jsonList's.
func jsonNestedList(body string, path []string, member func(key string, raw json.RawMessage)) (elems []json.RawMessage, complete, ok bool) {
	if len(path) == 0 {
		return nil, false, false
	}
	dec := json.NewDecoder(strings.NewReader(body))
	elems, complete, ok = decodeNestedList(dec, path, member)
	if !ok || (!complete && len(body) < probeBodyLimit) {
		return nil, false, false
	}
	return elems, complete, ok
}

func decodeNestedList(dec *json.Decoder, path []string, member func(string, json.RawMessage)) (elems []json.RawMessage, complete, ok bool) {
	if !expectDelim(dec, '{') {
		return nil, false, false
	}
	found := false
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return elems, false, found && truncatedJSON(err)
		}
		key, _ := tok.(string)
		if key == path[0] && !found {
			found = true
			if len(path) > 1 {
				elems, complete, ok = decodeNestedList(dec, path[1:], nil)
			} else {
				elems, complete, ok = decodeArray(dec)
			}
			if !ok || !complete {
				return elems, complete, ok
			}
			continue
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return elems, false, found && truncatedJSON(err)
		}
		if member != nil {
			member(key, raw)
		}
	}
	if _, err := dec.Token(); err != nil { // closing '}'
		return elems, false, found && truncatedJSON(err)
	}
	return elems, found, found
}

// decodeArray reads one JSON array element by element; a cut inside it
// keeps the elements before the cut (at least one is needed).
func decodeArray(dec *json.Decoder) (elems []json.RawMessage, complete, ok bool) {
	if !expectDelim(dec, '[') {
		return nil, false, false
	}
	for dec.More() {
		var e json.RawMessage
		if err := dec.Decode(&e); err != nil {
			return elems, false, len(elems) > 0 && truncatedJSON(err)
		}
		elems = append(elems, e)
	}
	if _, err := dec.Token(); err != nil { // closing ']'
		return elems, false, truncatedJSON(err)
	}
	return elems, true, true
}
