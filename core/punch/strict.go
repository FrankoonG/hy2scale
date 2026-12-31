package punch

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"sync"
)

// DecodeStrict decodes one JSON object into v (a pointer to a struct). A
// field's name is taken only as the struct spells it, at most once.
// encoding/json alone matches names case-insensitively with Unicode folding
// ("credſ_only" sets CredsOnly) and keeps the last of duplicates, so a
// relay hop that rewrites fields of a request could be overridden by a key it
// never saw as the same field: such keys are refused. A name that is none of
// the struct's (a field of another version) is left out.
func DecodeStrict(data []byte, v any) error {
	_, err := DecodeKnown(data, v)
	return err
}

// DecodeKnown is DecodeStrict that returns the fields left out (nil: none).
func DecodeKnown(data []byte, v any) (extra map[string]json.RawMessage, err error) {
	names := strictNames(reflect.TypeOf(v).Elem())
	decoder := json.NewDecoder(bytes.NewReader(data))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, errors.New("punch: not a JSON object")
	}
	seen := make(map[string]bool)
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		key, _ := token.(string)
		if seen[key] {
			return nil, errors.New("punch: repeated field")
		}
		seen[key] = true
		if !names[key] {
			for name := range names {
				if strings.EqualFold(name, key) {
					return nil, errors.New("punch: misspelt field")
				}
			}
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, err
		}
		if !names[key] {
			if extra == nil {
				extra = make(map[string]json.RawMessage)
			}
			extra[key] = value
		}
	}
	if _, err := decoder.Token(); err != nil {
		return nil, err
	}
	return extra, json.Unmarshal(data, v)
}

// EncodeWith encodes v (a struct) with the fields DecodeKnown left out beside
// its own: what a hop sends on that rewrote v for a node that may know them.
func EncodeWith(v any, extra map[string]json.RawMessage) ([]byte, error) {
	out, err := json.Marshal(v)
	if err != nil || len(extra) == 0 {
		return out, err
	}
	rest, err := json.Marshal(extra)
	if err != nil {
		return nil, err
	}
	if len(out) == 2 { // {}
		return rest, nil
	}
	return append(append(out[:len(out)-1], ','), rest[1:]...), nil
}

var strictCache sync.Map // reflect.Type -> map[string]bool

func strictNames(t reflect.Type) map[string]bool {
	if names, ok := strictCache.Load(t); ok {
		return names.(map[string]bool)
	}
	names := make(map[string]bool)
	for i := range t.NumField() {
		field := t.Field(i)
		if !field.IsExported() {
			continue
		}
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		switch name {
		case "-":
			continue
		case "":
			name = field.Name
		}
		names[name] = true
	}
	strictCache.Store(t, names)
	return names
}
