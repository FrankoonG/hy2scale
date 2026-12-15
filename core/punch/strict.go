package punch

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"sync"
)

// DecodeStrict decodes one JSON object into v (a pointer to a struct) and
// accepts only the struct's own field names, spelled exactly, each at most
// once. encoding/json alone matches names case-insensitively with Unicode
// folding ("credſ_only" sets CredsOnly) and keeps the last of duplicates, so
// a relay hop that rewrites fields of a request could be overridden by a key
// it never saw as the same field.
func DecodeStrict(data []byte, v any) error {
	names := strictNames(reflect.TypeOf(v).Elem())
	decoder := json.NewDecoder(bytes.NewReader(data))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return errors.New("punch: not a JSON object")
	}
	seen := make(map[string]bool)
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		key, _ := token.(string)
		if !names[key] || seen[key] {
			return errors.New("punch: unknown or repeated field")
		}
		seen[key] = true
		var skip json.RawMessage
		if err := decoder.Decode(&skip); err != nil {
			return err
		}
	}
	if _, err := decoder.Token(); err != nil {
		return err
	}
	return json.Unmarshal(data, v)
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
