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

// DecodeKnown is DecodeStrict; extra tells there were fields left out. A hop
// that vouches for a request sends the struct on, without them.
func DecodeKnown(data []byte, v any) (extra bool, err error) {
	names := strictNames(reflect.TypeOf(v).Elem())
	decoder := json.NewDecoder(bytes.NewReader(data))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return false, errors.New("punch: not a JSON object")
	}
	seen := make(map[string]bool)
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return false, err
		}
		key, _ := token.(string)
		if seen[key] {
			return false, errors.New("punch: repeated field")
		}
		seen[key] = true
		if !names[key] {
			for name := range names {
				if strings.EqualFold(name, key) {
					return false, errors.New("punch: misspelt field")
				}
			}
			extra = true
		}
		var skip json.RawMessage
		if err := decoder.Decode(&skip); err != nil {
			return false, err
		}
	}
	if _, err := decoder.Token(); err != nil {
		return false, err
	}
	return extra, json.Unmarshal(data, v)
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
