package policy

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
)

// Host fields: condition fields the embedder defines, for facts only it can
// see about a connection. A host field is usable in match conditions (and so
// in condition sets) once registered; an unregistered field stays unknown and
// is refused on save. The engine knows nothing of what a host field means:
// the host checks rule values (Check), supplies a connection's values on
// demand (Conn.HostValues) and decides whether a rule value matches one
// (Match). A rule holds when any of its values matches any of the
// connection's values.

// HostField defines a host field.
type HostField struct {
	// Name: lower-case letters, digits and '_', starting with a letter;
	// never a built-in field's name.
	Name string
	// Check validates one rule value (on save); nil accepts any non-empty
	// value.
	Check func(value string) error
	// Match reports whether rule value matches a connection value got.
	Match func(value, got string) bool
}

var hostFields = struct {
	sync.RWMutex
	byName map[string]*HostField
}{byName: map[string]*HostField{}}

// RegisterField registers f for the process. Registering a name again
// replaces its definition for programs compiled afterwards.
func RegisterField(f HostField) error {
	if !validHostFieldName(f.Name) {
		return errors.New("policy: invalid host field name")
	}
	if slices.Contains(Fields, f.Name) {
		return errors.New("policy: host field name is a built-in field")
	}
	if f.Match == nil {
		return errors.New("policy: host field without Match")
	}
	hostFields.Lock()
	defer hostFields.Unlock()
	copied := f
	hostFields.byName[f.Name] = &copied
	return nil
}

// HostFields lists the registered host fields' names, sorted.
func HostFields() []string {
	hostFields.RLock()
	defer hostFields.RUnlock()
	names := make([]string, 0, len(hostFields.byName))
	for name := range hostFields.byName {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

func hostField(name string) *HostField {
	hostFields.RLock()
	defer hostFields.RUnlock()
	return hostFields.byName[name]
}

func validHostFieldName(name string) bool {
	if name == "" || len(name) > 64 || name[0] < 'a' || name[0] > 'z' {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_') {
			return false
		}
	}
	return true
}

// compileHostValue adds rule value v of host field def to l.
func compileHostValue(l *leaf, def *HostField, v string) error {
	s := strings.TrimSpace(v)
	if s == "" {
		return errors.New("empty value")
	}
	if def.Check != nil {
		if err := def.Check(s); err != nil {
			return err
		}
	}
	l.host = def
	l.hostValues = append(l.hostValues, s)
	return nil
}

// hostValues: the connection's values of a host field, asked of the host at
// most once per field and connection, only when a rule needs them.
func (ev *evaluator) hostValues(field string) []string {
	c := ev.c
	if got, done := c.lazy.host[field]; done {
		return got
	}
	var got []string
	if c.HostValues != nil {
		ctx := ev.ctx
		if ctx == nil {
			ctx = context.Background()
		}
		got = c.HostValues(ctx, field)
	}
	if c.lazy.host == nil {
		c.lazy.host = map[string][]string{}
	}
	c.lazy.host[field] = got
	return got
}

// hostMatch: any rule value of l matches any value the connection has.
func (ev *evaluator) hostMatch(l *leaf) bool {
	got := ev.hostValues(l.field)
	var seen []string
	for _, value := range got {
		if value != "" {
			seen = append(seen, value)
		}
	}
	if len(seen) == 0 {
		return false
	}
	ev.note(l.field, strings.Join(seen, ", "))
	for _, rule := range l.hostValues {
		for _, value := range seen {
			if l.host.Match(rule, value) {
				return true
			}
		}
	}
	return false
}
