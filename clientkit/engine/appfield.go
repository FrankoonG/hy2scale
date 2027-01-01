package engine

import (
	"errors"
	"path"
	"runtime"
	"slices"
	"strings"

	"github.com/FrankoonG/hy2scale/core/policy"

	"github.com/FrankoonG/hy2scale/clientkit/platform"
)

// FieldApp is the condition field of the program that opened a connection
// on this device (a host field: core knows nothing of it). Its values:
//
//   - a name ("chrome", "Safari"): the program's file name or app bundle,
//     with or without ".exe" / ".app", in any case;
//   - a path (with / or \): the program's full path; one ending in a
//     separator is a folder and matches every program under it; in a
//     Windows store app's folder, of any version of that app;
//   - either with * for any run of characters.
//
// A connection has the values the host's process lookup gives
// (Options.HostValues): the program's file name, its path and, on macOS,
// the app bundle it runs from; the same of the app it belongs to (a
// browser's helper has the browser's values too); for a background
// service on Windows, the folder its app is installed in, which matches
// the path of any program of that app.
const FieldApp = "app"

func init() {
	if err := policy.RegisterField(policy.HostField{Name: FieldApp, Check: checkApp, Match: MatchApp}); err != nil {
		panic(err)
	}
}

// pathValue: an app value naming a path (it has a separator).
func pathValue(v string) bool { return strings.ContainsAny(v, `/\`) }

// foldApp: the comparable form of an app value or a program's name or
// path (lower case, forward slashes).
func foldApp(s string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), `\`, "/"))
}

func checkApp(v string) error {
	if strings.TrimSpace(v) == "" {
		return errors.New("empty app")
	}
	if _, err := path.Match(foldApp(v), ""); err != nil {
		return errors.New("invalid pattern")
	}
	return nil
}

// trimApp drops the executable or bundle extension of a name. A phone's apps
// have none: ".app" there is the end of a package name.
func trimApp(s string) string {
	if runtime.GOOS == "android" || runtime.GOOS == "ios" {
		return s
	}
	for _, ext := range []string{".exe", ".app"} {
		if strings.HasSuffix(s, ext) && len(s) > len(ext) {
			return s[:len(s)-len(ext)]
		}
	}
	return s
}

// globMatch: pattern (with *) matches s; a '*' may span separators.
func globMatch(pattern, s string) bool {
	if !strings.Contains(pattern, "*") {
		return pattern == s
	}
	parts := strings.Split(pattern, "*")
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for i, part := range parts[1:] {
		if i == len(parts)-2 {
			return strings.HasSuffix(s, part)
		}
		at := strings.Index(s, part)
		if at < 0 {
			return false
		}
		s = s[at+len(part):]
	}
	return true
}

// storePath: a store app's program keeps its path's meaning over updates.
// Windows installs each version in a folder of its own, named
// name_version_architecture_resource_publisher under WindowsApps; the name
// and the publisher tell the app, the rest is left out. Other paths are
// returned as they are. p is folded (foldApp).
func storePath(p string) string {
	const store = "/windowsapps/"
	at := strings.Index(p, store)
	if at < 0 {
		return p
	}
	at += len(store)
	pkg, rest, _ := strings.Cut(p[at:], "/")
	parts := strings.Split(pkg, "_")
	if len(pkg) == len(p[at:]) || len(parts) < 5 {
		return p // a program of the folder itself, or no package's name
	}
	return p[:at] + parts[0] + "_" + parts[len(parts)-1] + "/" + rest
}

// MatchApp reports whether rule value v matches got, one of a connection's
// app values (a name, or a path when it has a separator).
func MatchApp(v, got string) bool {
	v, got = foldApp(v), foldApp(got)
	if v == "" || got == "" {
		return false
	}
	if pathValue(v) {
		if !strings.Contains(got, "/") {
			return false
		}
		if !strings.Contains(v, "*") { // a pattern says itself what varies
			v, got = storePath(v), storePath(got)
		}
		// a macOS app bundle (as the file picker gives it) is the folder of
		// the programs inside it
		if strings.HasSuffix(v, ".app") {
			v += "/"
		}
		if strings.HasSuffix(got, ".app") {
			got += "/"
		} else if strings.HasSuffix(got, "/") && !strings.HasSuffix(v, "/") && !strings.Contains(v, "*") {
			// the folder of a service's app, against a program's path
			return foldApp(platform.WindowsAppRoot(strings.ReplaceAll(v, "/", `\`))) == got
		}
		if strings.HasSuffix(v, "/") {
			return strings.HasPrefix(got, v) || globMatch(v+"*", got)
		}
		return globMatch(v, got)
	}
	if strings.Contains(got, "/") {
		return false
	}
	return globMatch(v, got) || globMatch(trimApp(v), trimApp(got))
}

// AppValues are a program's values of the app field: its file name, its
// path and, for a program inside a macOS app bundle, the bundle's name.
func AppValues(name, file string) []string {
	var out []string
	add := func(s string) {
		if s != "" && !containsFold(out, s) {
			out = append(out, s)
		}
	}
	add(name)
	if file != "" {
		norm := strings.ReplaceAll(file, `\`, "/")
		add(path.Base(norm))
		add(file)
		for _, seg := range strings.Split(norm, "/") {
			if strings.HasSuffix(strings.ToLower(seg), ".app") {
				add(seg)
				break
			}
		}
	}
	return out
}

// UsesApp reports whether a rule of c (the default group or any other, in
// nested flows too) names value on the app field.
func (c *Config) UsesApp(value string) bool {
	var inCond func(x *policy.Condition) bool
	inCond = func(x *policy.Condition) bool {
		if x == nil {
			return false
		}
		switch x.Type {
		case policy.CondAll, policy.CondAny:
			for i := range x.Items {
				if inCond(&x.Items[i]) {
					return true
				}
			}
		case policy.CondNot:
			return inCond(x.Item)
		case policy.CondMatch:
			return x.Field == FieldApp && slices.Contains(x.Values, value)
		}
		return false
	}
	var inRules func(rules []policy.Rule) bool
	inRules = func(rules []policy.Rule) bool {
		for _, r := range rules {
			if inCond(r.When) || inRules(r.Then.Rules) {
				return true
			}
		}
		return false
	}
	inSets := func(sets ...[]policy.Set) bool {
		for _, list := range sets {
			for _, s := range list {
				if inRules(s.Rules) {
					return true
				}
			}
		}
		return false
	}
	p := c.Policy
	if p == nil {
		return false
	}
	if inSets(p.Conditions, p.Policies) {
		return true
	}
	for _, g := range p.Groups {
		if inSets(g.Conditions, g.Policies) {
			return true
		}
	}
	return false
}

func containsFold(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}
