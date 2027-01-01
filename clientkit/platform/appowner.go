package platform

import (
	"path"
	"strings"
	"time"
)

// An app is more than one program: a browser's helpers, the web view
// inside another app, a tool or a background service it starts. The rules
// here tell which app a process belongs to, from what each system knows.

// BundleOf is the outermost macOS app bundle file runs from
// ("/Applications/Safari.app"), "" for a program outside any bundle.
func BundleOf(file string) string {
	for at := 0; ; {
		i := strings.Index(file[at:], ".app/")
		if i < 0 {
			if strings.HasSuffix(file, ".app") {
				return file
			}
			return ""
		}
		at += i + len(".app")
		if base := path.Base(file[:at]); base != ".app" {
			return file[:at]
		}
	}
}

// MacAppPath is file as the Finder names it: apps the system keeps in a
// cryptex (Safari) are listed under /Applications.
func MacAppPath(file string) string {
	for _, root := range []string{"/System/Volumes/Preboot/Cryptexes/App/System/", "/System/Cryptexes/App/System/"} {
		if rest, ok := strings.CutPrefix(file, root); ok && strings.HasPrefix(rest, "Applications/") {
			return "/" + rest
		}
	}
	return file
}

// MacOwner sets p's app. responsible is the program macOS holds
// responsible for p (Path "" when that is p itself or unknown): the app a
// web view or an XPC service works for, the terminal of a command.
func MacOwner(p, responsible Process) Process {
	p.App, p.AppPath = p.Name, p.Path
	bundle := BundleOf(p.Path)
	if bundle == "" {
		switch owner := BundleOf(responsible.Path); {
		case owner != "":
			bundle = owner
		case responsible.Path != "" && strings.Contains(p.Path, ".xpc/"):
			p.App, p.AppPath = responsible.Name, responsible.Path
			return p
		}
	}
	if bundle != "" {
		p.App, p.AppPath = strings.TrimSuffix(path.Base(bundle), ".app"), bundle
	}
	return p
}

// WinProcess is a running Windows process as WindowsOwner needs it.
type WinProcess struct {
	PID, Parent uint32
	Created     time.Time
	Path        string
	Console     bool // a console program (the executable's subsystem)
}

func winBase(file string) string {
	return strings.ToLower(file[strings.LastIndexByte(file, '\\')+1:])
}

func winDir(file string) string {
	return strings.ToLower(file[:strings.LastIndexByte(file, '\\')+1])
}

// winShells are the programs of Windows a command runs under; any other
// parent in the Windows folder (the desktop, the service manager) starts
// apps and is not one itself.
var winShells = map[string]bool{
	"cmd.exe": true, "powershell.exe": true, "conhost.exe": true, "openconsole.exe": true,
	"wscript.exe": true, "cscript.exe": true, "bash.exe": true, "wsl.exe": true,
}

func inWindows(dir string) bool {
	return len(dir) > 3 && dir[1:3] == `:\` && strings.HasPrefix(dir[3:], `windows\`)
}

// WindowsOwner is the program pid belongs to, itself when it is an app of
// its own, and whether that program was started as a service. Windows
// keeps only which process started which, so a process joins its parent
// when it is a part of it: a program from the same folder, the shared web
// view, or a console program. A program with windows of its own from
// elsewhere (a game a launcher starts) stays an app of its own.
func WindowsOwner(pid uint32, get func(uint32) (WinProcess, bool)) (owner WinProcess, service, ok bool) {
	owner, ok = get(pid)
	if !ok {
		return owner, false, false
	}
	for range 16 {
		parent, found := get(owner.Parent)
		// the parent may be gone and its id used again by a later process
		if !found || parent.PID == owner.PID || parent.Created.After(owner.Created) {
			break
		}
		if winBase(parent.Path) == "services.exe" {
			return owner, true, true
		}
		if !winJoins(owner, parent) {
			break
		}
		owner = parent
	}
	return owner, false, true
}

func winJoins(child, parent WinProcess) bool {
	if parent.Path == "" || child.Path == "" {
		return false
	}
	childDir, parentDir := winDir(child.Path), winDir(parent.Path)
	if inWindows(parentDir) && !winShells[winBase(parent.Path)] {
		return false
	}
	if child.Console || winBase(child.Path) == "msedgewebview2.exe" || strings.EqualFold(child.Path, parent.Path) {
		return true
	}
	return !inWindows(childDir) && WindowsAppRoot(child.Path) != "" &&
		(strings.HasPrefix(childDir, parentDir) || strings.HasPrefix(parentDir, childDir)) &&
		strings.EqualFold(WindowsAppRoot(child.Path), WindowsAppRoot(parent.Path))
}

// WindowsAppRoot is the folder the app of file is installed in, ending in
// a separator; "" when the folder says nothing (the Windows folder, a
// drive's root, Downloads and the like).
func WindowsAppRoot(file string) string {
	parts := strings.Split(file, `\`)
	dirs := parts[:len(parts)-1]
	lower := make([]string, len(dirs))
	for i, d := range dirs {
		lower[i] = strings.ToLower(d)
	}
	if len(dirs) < 2 || lower[1] == "windows" {
		return ""
	}
	upTo := func(n int) string { // the first n folders, when there are that many
		if n > len(dirs) {
			return ""
		}
		return strings.Join(dirs[:n], `\`) + `\`
	}
	for i, d := range lower {
		// a game library: each game is an app
		if d == "steamapps" && i+1 < len(lower) && lower[i+1] == "common" {
			return upTo(i + 3)
		}
	}
	switch lower[1] {
	case "program files", "program files (x86)":
		if len(lower) > 2 && (lower[2] == "windowsapps" || lower[2] == "common files") {
			return upTo(4)
		}
		return upTo(3)
	case "programdata", "windowsapps": // store apps kept on another drive
		return upTo(3)
	case "users":
		if len(lower) < 5 || lower[3] != "appdata" {
			break
		}
		if lower[4] == "local" && len(lower) > 5 {
			switch lower[5] {
			case "temp":
				return ""
			case "programs":
				return upTo(7)
			}
		}
		return upTo(6)
	}
	switch lower[len(lower)-1] {
	case "downloads", "desktop", "documents", "temp", "tmp":
		return ""
	}
	return upTo(len(dirs))
}
