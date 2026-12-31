package daemon

import (
	"bytes"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime/debug"
	"time"
)

const (
	crashFile     = "crash.txt"          // what this run writes if it crashes
	crashLastFile = "crash-previous.txt" // the last crash, kept until another
	crashLogLines = 40                   // of it, repeated in the log
)

// KeepCrash has the runtime write a crash of this process to a file in dir:
// a Windows service has no standard error, and the log in memory ends with
// the process. The previous run's crash, if there was one, goes to the log
// and stays in dir.
func KeepCrash(dir string) error {
	path, last := filepath.Join(dir, crashFile), filepath.Join(dir, crashLastFile)
	if info, err := os.Stat(path); err == nil && info.Size() != 0 {
		logCrash(path, info.ModTime())
		if err := os.Rename(path, last); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close() // the runtime keeps its own handle
	return debug.SetCrashOutput(f, debug.CrashOptions{})
}

func logCrash(path string, at time.Time) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	text, _ := io.ReadAll(io.LimitReader(f, 32<<10))
	log.Printf("the previous run crashed at %s:", at.Format("2006/01/02 15:04:05"))
	for i, line := range bytes.Split(bytes.TrimSpace(text), []byte{'\n'}) {
		if i == crashLogLines {
			break
		}
		if line = bytes.TrimRight(line, "\r"); len(line) != 0 {
			log.Printf("[crash] %s", line)
		}
	}
}
