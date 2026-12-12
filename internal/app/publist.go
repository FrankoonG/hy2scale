package app

import (
	"context"
	"os"
	"path/filepath"

	"github.com/FrankoonG/hy2scale/core/publist"
)

// The public-services list (core/publist): GitHub addresses for lists and
// releases, and the rendezvous services for member networks. The last
// accepted list and its signature are kept in <data>/public-services.txt(.sig).

func (a *App) startPublicList(ctx context.Context, apply func(*publist.List), active func() bool) {
	path := ""
	if a.dataDir != "" {
		path = filepath.Join(a.dataDir, publist.FileName)
	}
	u := &publist.Updater{
		UserAgent: "hy2scale/" + AppVersion,
		Apply:     apply,
		Active:    active,
		Load: func() ([]byte, []byte, error) {
			if path == "" {
				return nil, nil, nil
			}
			text, err := os.ReadFile(path)
			if err != nil {
				return nil, nil, nil
			}
			sig, err := os.ReadFile(path + ".sig")
			return text, sig, err
		},
		Save: func(text, sig []byte) error {
			if path == "" {
				return nil
			}
			if err := writeFileAtomic(path+".sig", sig); err != nil {
				return err
			}
			return writeFileAtomic(path, text)
		},
	}
	u.Restore()
	a.publist = u
	go u.Run(ctx)
}

// PublicList keeps the public-services list (nil before Run).
func (a *App) PublicList() *publist.Updater { return a.publist }

func writeFileAtomic(path string, b []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
