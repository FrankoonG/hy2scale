package platform

import (
	"bytes"
	"encoding/binary"
	"errors"
	"image/png"
)

// AppIconSize is the icon side AppIconer implementations aim for: the
// smallest available image at least this large, or the largest one.
const AppIconSize = 64

// AppIconer is an optional platform capability: the icon of a program,
// identified by the executable path a ProcessFinder reported. It returns
// PNG data, or nil and no error when the program has no icon of its own.
type AppIconer interface {
	AppIcon(path string) ([]byte, error)
}

// ErrNoICNSImage: the icns data holds no PNG image.
var ErrNoICNSImage = errors.New("icns: no PNG image")

var pngMagic = []byte("\x89PNG\r\n\x1a\n")

// PNGFromICNS returns the PNG image of an Apple icon container (.icns)
// whose side is the smallest at least minSide, or the largest image when
// none is that large. Only entries stored as PNG count (ic07 and later
// types); legacy RLE bitmaps and JPEG 2000 entries are skipped.
func PNGFromICNS(data []byte, minSide int) ([]byte, error) {
	if len(data) < 8 || string(data[:4]) != "icns" {
		return nil, errors.New("icns: bad magic")
	}
	total := int(binary.BigEndian.Uint32(data[4:8]))
	if total > len(data) || total < 8 {
		total = len(data)
	}
	var best []byte
	bestSide := 0
	for off := 8; off+8 <= total; {
		size := int(binary.BigEndian.Uint32(data[off+4 : off+8]))
		if size < 8 || off+size > total {
			break
		}
		body := data[off+8 : off+size]
		off += size
		if !bytes.HasPrefix(body, pngMagic) {
			continue
		}
		cfg, err := png.DecodeConfig(bytes.NewReader(body))
		if err != nil {
			continue
		}
		side := min(cfg.Width, cfg.Height)
		switch {
		case best == nil,
			side >= minSide && (bestSide < minSide || side < bestSide),
			bestSide < minSide && side > bestSide:
			best, bestSide = body, side
		}
	}
	if best == nil {
		return nil, ErrNoICNSImage
	}
	return best, nil
}
