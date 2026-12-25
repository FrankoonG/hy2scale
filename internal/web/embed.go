package web

import "embed"

//go:embed all:static
var Static embed.FS

//go:embed portal/index.html
var PortalHTML []byte
