package app

import (
	"strconv"

	"github.com/FrankoonG/hy2scale/core/proto"
)

// ApplyPunchAttr publishes that this node's punch target honours
// creds_only (proto.AttrPunchCreds).
func (a *App) ApplyPunchAttr() {
	a.node.SetAttr(proto.AttrPunchCreds, []byte("true"))
}

// ApplyDERP publishes the DERP setting (core/node SetDERP). Reflection
// needs the hy2 server, whose port the attribute names.
func (a *App) ApplyDERP() {
	cfg := a.store.Get()
	if !cfg.DERP {
		a.node.SetDERP(nil)
		return
	}
	d := &proto.DERPInfo{V: 1}
	if cfg.Server != nil && cfg.Server.Listen != "" {
		if p, err := strconv.Atoi(serverPort(cfg.Server.Listen)); err == nil {
			d.Reflect, d.Port = true, p
		}
	}
	a.node.SetDERP(d)
}
