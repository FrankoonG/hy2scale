package app

import "sync"

// serviceErrors: why the servers that are on did not start, by the key the
// panel uses for each (hy2, socks5, http, ss, trojan, l2tp, ikev2, wg, openvpn).
type serviceErrors struct {
	mu  sync.Mutex
	err map[string]string
}

// noteService records how the last start of a server went.
func (a *App) noteService(key string, err error) {
	a.svcErrors.mu.Lock()
	defer a.svcErrors.mu.Unlock()
	if err == nil {
		delete(a.svcErrors.err, key)
		return
	}
	if a.svcErrors.err == nil {
		a.svcErrors.err = map[string]string{}
	}
	a.svcErrors.err[key] = err.Error()
}

// ServiceErrors: the servers that are on and did not start, with the reason.
func (a *App) ServiceErrors() map[string]string {
	cfg := a.store.Get()
	on := map[string]bool{
		"hy2":     cfg.Server != nil && cfg.Server.Listen != "",
		"ss":      cfg.SS != nil && cfg.SS.Enabled,
		"trojan":  cfg.Trojan != nil && cfg.Trojan.Enabled,
		"l2tp":    cfg.L2TP != nil && cfg.L2TP.Enabled,
		"ikev2":   cfg.IKEv2 != nil && cfg.IKEv2.Enabled,
		"wg":      cfg.WireGuard != nil && cfg.WireGuard.Enabled,
		"openvpn": cfg.OpenVPN != nil && cfg.OpenVPN.Enabled,
	}
	for _, pc := range cfg.Proxies {
		on[pc.Protocol] = on[pc.Protocol] || pc.Enabled
	}
	a.svcErrors.mu.Lock()
	defer a.svcErrors.mu.Unlock()
	out := map[string]string{}
	for key, err := range a.svcErrors.err {
		if on[key] {
			out[key] = err
		}
	}
	return out
}
