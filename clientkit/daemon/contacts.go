package daemon

import (
	"crypto/rand"
	"encoding/hex"
	"log"
	"slices"
	"time"

	"github.com/FrankoonG/hy2scale/clientkit/engine"
)

// The gateways' contacts (engine.Gateway.Contact) and the seed used with
// them are kept in the configuration file and go out of the control API
// nowhere: a gateway's status says that it has one. A client may hand one
// in with a gateway (an access link has it).

// withoutContacts is f as the control API shows it.
func withoutContacts(f File) File {
	f.PunchSeed = ""
	f.Gateways = slices.Clone(f.Gateways)
	for i := range f.Gateways {
		f.Gateways[i].Contact = nil
	}
	return f
}

// takeContacts completes f, handed in by a client, with what old has and
// the client does not know. A gateway keeps its contact under another name
// too, but not with another password: the contact goes with it.
func takeContacts(f, old *File) {
	f.PunchSeed = old.PunchSeed
	for i := range f.Gateways {
		g := &f.Gateways[i]
		if g.Contact != nil {
			if !g.Contact.Usable() {
				g.Contact = nil
			}
			continue
		}
		at := slices.IndexFunc(old.Gateways, func(o engine.Gateway) bool { return o.Name == g.Name })
		if at < 0 {
			at = slices.IndexFunc(old.Gateways, func(o engine.Gateway) bool {
				return o.Password == g.Password && o.Contact != nil &&
					!slices.ContainsFunc(f.Gateways, func(n engine.Gateway) bool { return n.Name == o.Name })
			})
		}
		if at >= 0 && old.Gateways[at].Password == g.Password {
			g.Contact = old.Gateways[at].Contact
		}
	}
	seedContacts(f)
}

// seedContacts makes the seed once a gateway has a contact.
func seedContacts(f *File) {
	if f.PunchSeed != "" || !slices.ContainsFunc(f.Gateways, func(g engine.Gateway) bool { return g.Contact != nil }) {
		return
	}
	var seed [32]byte
	rand.Read(seed[:])
	f.PunchSeed = hex.EncodeToString(seed[:])
}

// keepContacts saves the contacts the gateways gave.
func (k *Control) keepContacts() {
	if len(k.c.Engine().GatewayContacts()) == 0 || time.Now().Before(k.contactsRetry) {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	changed := k.c.Engine().GatewayContacts() // of the configuration held now
	if len(changed) == 0 {
		return
	}
	next := *k.file
	next.Gateways = slices.Clone(next.Gateways)
	for i := range next.Gateways {
		if contact, ok := changed[next.Gateways[i].Name]; ok {
			next.Gateways[i].Contact = contact
		}
	}
	seedContacts(&next)
	if err := saveFile(k.path, &next); err != nil {
		k.contactsRetry = time.Now().Add(time.Minute)
		log.Printf("[config] keeping the gateways' contacts: %v", err)
		return
	}
	k.file = &next
	k.c.Engine().KeepContacts(&next.Config)
}
