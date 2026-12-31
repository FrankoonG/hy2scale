package engine

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"time"

	"github.com/FrankoonG/hy2scale/core/node"
	"github.com/FrankoonG/hy2scale/core/nodepunch"
	"github.com/FrankoonG/hy2scale/core/proto"
	"github.com/FrankoonG/hy2scale/core/punch"
	hyclient "github.com/apernet/hysteria/core/v2/client"
	hyerrors "github.com/apernet/hysteria/core/v2/errors"
)

// A gateway gives a user who may use it a contact (proto.PunchContact).
// When none of its addresses answers and no node leads to it, it is met
// over public services with that, and a path to it is punched.

const (
	contactRefresh = 6 * time.Hour // a connection this old asks again
	// between two tries over public services: a gateway takes three in a
	// row, then one every 20 s
	publicRetryMin = 30 * time.Second
	publicRetryMax = 10 * time.Minute
)

// errPublicSkipped: nothing was asked over public services.
var errPublicSkipped = errors.New("not asked over public services")

// publicPunch is a join loop's state of this way to its gateway.
type publicPunch struct {
	contact *proto.PunchContact // as the gateway gave it last (learned)
	learned bool
	at      time.Time // not before
	wait    time.Duration
	err     error // what the last try failed with
}

func sameContact(a, b *proto.PunchContact) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.V == b.V && slices.Equal(a.Key, b.Key) && slices.Equal(a.Secret, b.Secret) &&
		a.Cert == b.Cert && slices.Equal(a.Relays, b.Relays)
}

// contactLocked: gs's gateway's usable contact, or nil. Called with e.mu
// held.
func (e *Engine) contactLocked(gs *gatewayState) *proto.PunchContact {
	contact := gs.public.contact
	if !gs.public.learned {
		for _, g := range e.cfg.Load().Gateways {
			if g.Name == gs.cfg.Name {
				contact = g.Contact
			}
		}
	}
	if !contact.Usable() {
		return nil
	}
	return contact
}

// GatewayContacts lists the gateways whose contact is another than the
// configuration has (nil: they give none any more), for the caller to save
// (KeepContacts).
func (e *Engine) GatewayContacts() map[string]*proto.PunchContact {
	e.mu.Lock()
	defer e.mu.Unlock()
	var changed map[string]*proto.PunchContact
	for _, g := range e.cfg.Load().Gateways {
		gs := e.gateways[g.Name]
		if gs == nil || !gs.public.learned || sameContact(gs.public.contact, g.Contact) {
			continue
		}
		if changed == nil {
			changed = map[string]*proto.PunchContact{}
		}
		changed[g.Name] = gs.public.contact
	}
	return changed
}

// KeepContacts takes cfg, which differs from the configuration in use in
// the gateways' contacts and the punch seed only: nothing is loaded again.
func (e *Engine) KeepContacts(cfg *Config) { e.cfg.Store(cfg) }

// learnContact notes what gs's gateway gave.
func (e *Engine) learnContact(gs *gatewayState, contact *proto.PunchContact) {
	if !contact.Usable() {
		contact = nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if contact == nil && len(gs.cfg.Addrs) == 0 && gs.cfg.Punch == nil {
		return // the only way there: an entry without any is not valid
	}
	gs.public.contact, gs.public.learned = contact, true
}

// followContact asks the gateway at the end of client for its contact, now
// and again while the connection lasts. It is no part of the login, which
// would wait for it.
func (e *Engine) followContact(ctx context.Context, gs *gatewayState, client hyclient.Client) {
	for {
		if manager := e.members.Load(); manager != nil && manager.PublicUsable() {
			hctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			reply, err := node.AccessHello(hctx, client, proto.Hello{Name: e.node.Name(), NodeID: e.node.NodeID(),
				Instance: e.node.InstanceID(), Version: node.NodeVersion, Contact: true})
			cancel()
			if ctx.Err() != nil {
				return
			}
			if err == nil {
				e.learnContact(gs, reply.Contact)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(contactRefresh):
		}
	}
}

// joinPublic meets the gateway over public services and joins it over a
// punched path (errPublicSkipped: there is no contact, public services are
// off, or the last try was a moment ago).
func (e *Engine) joinPublic(ctx context.Context, gs *gatewayState, tlsCfg hyclient.TLSConfig) (string, error) {
	manager := e.members.Load()
	seed, err := hex.DecodeString(e.Config().PunchSeed)
	e.mu.Lock()
	contact, last, gateway := e.contactLocked(gs), gs.public, gs.cfg
	e.mu.Unlock()
	if contact == nil || err != nil || len(seed) != 32 || manager == nil || !manager.PublicUsable() {
		return "", errPublicSkipped
	}
	if time.Now().Before(last.at) {
		return "", last.err
	}
	options := gateway.Punch
	if options == nil {
		options = &PunchConfig{}
	}
	gatherer := e.punchGatherer(ctx, options)
	gatherer.Call = nodepunch.Caller(manager, *contact, [32]byte(seed))
	gatherer.Mappings = manager.PublicMappings()
	// no name: the gateway knows the user by the contact. No birthday
	// method: the gateway does not take part in one here.
	initiator := punch.Initiator{Gatherer: gatherer, Birthday: punch.Birthday{Disable: true}, Shapes: true}
	result, err := initiator.Punch(ctx, punch.Request{Target: gateway.Name, Signal: [][]string{{gateway.Name}},
		Family: options.Family, RequireCreds: true})
	if err != nil && ctx.Err() != nil {
		return "", ctx.Err()
	}
	e.mu.Lock()
	if err != nil {
		wait := min(max(2*gs.public.wait, publicRetryMin), publicRetryMax)
		gs.public.at, gs.public.wait, gs.public.err = time.Now().Add(wait), wait, err
	} else {
		gs.publicSoon()
	}
	e.mu.Unlock()
	if err != nil {
		return "", err
	}
	return e.loginPunched(ctx, gs, tlsCfg, result, true)
}

// publicSoon lets gs ask over public services at once. Called with e.mu
// held.
func (gs *gatewayState) publicSoon() {
	gs.public.at, gs.public.wait, gs.public.err = time.Time{}, 0, nil
}

// signInRefused: the server at an address answered and refused the
// password; it would over any other way.
func signInRefused(err error) bool {
	var auth hyerrors.AuthError
	return errors.As(err, &auth)
}
