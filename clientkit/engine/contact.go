package engine

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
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

const contactRefresh = 6 * time.Hour // a connection this old asks again

// errPublicSkipped: nothing was asked over public services.
var errPublicSkipped = errors.New("not asked over public services")

// publicPunch is a join loop's state of this way to its gateway.
type publicPunch struct {
	contact *proto.PunchContact // as the gateway gave it last (learned)
	learned bool
	retry   nodepunch.Retry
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

// MetOnly reports whether every one of paths leads through a gateway that is
// not connected and can be met over public services only: its entry has
// neither an address nor a node to punch by. Nothing else brings it back.
func (e *Engine) MetOnly(paths []string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(paths) != 0 && !slices.ContainsFunc(paths, func(path string) bool {
		root, _, _ := strings.Cut(path, "/")
		for _, gs := range e.gateways {
			if gs.cfg.Name == root || gs.st.Actual == root {
				return gs.st.Connected || len(gs.cfg.Addrs) != 0 || gs.cfg.Punch != nil || e.contactLocked(gs) == nil
			}
		}
		return true
	})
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
	var reached time.Time
	if manager != nil {
		reached = manager.PublicReached()
	}
	e.mu.Lock()
	gs.public.retry.Reached(reached)
	contact, last, gateway := e.contactLocked(gs), gs.public, gs.cfg
	e.mu.Unlock()
	if contact == nil || err != nil || len(seed) != 32 || manager == nil || !manager.PublicUsable() {
		return "", errPublicSkipped
	}
	if !last.retry.Due(time.Now()) {
		return "", last.err
	}
	options := gateway.Punch
	if options == nil {
		options = &PunchConfig{}
	}
	gatherer := e.punchGatherer(ctx, options)
	call, done := nodepunch.Begin(manager, *contact, [32]byte(seed))
	gatherer.Call = call
	gatherer.Mappings = manager.PublicMappings()
	// no name: the gateway knows the user by the contact. No birthday
	// method: the gateway does not take part in one here.
	initiator := punch.Initiator{Gatherer: gatherer, Birthday: punch.Birthday{Disable: true}, Shapes: true}
	result, err := initiator.Punch(ctx, punch.Request{Target: gateway.Name, Signal: [][]string{{gateway.Name}},
		Family: options.Family, RequireCreds: true})
	done()
	if err != nil && ctx.Err() != nil {
		return "", ctx.Err()
	}
	e.mu.Lock()
	if err != nil {
		gs.public.retry.Failed(err, time.Now())
		gs.public.err = err
	} else {
		gs.publicSoon()
	}
	e.mu.Unlock()
	if err != nil {
		return "", err
	}
	return e.loginPunched(ctx, gs, tlsCfg, result, true)
}

// relayBack is closed once a public relay is reached again, after a try to
// meet gs's gateway that reached none (nil: it would change nothing). Who is
// woken by it calls relayUsed: one return of the relays is one try.
func (e *Engine) relayBack(gs *gatewayState) <-chan struct{} {
	manager := e.members.Load()
	if manager == nil {
		return nil
	}
	e.mu.Lock()
	retry := gs.public.retry // (only this loop changes it, or a wake follows)
	e.mu.Unlock()
	if !retry.Unmet() {
		return nil
	}
	next := manager.AwaitPublic() // before the time: a return in between is seen
	if retry.Reached(manager.PublicReached()) {
		now := make(chan struct{})
		close(now)
		return now
	}
	return next
}

// relayUsed notes that relayBack brought the next try of gs forward,
// whatever way that goes.
func (e *Engine) relayUsed(gs *gatewayState) {
	e.mu.Lock()
	defer e.mu.Unlock()
	gs.public.retry.Reached(time.Now())
}

// publicSoon lets gs ask over public services at once. Called with e.mu
// held.
func (gs *gatewayState) publicSoon() {
	gs.public.retry, gs.public.err = nodepunch.Retry{}, nil
}

// signInRefused: the server at an address answered and refused the
// password; it would over any other way.
func signInRefused(err error) bool {
	var auth hyerrors.AuthError
	return errors.As(err, &auth)
}
