package app

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/FrankoonG/hy2scale/core/nodepunch"
	"github.com/FrankoonG/hy2scale/core/proto"
	"github.com/FrankoonG/hy2scale/core/punch"
)

// Hole punching over public services (core/nodepunch), for when no node
// leads to the target. Target side: a user with node access is given a
// contact at sign-in (when its client asks) or in its access link; from
// then on this node waits for it on public relays, as long as the user may
// sign in. Initiator side: a node entry with punching that signs in as a
// user keeps the contact of its node and falls back to it.
//
// The state (<data>/punch-public.yaml) holds this node's seed: whoever has it
// can stand in for this node towards its users.
type punchPublic struct {
	a    *App
	path string
	// gate bounds the requests that come this way, apart from those the
	// mesh brings: neither can use up the other's
	gate  punch.Gate
	kick  chan struct{}
	ready chan struct{} // closed once started: users can sign in before

	mu   sync.Mutex
	file punchPublicFile
	host *nodepunch.Host // nil until the member networks run (they own the relay connections)
	left map[string]bool // users with a contact there is no place for, by ID
	// retry: route → its next public attempt; attempts back off by themselves,
	// slower than the route's own
	retry map[string]publicRetry
}

type punchPublicFile struct {
	Seed string `yaml:"seed,omitempty"` // 32 bytes, hex
	// Issued: the users given a contact, by ID.
	Issued map[string]issuedContact `yaml:"issued,omitempty"`
	// Contacts: those this node got, by node entry (its address).
	Contacts map[string]proto.PunchContact `yaml:"contacts,omitempty"`
}

func (f *punchPublicFile) seeded() bool {
	b, err := hex.DecodeString(f.Seed)
	return err == nil && len(b) == 32
}

type issuedContact struct {
	Check string `yaml:"check"` // of the secret given: a new password voids it
	Seen  int64  `yaml:"seen"`  // unix seconds: given or asked for last
}

type publicRetry struct {
	at   time.Time
	wait time.Duration
}

const (
	publicRetryMin = 30 * time.Second
	publicRetryMax = 10 * time.Minute
	contactWait    = 6 * time.Second // (a client waits 10 s for the whole answer)
	contactRefresh = 6 * time.Hour   // a contact kept is asked for again on a connection this old
)

func newPunchPublic(a *App) *punchPublic {
	p := &punchPublic{a: a, kick: make(chan struct{}, 1), ready: make(chan struct{}), retry: make(map[string]publicRetry),
		// one request of a user at once, 3 in a row, then one in 20 s; as
		// many slots as users waited for, so that nobody can fill them
		gate: punch.Gate{Active: nodepunch.MaxUsers, PerSource: 1, PerKey: 1, Burst: 3, Every: 20 * time.Second}}
	if a.dataDir != "" {
		p.path = filepath.Join(a.dataDir, "punch-public.yaml")
		if b, err := os.ReadFile(p.path); err == nil {
			if err := yaml.Unmarshal(b, &p.file); err != nil {
				log.Printf("[punch] %s: %v", p.path, err)
				p.file = punchPublicFile{}
			}
			if !p.file.seeded() {
				log.Printf("[punch] %s holds no seed: a new one is made, contacts and access links given before are void", p.path)
			}
		} else if !os.IsNotExist(err) {
			log.Printf("[punch] %v", err)
		}
	}
	return p
}

func (p *punchPublic) saveLocked() {
	if p.path == "" {
		return
	}
	b, err := yaml.Marshal(p.file)
	if err == nil {
		tmp := p.path + ".tmp"
		if err = writeSynced(tmp, b); err == nil {
			err = os.Rename(tmp, p.path)
		}
	}
	if err != nil {
		log.Printf("[punch] %s: %v", p.path, err)
	}
}

// writeSynced writes a private file that is on the disk when it returns: one
// left empty by a power cut would lose the seed.
func writeSynced(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	return errors.Join(err, f.Sync(), f.Close())
}

// seedLocked: this node's seed, made when first needed.
func (p *punchPublic) seedLocked() (seed [32]byte) {
	if p.file.seeded() {
		hex.Decode(seed[:], []byte(p.file.Seed))
		return seed
	}
	rand.Read(seed[:])
	p.file.Seed = hex.EncodeToString(seed[:])
	p.file.Issued = nil // given under another seed: void
	p.saveLocked()
	return seed
}

func contactCheck(secret [32]byte) string {
	sum := sha256.Sum256(secret[:])
	return hex.EncodeToString(sum[:8])
}

// start serves the target side until ctx ends.
func (p *punchPublic) start(ctx context.Context) {
	p.mu.Lock()
	p.host = nodepunch.NewHost(nodepunch.HostConfig{Manager: p.a.mesh.mgr, Seed: p.seedLocked(), Answer: p.answer, Logf: log.Printf})
	p.mu.Unlock()
	close(p.ready)
	go func() {
		ticker := time.NewTicker(10 * time.Second) // expiry, limits, the settings
		defer ticker.Stop()
		for {
			p.reconcile()
			select {
			case <-ctx.Done():
				p.host.Close()
				return
			case <-ticker.C:
			case <-p.kick:
			}
		}
	}()
}

func (p *punchPublic) poke() {
	select {
	case p.kick <- struct{}{}:
	default:
	}
}

// punchContactUser: u may be given a contact and be waited for.
func (a *App) punchContactUser(u *UserConfig) bool {
	return u.Enabled && u.Kind() == KindAccess && u.Serves("hy2") && u.Password != "" && !userExpired(u) && !u.OverLimit()
}

// reconcile waits for the users given a contact that is still good, those
// seen last first.
func (p *punchPublic) reconcile() {
	cfg := p.a.store.Get()
	p.mu.Lock()
	defer p.mu.Unlock()
	type waiting struct {
		user nodepunch.User
		seen int64
	}
	var list []waiting
	known := make(map[string]bool)
	dropped := false
	for i := range cfg.Users {
		u := &cfg.Users[i]
		issued, ok := p.file.Issued[u.ID]
		if !ok || u.ID == "" {
			continue
		}
		user := nodepunch.User{ID: u.ID, Password: u.Password}
		if contactCheck(p.host.Secret(user)) != issued.Check {
			continue
		}
		known[u.ID] = true
		if p.a.punchContactUser(u) {
			list = append(list, waiting{user, issued.Seen})
		}
	}
	for id := range p.file.Issued {
		if !known[id] { // removed, or signs in with another password
			delete(p.file.Issued, id)
			dropped = true
		}
	}
	if dropped {
		p.saveLocked()
	}
	if !cfg.AcceptPunch || p.a.serverCertHash() == "" {
		list = nil
	}
	slices.SortStableFunc(list, func(a, b waiting) int { return cmp.Compare(b.seen, a.seen) })
	users := make([]nodepunch.User, len(list))
	for i := range list {
		users[i] = list[i].user
	}
	left := make(map[string]bool)
	for _, user := range users[len(users)-p.host.SetUsers(users):] {
		left[user.ID] = true
	}
	if len(left) != len(p.left) && len(left) > 0 {
		log.Printf("[punch] public services: %d users have a contact, the %d seen last can use it", len(users), nodepunch.MaxUsers)
	}
	p.left = left
}

// UserPunchLeftOut: user id has a contact, but more users than this node
// waits for at once were seen later.
func (a *App) UserPunchLeftOut(id string) bool {
	a.punchPub.mu.Lock()
	defer a.punchPub.mu.Unlock()
	return a.punchPub.left[id]
}

// give is user id's contact, noted as given (nil: it may have none now, or
// this node takes no punches over public services).
func (p *punchPublic) give(id string) *proto.PunchContact {
	cfg := p.a.store.Get()
	i := slices.IndexFunc(cfg.Users, func(u UserConfig) bool { return u.ID == id && id != "" })
	if i < 0 || !cfg.AcceptPunch || !p.a.punchContactUser(&cfg.Users[i]) {
		return nil
	}
	// a node that starts takes sign-ins before it knows its contacts: told
	// "none", a client would throw away the one it has
	select {
	case <-p.ready:
	case <-time.After(contactWait):
	}
	cert, user := p.a.serverCertHash(), nodepunch.User{ID: id, Password: cfg.Users[i].Password}
	p.mu.Lock()
	defer p.mu.Unlock()
	if cert == "" {
		return nil
	}
	if p.host == nil { // a slow start: the contact given before still holds
		if p.file.seeded() {
			if contact := nodepunch.ContactOf(p.seedLocked(), user, cert); p.file.Issued[id].Check == contactCheck([32]byte(contact.Secret)) {
				return &contact
			}
		}
		return nil
	}
	if !p.a.mesh.mgr.PublicUsable() {
		return nil
	}
	contact := p.host.Contact(user, cert)
	now, issued := time.Now().Unix(), p.file.Issued[id]
	if check := contactCheck([32]byte(contact.Secret)); issued.Check != check || now-issued.Seen > int64(time.Hour/time.Second) {
		if p.file.Issued == nil {
			p.file.Issued = make(map[string]issuedContact)
		}
		p.file.Issued[id] = issuedContact{Check: check, Seen: now}
		p.saveLocked()
		p.poke()
	}
	return &contact
}

// PunchContact is core/server's ContactGiver: the contact of a user signed
// in here.
func (g accessGrants) PunchContact(authID string) *proto.PunchContact {
	g.a.usersMu.RLock()
	u := g.a.userIndex[strings.TrimPrefix(authID, "user:")]
	id := ""
	if u != nil {
		id = u.ID
	}
	g.a.usersMu.RUnlock()
	return g.a.punchPub.give(id)
}

// UserPunchContact: the contact put in user id's access link.
func (a *App) UserPunchContact(id string) *proto.PunchContact { return a.punchPub.give(id) }

// serverCertHash: the SHA-256 (hex) of the hy2 server's certificate ("":
// no server).
func (a *App) serverCertHash() string {
	c := a.serverCert.Load()
	if c == nil || len(c.Certificate) == 0 {
		return ""
	}
	sum := sha256.Sum256(c.Certificate[0])
	return hex.EncodeToString(sum[:])
}

// answer serves a request of user id: whose it is comes from the room it
// came by, never from the request.
func (p *punchPublic) answer(ctx context.Context, id string, req punch.Msg) punch.Reply {
	m, cfg := p.a.punch, p.a.store.Get()
	i := slices.IndexFunc(cfg.Users, func(u UserConfig) bool { return u.ID == id })
	refused := func(why string) punch.Reply { return punch.Reply{Reason: punch.ErrRefused.Error(), Why: why} }
	if i < 0 || !cfg.AcceptPunch || !p.a.punchContactUser(&cfg.Users[i]) {
		return refused("accept_off")
	}
	u := cfg.Users[i]
	bind, err := punchBindFor(cfg.PunchBind)
	if err != nil {
		return refused("bind")
	}
	cert := p.a.serverCertHash()
	if cert == "" {
		return refused("server")
	}
	if u.DenyInternal {
		// it could have this node send to addresses of its LAN otherwise,
		// by claiming to be behind the same router
		req.Cands = slices.DeleteFunc(slices.Clone(req.Cands), func(c punch.Cand) bool {
			a, err := netip.ParseAddrPort(c.Addr)
			return err != nil || punch.PrivateAddr(a.Addr())
		})
	}
	req.From = "@user:" + u.Username // no node is named so
	gatherer := m.gatherer(bind, nil, 5*time.Second)
	gatherer.Call = nil
	gatherer.Mappings = p.a.mesh.mgr.PublicMappings()
	key := "public:" + id
	target := &punch.Target{Gatherer: gatherer, Ctx: ctx, Creds: true, Birthday: punch.Birthday{Disable: true},
		Gate: &p.gate, Source: key, Key: key, CertSHA256: cert, Serve: m.serveSockets(cert, id)}
	return target.Answer(req)
}

// ---------------------------------------------------------------- initiator

// keep records the contact the node of entry addr gave (nil: none any
// more).
func (p *punchPublic) keep(addr string, contact *proto.PunchContact) {
	p.mu.Lock()
	defer p.mu.Unlock()
	old, had := p.file.Contacts[addr]
	switch {
	case !contact.Usable():
		if !had {
			return
		}
		delete(p.file.Contacts, addr)
	case had && slices.Equal(old.Key, contact.Key) && slices.Equal(old.Secret, contact.Secret) &&
		old.Cert == contact.Cert && slices.Equal(old.Relays, contact.Relays):
		return
	default:
		if p.file.Contacts == nil {
			p.file.Contacts = make(map[string]proto.PunchContact)
		}
		p.file.Contacts[addr] = *contact
	}
	entries := p.a.store.Get().Clients
	for known := range p.file.Contacts {
		if !slices.ContainsFunc(entries, func(cl ClientEntry) bool { return cl.Addr == known }) {
			delete(p.file.Contacts, known)
		}
	}
	p.saveLocked()
}

var errNoContact = errors.New("no contact")

// punch asks the node of cl over public services for route addr.
func (p *punchPublic) punch(ctx context.Context, cl ClientEntry, addr string, in *punch.Initiator, family string) (*punch.Result, error) {
	p.mu.Lock()
	contact, ok := p.file.Contacts[cl.Addr]
	retry := p.retry[addr]
	var seed [32]byte
	if ok {
		seed = p.seedLocked()
	}
	p.mu.Unlock()
	if !ok || p.a.mesh == nil || cl.Password == "" || !p.a.mesh.mgr.PublicUsable() {
		return nil, errNoContact
	}
	if time.Now().Before(retry.at) {
		return nil, errPunchBackoff
	}
	asker := *in
	asker.Call = nodepunch.Caller(p.a.mesh.mgr, contact, seed)
	asker.Reflectors = nil
	asker.Mappings = p.a.mesh.mgr.PublicMappings()
	asker.Name = "" // the node does not believe it
	res, err := asker.Punch(ctx, punch.Request{Target: cl.Name, Signal: [][]string{{cl.Name}}, Family: family,
		Window: cl.Advanced.window(), RequireCreds: true}) // (dialTarget refuses an answer without a certificate)
	p.mu.Lock()
	defer p.mu.Unlock()
	if err != nil {
		retry.wait = min(max(2*retry.wait, publicRetryMin), publicRetryMax)
		retry.at = time.Now().Add(retry.wait)
		p.retry[addr] = retry
		// (the code comes first: the UI translates it)
		switch {
		case errors.Is(err, nodepunch.ErrNoAnswer):
			return nil, fmt.Errorf("public_no_answer: %w", err)
		case errors.Is(err, nodepunch.ErrNoRelay):
			return nil, fmt.Errorf("public_no_relay: %w", err)
		}
		return nil, fmt.Errorf("%w: over public services", err)
	}
	delete(p.retry, addr)
	return res, nil
}

// forgive lets every route ask over public services at once (this node's
// network changed).
func (p *punchPublic) forgive() {
	p.mu.Lock()
	clear(p.retry)
	p.mu.Unlock()
}
