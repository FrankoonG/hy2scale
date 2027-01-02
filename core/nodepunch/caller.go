package nodepunch

import (
	"context"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"time"

	"github.com/FrankoonG/hy2scale/core/mesh"
	"github.com/FrankoonG/hy2scale/core/punch"
)

// Errors of a Caller; none says the node answered.
var (
	ErrOff      = errors.New("public services are off")
	ErrNoRelay  = errors.New("no public relay reached")
	ErrNoAnswer = errors.New("no answer over public services")
)

const (
	callTimeout = 25 * time.Second // at most, whatever the caller allows
	// the next relay is tried when one brought no answer for this long: the
	// node listens for a few seconds from its first answer on, so one that a
	// relay drops must come by another within them (the node knows the
	// request again and punches once). Up to half as long again, by chance.
	callNext   = 800 * time.Millisecond
	callSlow   = 7 * time.Second // the same relay is tried again after this long
	callAgain  = 5 * time.Second // a request without an answer is said again in its session
	callStarts = 6               // sessions begun for one request (the node takes 6 in a row)
	// without an answer for this long, and up to as long again by chance,
	// the other relays are tried as well, one after the other
	callWide = 3 * time.Second
	callMore = 300 * time.Millisecond // until the next, and up to twice as long again
)

// Caller signals the node of contact over public services: the Call of a
// punch.Gatherer whose request names one path, the node itself. It takes no
// part in reflecting (Gatherer.Mappings: mesh.Manager.PublicMappings, no
// Reflectors), and ends no call with io.EOF, which would read as an old
// target. seed is this client's own, random and kept.
//
// Set Request.RequireCreds, and check Result.CertSHA256 against the
// certificate before a password is sent.
func Caller(manager *mesh.Manager, contact Contact, seed [32]byte) punch.Caller {
	return func(ctx context.Context, path []string, msg punch.Msg, timeout time.Duration) (punch.Reply, error) {
		call, done := Begin(manager, contact, seed)
		defer done()
		return call(ctx, path, msg, timeout)
	}
}

// Begin is Caller with the relays connected to from now on, until done: what
// the request needs (the candidates) is gathered meanwhile.
func Begin(manager *mesh.Manager, contact Contact, seed [32]byte) (ask punch.Caller, done func()) {
	var group *mesh.SignalGroup
	var room *mesh.SignalRoom
	done = func() {}
	if contact.Usable() && manager.PublicUsable() {
		group = manager.OpenSignalGroup(groupKey(contact.Key), contact.Relays)
		room = group.Open([32]byte(contact.Secret), mesh.Tag{}, false)
		done = group.Close
	}
	return func(ctx context.Context, _ []string, msg punch.Msg, timeout time.Duration) (punch.Reply, error) {
		if msg.Op != "punch" {
			return punch.Reply{}, errors.New("nodepunch: not a punch")
		}
		if !contact.Usable() {
			return punch.Reply{}, errors.New("nodepunch: no usable contact")
		}
		if group == nil || !manager.PublicUsable() {
			return punch.Reply{}, ErrOff
		}
		ctx, cancel := context.WithTimeout(ctx, min(timeout, callTimeout))
		defer cancel()
		local, err := endpoint(contact.Secret, contact.Key, room.Tag(), clientIdentity(seed, contact.Key))
		if err != nil {
			return punch.Reply{}, err
		}
		call := &call{group: group, room: room, endpoint: local, contact: contact, msg: msg, node: nodeTag(contact.Secret),
			pending: make(map[[32]byte]*callSession), open: make(map[[32]byte]*callSession), tried: make(map[string]int)}
		return call.run(ctx)
	}, done
}

type call struct {
	group    *mesh.SignalGroup
	room     *mesh.SignalRoom
	endpoint *mesh.SessionEndpoint
	contact  Contact
	msg      punch.Msg
	node     mesh.Tag

	pending map[[32]byte]*callSession // begun, by the first message's id
	open    map[[32]byte]*callSession // the node of the contact answered, by session id
	tried   map[string]int            // sessions begun, by relay
	starts  int
	last    time.Time     // the last was begun
	wait    time.Duration // until the next
}

type callSession struct {
	relay   string
	begun   *mesh.SessionInitiator
	session *mesh.Session
	asked   time.Time // the request was last said
}

func (c *call) run(ctx context.Context) (punch.Reply, error) {
	frames := make(chan mesh.SignalFrame)
	go func() {
		defer close(frames)
		for {
			frame, err := c.room.Receive(ctx)
			if err != nil {
				return
			}
			select {
			case frames <- frame:
			case <-ctx.Done():
				return
			}
		}
	}()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	widen := time.NewTimer(callWide + rand.N(callWide))
	defer widen.Stop()
	for {
		relays, changed := c.room.Relays()
		c.advance(ctx, relays, time.Now())
		select {
		case <-ctx.Done():
			if c.starts == 0 {
				return punch.Reply{}, ErrNoRelay
			}
			return punch.Reply{}, ErrNoAnswer
		case <-ticker.C:
		case <-changed:
		case <-widen.C:
			c.group.Widen()
			widen.Reset(callMore + rand.N(2*callMore))
		case frame, ok := <-frames:
			if !ok {
				frames = nil // ctx is done
				continue
			}
			if reply, ok := c.take(ctx, frame); ok {
				return reply, nil
			}
		}
	}
}

// advance begins a session on a relay not tried yet when it is time (else on
// the one tried least), and says the request again where nothing came back.
func (c *call) advance(ctx context.Context, relays []string, now time.Time) {
	for _, session := range c.open {
		if now.Sub(session.asked) >= callAgain {
			c.ask(ctx, session, now)
		}
	}
	if len(relays) == 0 || c.starts >= callStarts || c.starts != 0 && now.Sub(c.last) < c.wait {
		return
	}
	// any of those tried least: none is always the first, so one that fails
	// in silence spoils a part of the calls only, and those for a second
	relay := ""
	for _, i := range rand.Perm(len(relays)) {
		if relay == "" || c.tried[relays[i]] < c.tried[relay] {
			relay = relays[i]
		}
	}
	if c.tried[relay] != 0 && now.Sub(c.last) < callSlow {
		return // the same relay again: only after a while
	}
	c.tried[relay]++
	c.starts++
	c.last, c.wait = now, callNext+rand.N(callNext/2)
	begun, body, err := c.endpoint.Start(c.node)
	if err != nil {
		return
	}
	c.pending[begun.ID()] = &callSession{relay: relay, begun: begun}
	c.send(ctx, relay, body)
}

// send says bodies on relay, in their order, without waiting for it: a slow
// one must not hold up what the others bring.
func (c *call) send(ctx context.Context, relay string, bodies ...[]byte) {
	go func() {
		for _, body := range bodies {
			if c.room.Send(ctx, relay, c.node, body) != nil {
				return
			}
		}
	}()
}

// ask says the request in session, after what goes before it.
func (c *call) ask(ctx context.Context, session *callSession, now time.Time, before ...[]byte) {
	session.asked = now
	body, err := fit(c.msg.Cands, func(cands []punch.Cand) any {
		msg := c.msg
		msg.Cands = cands
		return request{At: now.Unix(), Msg: msg}
	})
	if err != nil {
		return
	}
	if sealed, err := session.session.Seal(body); err == nil {
		c.send(ctx, session.relay, append(before, sealed)...)
	}
}

// take handles a frame; ok when it is the node's answer.
func (c *call) take(ctx context.Context, frame mesh.SignalFrame) (punch.Reply, bool) {
	id, ok := mesh.SessionFrameID(frame.Body)
	if !ok || frame.Sender != c.node {
		return punch.Reply{}, false
	}
	switch mesh.SessionFrameType(frame.Body) {
	case mesh.SessionB2:
		waiting := c.pending[id]
		if waiting == nil || waiting.relay != frame.Relay {
			return punch.Reply{}, false
		}
		session, third, err := waiting.begun.Finish(frame.Sender, frame.Body)
		if err != nil {
			return punch.Reply{}, false
		}
		delete(c.pending, id)
		// another holder of the contact may answer as well: nothing goes to
		// it, not even the third message
		if peer, ok := mesh.ParseDevice(session.Peer()); !ok || string(peer) != string(c.contact.Key) {
			return punch.Reply{}, false
		}
		waiting.session = session
		c.open[session.ID()] = waiting
		c.ask(ctx, waiting, time.Now(), third)
	case mesh.SessionB5:
		open := c.open[id]
		if open == nil || open.relay != frame.Relay {
			return punch.Reply{}, false
		}
		body, err := open.session.Open(frame.Sender, frame.Body)
		if err != nil {
			return punch.Reply{}, false
		}
		var told answer
		if json.Unmarshal(body, &told) != nil {
			return punch.Reply{}, false
		}
		return told.Reply, true
	}
	return punch.Reply{}, false
}
