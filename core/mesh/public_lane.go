package mesh

import (
	"context"
	"errors"
	"slices"
	"sync"
)

// Lane carries only small rendezvous control frames on rotating topics.
//
// A device keeps one connection per relay (LaneConn) and carries every topic
// of every network on it. Lanes that implement LaneConnector (NostrLane: one
// WebSocket with one subscription for all topics) connect natively; a lane
// that only implements Open is adapted, one session per topic (MQTTLane shares
// its single broker connection across those sessions).
//
// A topic name (LaneTopic.Name, the topics of LaneConn) is secret material
// of the network's members: a lane must never put it on the wire, in a
// topic, tag, path or log a relay or an observer can see. It carries only a
// one-way derivation of it (MQTTLane: a hash of it as the topic path;
// NostrLane: the public key derived from its hash). Members' client keys
// are marked with it (an HMAC under the name), which is worth nothing once
// the name is known.
type Lane interface {
	Open(context.Context, LaneTopic) (LaneSession, error)
}

// LaneTopic names one topic (secret: see Lane). Kind is no longer used on the wire (every
// Nostr event has the same kind); it is kept for source compatibility.
type LaneTopic struct {
	Name string
	Kind int
}

type LaneSession interface {
	Send(context.Context, []byte) error
	Recv(context.Context) ([]byte, error)
	Close() error
}

// LaneConnector is a lane that carries many topics on one connection.
type LaneConnector interface {
	Connect(context.Context) (LaneConn, error)
}

// LaneConn is one live relay connection carrying many topics.
type LaneConn interface {
	// Watch replaces the set of topics received on this connection.
	Watch(ctx context.Context, topics []string) error
	Publish(ctx context.Context, topic string, data []byte) error
	// Recv returns the next message of a watched topic.
	Recv(ctx context.Context) (LaneMessage, error)
	Close() error
}

type LaneMessage struct {
	Topic string
	Data  []byte
	// From names the sender's key on the lane when the lane can address a
	// reply to it (LaneReplier); empty otherwise.
	From string
	// Binding names the lane key that authored the frame when the lane binds
	// frames to their author (LaneSealer); empty otherwise.
	Binding string
}

// LaneRetainedTopics is a connection told which of the topics it watches
// belong only to retained lobbies (old epochs). Their names are known to
// every device that was a member then, a removed one too, so work a new
// correspondent costs there (Nostr: an ECDH) comes from a budget of their
// own, not from the current members'.
type LaneRetainedTopics interface {
	SetRetained(topics map[string]bool)
}

// LaneSealer is a connection whose frames are bound to the lane key that
// authors them (Nostr: the event's author): seal is given that key's
// binding, as receivers find it in LaneMessage.Binding, and the room seals
// the frame for it, so a frame published again under another key, or on
// another lane, does not open. to is as in LaneReplier.PublishTo.
type LaneSealer interface {
	PublishSealed(ctx context.Context, topic, to string, seal func(binding string) ([]byte, error)) error
}

// LaneReplier is a connection that can send a frame to one correspondent
// (Nostr: as the topic key's reply to the client key a frame came from)
// instead of to the whole topic. NoteCorrespondent is called once the room
// has authenticated a frame from that key; only such keys are replied to.
type LaneReplier interface {
	PublishTo(ctx context.Context, topic, to string, data []byte) error
	NoteCorrespondent(topic, from string)
}

// ConnectLane opens one connection on lane, natively when it can.
func ConnectLane(ctx context.Context, lane Lane) (LaneConn, error) {
	if connector, ok := lane.(LaneConnector); ok {
		return connector.Connect(ctx)
	}
	if lane == nil {
		return nil, errors.New("no lane")
	}
	conn := &topicConn{lane: lane, sessions: make(map[string]*topicConnSession), inbox: make(chan LaneMessage, 256), done: make(chan struct{})}
	return conn, nil
}

// topicConn adapts a per-topic lane: one session per watched topic.
type topicConn struct {
	lane     Lane
	mu       sync.Mutex
	sessions map[string]*topicConnSession
	inbox    chan LaneMessage
	done     chan struct{}
	once     sync.Once
	err      error
}

type topicConnSession struct {
	session LaneSession
	stop    context.CancelFunc
}

func (conn *topicConn) fail(err error) {
	conn.once.Do(func() {
		conn.err = err
		close(conn.done)
	})
}

func (conn *topicConn) failure() error {
	select {
	case <-conn.done:
		return conn.err
	default:
		return nil
	}
}

func (conn *topicConn) Watch(ctx context.Context, topics []string) error {
	if err := conn.failure(); err != nil {
		return err
	}
	conn.mu.Lock()
	defer conn.mu.Unlock()
	for name, item := range conn.sessions {
		if !slices.Contains(topics, name) {
			item.stop()
			_ = item.session.Close()
			delete(conn.sessions, name)
		}
	}
	// topics come most important first; one the lane will not open (a
	// broker's session limit, a rejected subscription) is left out, and the
	// connection fails only when it carries none
	var failure error
	for _, name := range topics {
		if conn.sessions[name] != nil {
			continue
		}
		session, err := conn.lane.Open(ctx, LaneTopic{Name: name})
		if err != nil {
			failure = err
			continue
		}
		readCtx, stop := context.WithCancel(context.Background())
		conn.sessions[name] = &topicConnSession{session: session, stop: stop}
		go conn.read(readCtx, name, session)
	}
	if failure != nil && len(conn.sessions) == 0 {
		return failure
	}
	return nil
}

func (conn *topicConn) read(ctx context.Context, name string, session LaneSession) {
	for {
		data, err := session.Recv(ctx)
		if err != nil {
			if ctx.Err() == nil {
				conn.fail(err)
			}
			return
		}
		select {
		case conn.inbox <- LaneMessage{Topic: name, Data: data}:
		case <-ctx.Done():
			return
		case <-conn.done:
			return
		default: // a full queue drops, as a relay would
		}
	}
}

func (conn *topicConn) Publish(ctx context.Context, topic string, data []byte) error {
	if err := conn.failure(); err != nil {
		return err
	}
	conn.mu.Lock()
	item := conn.sessions[topic]
	conn.mu.Unlock()
	if item == nil {
		return ErrRoomClosed
	}
	return item.session.Send(ctx, data)
}

func (conn *topicConn) Recv(ctx context.Context) (LaneMessage, error) {
	select {
	case message := <-conn.inbox:
		return message, nil
	case <-conn.done:
		return LaneMessage{}, conn.err
	case <-ctx.Done():
		return LaneMessage{}, ctx.Err()
	}
}

func (conn *topicConn) Close() error {
	conn.fail(ErrRoomClosed)
	conn.mu.Lock()
	defer conn.mu.Unlock()
	var err error
	for name, item := range conn.sessions {
		item.stop()
		err = errors.Join(err, item.session.Close())
		delete(conn.sessions, name)
	}
	return err
}

// LaneTaker is implemented by lane connections that learn whether their relay
// takes what is published.
type LaneTaker interface {
	Taking() bool
}
