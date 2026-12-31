package node

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/FrankoonG/hy2scale/core/proto"
)

// Node attributes (core/proto.Attrs): this node's are set by the
// application and served on StreamAttrs; a direct peer's are fetched by the
// application (AttrsOf) and recorded here (SetPeerAttrs), and travel on in
// the peer lists this node serves.

type attrStore struct {
	mu    sync.RWMutex
	local proto.Attrs
	peers sync.Map // peer name → proto.Attrs
	up    chan string // peers just connected (RunAttrs)
}

// SetAttr sets one of this node's attributes (nil removes it).
func (n *Node) SetAttr(key string, value json.RawMessage) {
	n.attrs.mu.Lock()
	defer n.attrs.mu.Unlock()
	if n.attrs.local == nil {
		n.attrs.local = proto.Attrs{}
	}
	if value == nil {
		delete(n.attrs.local, key)
		return
	}
	n.attrs.local[key] = value
}

// Attrs returns a copy of this node's attributes.
func (n *Node) Attrs() proto.Attrs {
	n.attrs.mu.RLock()
	defer n.attrs.mu.RUnlock()
	out := make(proto.Attrs, len(n.attrs.local))
	for k, v := range n.attrs.local {
		out[k] = v
	}
	return out
}

func (n *Node) attrsJSON() []byte {
	b, _ := json.Marshal(n.Attrs())
	return b
}

// SetPeerAttrs records a direct peer's attributes (nil clears them).
func (n *Node) SetPeerAttrs(peerName string, a proto.Attrs) {
	if a == nil {
		n.attrs.peers.Delete(peerName)
		return
	}
	n.attrs.peers.Store(peerName, a)
}

// PeerAttrs: a direct peer's attributes as last recorded.
func (n *Node) PeerAttrs(peerName string) proto.Attrs {
	if v, ok := n.attrs.peers.Load(peerName); ok {
		return v.(proto.Attrs)
	}
	return nil
}

// AttrsOf fetches a direct peer's attributes: StreamAttrs, or for a peer
// that only serves its egress, that as AttrEgress.
func (n *Node) AttrsOf(peerName string) (proto.Attrs, error) {
	n.mu.RLock()
	p, ok := n.peers[peerName]
	var capable, egress bool
	if ok {
		capable, egress = p.info.AttrsCapable, p.info.EgressCapable
	}
	n.mu.RUnlock()
	if capable {
		b, err := n.queryStream(peerName, proto.StreamAttrs, 64<<10)
		if err != nil {
			return nil, err
		}
		var a proto.Attrs
		if err := json.Unmarshal(b, &a); err != nil {
			return nil, err
		}
		return a, nil
	}
	if egress {
		b, err := n.queryStream(peerName, streamEgress, 4096)
		if err != nil || !json.Valid(b) {
			return nil, err
		}
		return proto.Attrs{proto.AttrEgress: json.RawMessage(b)}, nil
	}
	return nil, nil
}

// withAttrs fills a peer record's attributes (and the legacy egress field).
func (n *Node) withAttrs(name string, info *PeerInfo) {
	if a := n.PeerAttrs(name); a != nil {
		info.Attrs = a
		if e, ok := a[proto.AttrEgress]; ok {
			info.Egress = e
		}
	}
}

// RunAttrs keeps the direct peers' attributes current until ctx ends:
// fetched from every capable peer when it connects and every 30 s, forgotten
// once the peer is gone.
func (n *Node) RunAttrs(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	fetch := func(name string) bool {
		at, err := n.AttrsOf(name)
		if err == nil && at != nil {
			n.SetPeerAttrs(name, at)
		}
		return err == nil
	}
	for {
		live := map[string]bool{}
		for _, p := range append(n.Peers(), n.PeersAlt()...) {
			live[p.Name] = true
			if !p.AttrsCapable && !p.EgressCapable {
				continue
			}
			go fetch(p.Name)
		}
		n.attrs.peers.Range(func(k, _ any) bool {
			if !live[k.(string)] {
				n.attrs.peers.Delete(k)
			}
			return true
		})
	wait:
		for {
			select {
			case <-ctx.Done():
				return
			case name := <-n.attrs.up:
				// what it serves (DERP, its egress) is wanted now, not at the
				// next round
				go func() {
					for _, pause := range []time.Duration{0, 200 * time.Millisecond, time.Second, 3 * time.Second} {
						select {
						case <-ctx.Done():
							return
						case <-time.After(pause):
						}
						if fetch(name) {
							return
						}
					}
				}()
			case <-t.C:
				break wait
			}
		}
	}
}
