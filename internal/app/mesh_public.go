package app

import (
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"gopkg.in/yaml.v3"

	"github.com/FrankoonG/hy2scale/core/mesh"
	"github.com/FrankoonG/hy2scale/core/nostrcrypto"
	"github.com/FrankoonG/hy2scale/core/publist"
)

// Public rendezvous: public services (DHT, Nostr relays, MQTT brokers, STUN)
// that let members meet when they share no hy2scale node. The node uses the
// same catalog as the desktop client; its settings live in
// <data>/mesh/public.yaml. The services themselves come from the signed
// public-services list (core/publist), kept in <data>/public-services.txt.

// ErrMeshPublicUnavailable: the saved public settings could not be loaded.
var ErrMeshPublicUnavailable = errors.New("public rendezvous configuration unavailable")

type meshPublicFile struct {
	Catalog mesh.PublicCatalogConfig `yaml:"catalog,omitempty"`
	Routing []mesh.DHTNode           `yaml:"routing,omitempty"`
}

type meshPublic struct {
	path        string
	mu          sync.Mutex
	file        meshPublicFile
	catalog     *mesh.PublicCatalog
	unavailable bool
}

func newMeshPublic(dataDir string) *meshPublic {
	p := &meshPublic{}
	if dataDir != "" {
		p.path = filepath.Join(dataDir, "mesh", "public.yaml")
	}
	if b, err := os.ReadFile(p.path); err == nil {
		if err := yaml.Unmarshal(b, &p.file); err != nil {
			log.Printf("[mesh] %s: %v", p.path, err)
			p.file = meshPublicFile{}
		}
	}
	options := mesh.PublicCatalogOptions{Dev: meshPermissionMode == "dev", Save: p.saveCatalog}
	var err error
	if p.catalog, err = mesh.NewPublicCatalog(p.file.Catalog, options); err != nil {
		log.Printf("[mesh] public rendezvous disabled: %v", err)
		p.unavailable = true
		options.Save = func(mesh.PublicCatalogConfig) error { return ErrMeshPublicUnavailable }
		p.catalog, _ = mesh.NewPublicCatalog(mesh.PublicCatalogConfig{NeverPublic: true}, options)
	}
	return p
}

// Catalog is the public-service catalog; nil error unless it failed to load.
func (p *meshPublic) Catalog() (*mesh.PublicCatalog, error) {
	if p.unavailable {
		return p.catalog, ErrMeshPublicUnavailable
	}
	return p.catalog, nil
}

func (p *meshPublic) writeLocked(next meshPublicFile) error {
	if p.path != "" {
		if err := os.MkdirAll(filepath.Dir(p.path), 0o700); err != nil {
			return err
		}
		b, err := yaml.Marshal(next)
		if err != nil {
			return err
		}
		tmp := p.path + ".tmp"
		if err := os.WriteFile(tmp, b, 0o600); err != nil {
			return err
		}
		if err := os.Rename(tmp, p.path); err != nil {
			return err
		}
	}
	p.file = next
	return nil
}

func (p *meshPublic) saveCatalog(c mesh.PublicCatalogConfig) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	next := p.file
	next.Catalog = c
	return p.writeLocked(next)
}

func (p *meshPublic) dhtOptions() mesh.DHTOptions {
	return mesh.DHTOptions{
		LoadRoutingTable: func() ([]mesh.DHTNode, error) {
			p.mu.Lock()
			defer p.mu.Unlock()
			return slices.Clone(p.file.Routing), nil
		},
		SaveRoutingTable: p.saveRouting,
	}
}

// saveRouting keeps the freshest 256 DHT contacts seen in the last day.
func (p *meshPublic) saveRouting(observed []mesh.DHTNode) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	cutoff := time.Now().Add(-24 * time.Hour)
	contacts := make(map[netip.AddrPort]mesh.DHTNode)
	for _, nodes := range [][]mesh.DHTNode{p.file.Routing, observed} {
		for _, n := range nodes {
			if n.Seen.After(cutoff) && n.Seen.After(contacts[n.Addr].Seen) {
				contacts[n.Addr] = n
			}
		}
	}
	table := make([]mesh.DHTNode, 0, len(contacts))
	for _, c := range contacts {
		table = append(table, c)
	}
	slices.SortFunc(table, func(a, b mesh.DHTNode) int {
		if c := b.Seen.Compare(a.Seen); c != 0 {
			return c
		}
		return a.Addr.Compare(b.Addr)
	})
	table = table[:min(256, len(table))]
	if slices.EqualFunc(table, p.file.Routing, func(a, b mesh.DHTNode) bool {
		return a.ID == b.ID && a.Addr == b.Addr && a.Seen.Equal(b.Seen)
	}) {
		return nil
	}
	next := p.file
	next.Routing = table
	return p.writeLocked(next)
}

// MeshList converts the public-services list for the catalog.
func MeshList(l *publist.List) mesh.PublicList {
	var out mesh.PublicList
	if l == nil {
		return out
	}
	out.DHTRouters = slices.Clone(l.DHT)
	out.DenyHosts = slices.Clone(l.Deny)
	add := func(kind mesh.PublicKind, entries []publist.Entry) {
		for _, e := range entries {
			out.Entries = append(out.Entries, mesh.PublicListEntry{Kind: kind, Address: e.Address, NeedsPermission: e.NeedsPermission})
		}
	}
	add(mesh.PublicNostr, l.Nostr)
	add(mesh.PublicMQTT, l.MQTT)
	add(mesh.PublicSTUN, l.STUN)
	return out
}

// newMeshPublicLane builds a live lane for an MQTT broker or a Nostr relay.
func newMeshPublicLane(endpoint mesh.PublicEndpoint) (mesh.Lane, error) {
	switch endpoint.Kind {
	case mesh.PublicMQTT:
		return mesh.NewMQTTLane(endpoint.Address)
	case mesh.PublicNostr:
		return mesh.NewNostrLane(endpoint.Address, mesh.NostrLaneOptions{
			NewSigner: newNostrSigner, Verify: verifyNostrSignature, FetchRelayLimits: true, Crypto: nostrcrypto.Crypto{},
		})
	default:
		return nil, fmt.Errorf("unsupported public rendezvous lane kind %q", endpoint.Kind)
	}
}

type bip340Signer struct{ key *btcec.PrivateKey }

func newNostrSigner() (mesh.NostrSigner, error) {
	key, err := btcec.NewPrivateKey()
	if err != nil {
		return nil, err
	}
	return bip340Signer{key: key}, nil
}

func (s bip340Signer) PublicKey() [32]byte {
	return [32]byte(schnorr.SerializePubKey(s.key.PubKey()))
}

func (s bip340Signer) Sign(id [32]byte) ([64]byte, error) {
	var aux [32]byte
	rand.Read(aux[:])
	sig, err := schnorr.Sign(s.key, id[:], schnorr.CustomNonce(aux))
	if err != nil {
		return [64]byte{}, err
	}
	return [64]byte(sig.Serialize()), nil
}

func verifyNostrSignature(pubkey, id [32]byte, signature [64]byte) bool {
	key, err := schnorr.ParsePubKey(pubkey[:])
	if err != nil {
		return false
	}
	parsed, err := schnorr.ParseSignature(signature[:])
	return err == nil && parsed.Verify(id[:], key)
}
