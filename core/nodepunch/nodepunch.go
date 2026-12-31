// Package nodepunch carries hole-punch signalling (core/punch) between a
// node and its users' clients over public services, for when no node leads
// from one to the other.
//
// The node gives each user who may use it a contact (proto.PunchContact):
// its public key and a secret of that user's. Both derive topics on public
// relays from the secret (mesh.SignalRoom) and meet there. A client opens a
// session (mesh.Session: X25519 with ML-KEM-768, the secret as pre-shared
// key, each side signing with its own key), checks that the other side is
// the node of the contact before it says anything, and sends one request;
// the node answers it once. Relays see two parties exchange a few messages,
// not who they are.
//
// The secret opens no door: the punched connection still signs in with the
// user's password, over QUIC, to a listener taking that user only.
package nodepunch

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/FrankoonG/hy2scale/core/mesh"
	"github.com/FrankoonG/hy2scale/core/proto"
	"github.com/FrankoonG/hy2scale/core/punch"
)

// Contact is what a client needs to reach a node this way.
type Contact = proto.PunchContact

const domain = "hy2scale/nodepunch/v1/"

func derive(key []byte, label string, parts ...[]byte) [32]byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(domain + label))
	for _, part := range parts {
		mac.Write(binary.BigEndian.AppendUint32(nil, uint32(len(part))))
		mac.Write(part)
	}
	return [32]byte(mac.Sum(nil))
}

// nodeIdentity: the key a node signs with, from its seed.
func nodeIdentity(seed [32]byte) ed25519.PrivateKey {
	key := derive(seed[:], "node-identity")
	defer clear(key[:])
	return ed25519.NewKeyFromSeed(key[:])
}

// clientIdentity: the key a client signs with towards one node: another for
// every node, so that nodes comparing notes do not find it is the same
// client.
func clientIdentity(seed [32]byte, node []byte) ed25519.PrivateKey {
	key := derive(seed[:], "client-identity", node)
	defer clear(key[:])
	return ed25519.NewKeyFromSeed(key[:])
}

// userSecret: a user's secret at a node: another with every password.
func userSecret(seed [32]byte, id, password string) [32]byte {
	master := derive(seed[:], "user-secrets")
	defer clear(master[:])
	return derive(master[:], "user", []byte(id), []byte(password))
}

// groupKey ranks the relays of a node's rooms, for the node and its users
// alike.
func groupKey(node []byte) [32]byte { return derive(node, "relays") }

// nodeTag: the node's address in a user's room; the first message goes there
// without the node having to call out first.
func nodeTag(secret []byte) mesh.Tag {
	tag := derive(secret, "node-tag")
	return mesh.Tag(tag[:len(mesh.Tag{})])
}

// endpoint is one side's session endpoint in a user's room.
func endpoint(secret, node []byte, local mesh.Tag, identity ed25519.PrivateKey) (*mesh.SessionEndpoint, error) {
	return mesh.NewSessionEndpoint(mesh.SessionConfig{Room: mesh.RoomID(derive(node, "session-room")),
		PSK: derive(secret, "session"), Local: local, Identity: identity})
}

// request is what a client says in its session, answer what the node does.
type request struct {
	At  int64     `json:"at"` // unix seconds
	Msg punch.Msg `json:"msg"`
}

type answer struct {
	Reply punch.Reply `json:"reply"`
}

// requestAge: a request older than this (or as far ahead) is dropped.
const requestAge = time.Minute

var errTooLarge = errors.New("nodepunch: the message does not fit")

// fit encodes a message carrying candidates in the size a session record
// may have: predicted addresses are left out first, then this side's local
// ones, those listed last before others; mapped ones go last.
func fit(cands []punch.Cand, encode func([]punch.Cand) any) ([]byte, error) {
	cands = slices.Clone(cands)
	for {
		body, err := json.Marshal(encode(cands))
		if err != nil {
			return nil, err
		}
		if len(body) <= mesh.SignalBodyLimit {
			return body, nil
		}
		if len(cands) == 0 {
			return nil, errTooLarge
		}
		drop := len(cands) - 1
		for _, kind := range []string{punch.KindPredict, punch.KindHost} {
			if i := lastOf(cands, kind); i >= 0 {
				drop = i
				break
			}
		}
		cands = slices.Delete(cands, drop, drop+1)
	}
}

func lastOf(cands []punch.Cand, kind string) int {
	for i := len(cands) - 1; i >= 0; i-- {
		if cands[i].Kind == kind {
			return i
		}
	}
	return -1
}