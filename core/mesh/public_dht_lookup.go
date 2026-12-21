package mesh

import (
	"context"
	"crypto/sha256"
	"errors"
	"net"
	"net/netip"
	"sort"
	"time"
)

const (
	dhtAlpha         = 4
	dhtReplicas      = 8
	dhtMaxQueries    = 64
	dhtMaxCandidates = 256
	dhtMaxRecords    = 1024
)

type dhtCandidate struct {
	id   [20]byte
	addr netip.AddrPort
	seed bool
}

type dhtResult struct {
	candidate dhtCandidate
	reply     dhtDict
}

func dhtNear(left, right dhtCandidate, target [20]byte) bool {
	if (left.id == [20]byte{}) != (right.id == [20]byte{}) {
		return left.id == [20]byte{}
	}
	for index, octet := range target {
		deltaLeft, deltaRight := left.id[index]^octet, right.id[index]^octet
		if deltaLeft != deltaRight {
			return deltaLeft < deltaRight
		}
	}
	return left.addr.Compare(right.addr) < 0
}

func (directory *DHTDirectory) seedCandidates() []dhtCandidate {
	now := directory.now()
	directory.mu.Lock()
	defer directory.mu.Unlock()
	candidates := make([]dhtCandidate, 0, len(directory.seeds)+len(directory.table))
	seeds := make(map[netip.AddrPort]bool, len(directory.seeds))
	for _, addr := range directory.seeds {
		seeds[addr] = true
		if node, known := directory.table[addr]; !known || now.Sub(node.Seen) >= dhtNodeLifetime {
			candidates = append(candidates, dhtCandidate{addr: addr, seed: true})
		}
	}
	for _, node := range directory.table {
		if now.Sub(node.Seen) < dhtNodeLifetime {
			candidates = append(candidates, dhtCandidate{id: node.ID, addr: node.Addr, seed: seeds[node.Addr]})
		}
	}
	return candidates
}

func (directory *DHTDirectory) walk(ctx context.Context, target [20]byte, method string) []dhtResult {
	candidates := directory.seedCandidates()
	seen := make(map[netip.AddrPort]bool, len(candidates))
	for _, candidate := range candidates {
		seen[candidate.addr] = true
	}
	var responses []dhtResult
	closest := func(left, right dhtCandidate) bool { return dhtNear(left, right, target) }
	for count := 0; count < dhtMaxQueries && len(candidates) != 0 && ctx.Err() == nil; {
		sort.Slice(candidates, func(left, right int) bool { return closest(candidates[left], candidates[right]) })
		if len(candidates) > dhtMaxCandidates {
			candidates = candidates[:dhtMaxCandidates]
		}
		width := min(dhtAlpha, len(candidates), dhtMaxQueries-count)
		if len(responses) >= dhtReplicas {
			threshold := responses[dhtReplicas-1].candidate
			for width > 0 && !closest(candidates[width-1], threshold) {
				width--
			}
		}
		if width == 0 {
			break
		}
		result := make(chan dhtResult, width)
		for _, candidate := range candidates[:width] {
			go func() {
				reply := directory.query(ctx, candidate.addr, method, dhtDict{"target": target[:]})
				if method == "get" && candidate.seed && len(reply.bytes("token")) == 0 && len(reply.bytes("nodes")) == 0 && reply["v"] == nil {
					if bootstrap := directory.query(ctx, candidate.addr, "find_node", dhtDict{"target": target[:]}); bootstrap != nil {
						reply = bootstrap
					}
				}
				if reply != nil {
					candidate.id = [20]byte(reply.bytes("id"))
				}
				result <- dhtResult{candidate: candidate, reply: reply}
			}()
		}
		count += width
		candidates = candidates[width:]
		for range width {
			response := <-result
			if response.reply == nil {
				continue
			}
			token := response.reply.bytes("token")
			if method != "get" || (len(token) > 0 && len(token) <= 64) || response.reply["v"] != nil {
				responses = append(responses, response)
			}
			nodes := response.reply.bytes("nodes")
			if len(nodes)%26 != 0 {
				continue
			}
			for len(nodes) >= 26 {
				id, addr := [20]byte(nodes[:20]), dhtCompactAddr(nodes[20:26])
				nodes = nodes[26:]
				if id != ([20]byte{}) && !seen[addr] && directory.usable(addr) {
					seen[addr] = true
					candidates = append(candidates, dhtCandidate{id: id, addr: addr})
				}
			}
		}
		sort.Slice(responses, func(left, right int) bool { return closest(responses[left].candidate, responses[right].candidate) })
	}
	return responses
}

func (directory *DHTDirectory) operation(ctx context.Context) (context.Context, func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	select {
	case <-directory.done:
		return nil, nil, net.ErrClosed
	default:
	}
	select {
	case directory.operations <- struct{}{}:
		bounded, cancel := context.WithTimeout(ctx, dhtOperationTimeout)
		return bounded, func() { cancel(); <-directory.operations }, nil
	default:
		return nil, nil, ErrDHTBusy
	}
}

// Refresh performs an explicit find_node walk to discover contacts and collect
// external address observations. It never announces or writes records.
func (directory *DHTDirectory) Refresh(ctx context.Context) error {
	ctx, done, err := directory.operation(ctx)
	if err != nil {
		return err
	}
	defer done()
	if len(directory.walk(ctx, directory.id, "find_node")) != 0 {
		return nil
	}
	return directory.operationError(ctx, ErrDHTUnavailable)
}

func (directory *DHTDirectory) operationError(ctx context.Context, fallback error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	select {
	case <-directory.done:
		return net.ErrClosed
	default:
		return fallback
	}
}

func (directory *DHTDirectory) get(ctx context.Context, locator DHTLocator, salt []byte, open func(DHTRecord) (DHTRecord, bool)) (DHTRecord, error) {
	ctx, done, err := directory.operation(ctx)
	if err != nil {
		return DHTRecord{}, err
	}
	defer done()
	target := dhtTarget(locator, salt)
	responses := directory.walk(ctx, target, "get")
	var best DHTRecord
	var digest [32]byte
	found, conflict := false, false
	for _, response := range responses {
		record, valid := dhtVerify(response.reply, locator, salt)
		if !valid || (found && record.Sequence < best.Sequence) {
			continue
		}
		if open != nil {
			record, valid = open(record)
			if !valid {
				continue
			}
		}
		recordDigest := sha256.Sum256(record.Value)
		if !found || record.Sequence > best.Sequence {
			best, digest, found, conflict = record, recordDigest, true, false
		} else if digest != recordDigest {
			conflict = true
		}
	}
	if err := ctx.Err(); err != nil {
		return DHTRecord{}, err
	}
	if !found {
		if len(responses) == 0 {
			return DHTRecord{}, directory.operationError(ctx, ErrDHTUnavailable)
		}
		return DHTRecord{}, directory.operationError(ctx, ErrDHTNotFound)
	}
	if conflict {
		return DHTRecord{}, ErrDHTStale
	}
	now := directory.now()
	directory.mu.Lock()
	defer directory.mu.Unlock()
	if last, known := directory.observed[target]; known && (last.sequence > best.Sequence || (last.sequence == best.Sequence && last.digest != digest)) {
		return DHTRecord{}, ErrDHTStale
	}
	if len(directory.observed) == dhtMaxRecords {
		for key, last := range directory.observed {
			if now.Sub(last.seen) > DHTRecordLifetime {
				delete(directory.observed, key)
			}
		}
		if _, known := directory.observed[target]; !known && len(directory.observed) == dhtMaxRecords {
			return DHTRecord{}, ErrDHTBusy
		}
	}
	directory.observed[target] = dhtObservation{sequence: best.Sequence, digest: digest, seen: now}
	return best, nil
}

// publish puts a record at most once per DHTRepublishInterval per target.
// early allows one more put within the interval, for a record that gained
// what makes it usable (a candidate list that learned its public mapping
// after the first put held interface addresses only).
func (directory *DHTDirectory) publish(ctx context.Context, locator DHTLocator, salt []byte, sequence int64, sealed, signature []byte, early bool) (int, error) {
	ctx, done, err := directory.operation(ctx)
	if err != nil {
		return 0, err
	}
	defer done()
	target := dhtTarget(locator, salt)
	now := directory.now()
	directory.mu.Lock()
	for key, sent := range directory.publishing {
		if !sent.IsZero() && now.Sub(sent) >= DHTRepublishInterval {
			delete(directory.publishing, key)
			delete(directory.early, key)
		}
	}
	previous, exists := directory.publishing[target]
	if exists && (!early || previous.IsZero() || directory.early[target]) {
		directory.mu.Unlock()
		return 0, ErrDHTPublishLimited
	}
	early = exists
	if !exists && len(directory.publishing) >= dhtMaxRecords {
		directory.mu.Unlock()
		return 0, ErrDHTBusy
	}
	directory.publishing[target] = time.Time{}
	directory.mu.Unlock()
	var attempted bool
	defer func() {
		directory.mu.Lock()
		defer directory.mu.Unlock()
		switch {
		case attempted:
			directory.publishing[target] = directory.now()
			if early {
				directory.early[target] = true
			}
		case early:
			directory.publishing[target] = previous
		default:
			delete(directory.publishing, target)
		}
	}()
	lookup, stop := context.WithTimeout(ctx, dhtOperationTimeout-dhtPutTimeout)
	responses := directory.walk(lookup, target, "get")
	stop()
	for _, response := range responses {
		if known, valid := dhtVerify(response.reply, locator, salt); valid {
			if known.Sequence > sequence {
				return 0, ErrDHTStale
			}
			if !early && sequence-known.Sequence < DHTRepublishInterval.Milliseconds() {
				return 0, ErrDHTPublishLimited
			}
		}
	}
	var targets []dhtResult
	for _, response := range responses {
		if token := response.reply.bytes("token"); len(token) > 0 && len(token) <= 64 {
			targets = append(targets, response)
			if len(targets) == dhtReplicas {
				break
			}
		}
	}
	if len(targets) == 0 || ctx.Err() != nil {
		return 0, directory.operationError(ctx, ErrDHTUnavailable)
	}
	result := make(chan bool, len(targets))
	attempted = true
	for _, replica := range targets {
		go func() {
			reply := directory.query(ctx, replica.candidate.addr, "put", dhtDict{
				"token": replica.reply.bytes("token"), "k": locator[:], "salt": salt,
				"seq": sequence, "v": sealed, "sig": signature,
			})
			result <- reply != nil
		}()
	}
	stored := 0
	for range targets {
		if <-result {
			stored++
		}
	}
	if stored == 0 {
		return 0, directory.operationError(ctx, errors.New("no DHT replica acknowledged the publication"))
	}
	return stored, nil
}
