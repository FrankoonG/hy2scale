package mesh

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"math/rand/v2"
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
	dhtMaxUnanswered = 24 // a walk asks no more nodes than this while none has answered
	dhtMaxRecords    = 1024
	// A node that has not answered for dhtPatience, and up to dhtPatienceSpread
	// more, no longer holds one of the dhtAlpha places of a walk; its answer
	// still counts when it comes. Once dhtReplicas nodes have answered, a
	// closer one is waited for no longer than dhtLatePatience.
	dhtPatience       = 400 * time.Millisecond
	dhtPatienceSpread = 300 * time.Millisecond
	dhtLatePatience   = 1200 * time.Millisecond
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

// walk asks the nodes closest to target, and those they name, until the
// dhtReplicas closest that answer are known, and returns the answers, closest
// first; those that came in time when ctx ends. From many networks most nodes
// never answer, so the walk must not wait for each of them.
func (directory *DHTDirectory) walk(ctx context.Context, target [20]byte, method string) []dhtResult {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	type question struct {
		candidate dhtCandidate
		at        time.Time
		patience  time.Duration
	}
	candidates := directory.seedCandidates()
	seen := make(map[netip.AddrPort]bool, len(candidates))
	for _, candidate := range candidates {
		seen[candidate.addr] = true
	}
	var responses []dhtResult
	closest := func(left, right dhtCandidate) bool { return dhtNear(left, right, target) }
	// useful: its answer would be among the closest dhtReplicas
	useful := func(candidate dhtCandidate) bool {
		return len(responses) < dhtReplicas || closest(candidate, responses[dhtReplicas-1].candidate)
	}
	answers := make(chan dhtResult, dhtMaxQueries)
	waiting := make(map[netip.AddrPort]question, dhtMaxQueries)
	timer := time.NewTimer(dhtPatience)
	defer timer.Stop()
	count, answered := 0, false
	// more: another candidate is worth asking
	more := func() bool {
		return count < dhtMaxQueries && (answered || count < dhtMaxUnanswered) && len(candidates) != 0 && useful(candidates[0])
	}
	for ctx.Err() == nil {
		sort.Slice(candidates, func(left, right int) bool { return closest(candidates[left], candidates[right]) })
		if len(candidates) > dhtMaxCandidates {
			candidates = candidates[:dhtMaxCandidates]
		}
		now := time.Now()
		held := 0
		for _, asked := range waiting {
			if now.Sub(asked.at) < asked.patience {
				held++
			}
		}
		for ; held < dhtAlpha && more(); held++ {
			candidate := candidates[0]
			candidates = candidates[1:]
			waiting[candidate.addr] = question{candidate, now, dhtPatience + rand.N(dhtPatienceSpread)}
			count++
			go func() { answers <- dhtResult{candidate, directory.ask(ctx, candidate, method, target)} }()
		}
		wait := time.Duration(-1)
		for _, asked := range waiting {
			left := asked.patience - now.Sub(asked.at)
			if left <= 0 && useful(asked.candidate) {
				left = dhtLatePatience - now.Sub(asked.at)
				if len(responses) < dhtReplicas {
					left = dhtPutTimeout // until its query ends
				}
			}
			if left > 0 && (useful(asked.candidate) || more()) {
				if wait < 0 || left < wait {
					wait = left
				}
			}
		}
		if wait < 0 {
			break
		}
		timer.Reset(wait)
		select {
		case <-ctx.Done():
		case <-timer.C:
		case response := <-answers:
			delete(waiting, response.candidate.addr)
			if response.reply == nil {
				continue
			}
			answered = true
			response.candidate.id = [20]byte(response.reply.bytes("id"))
			token := response.reply.bytes("token")
			if method != "get" || (len(token) > 0 && len(token) <= 64) || response.reply["v"] != nil {
				responses = append(responses, response)
				sort.Slice(responses, func(left, right int) bool { return closest(responses[left].candidate, responses[right].candidate) })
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
	}
	return responses
}

// ask is one question of a walk. A seed may be a router that knows no "get":
// it is asked for its contacts then.
func (directory *DHTDirectory) ask(ctx context.Context, candidate dhtCandidate, method string, target [20]byte) dhtDict {
	reply := directory.query(ctx, candidate.addr, method, dhtDict{"target": target[:]})
	if method == "get" && candidate.seed && len(reply.bytes("token")) == 0 && len(reply.bytes("nodes")) == 0 && reply["v"] == nil {
		if bootstrap := directory.query(ctx, candidate.addr, "find_node", dhtDict{"target": target[:]}); bootstrap != nil {
			return bootstrap
		}
	}
	return reply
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
	if len(directory.walk(ctx, *directory.id.Load(), "find_node")) != 0 {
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
	// a verified record counts although the time ran out before the walk ended
	if err := ctx.Err(); err != nil && (!found || !errors.Is(err, context.DeadlineExceeded)) {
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

// dhtChangeInterval: a changed value is put again this soon after the last
// put, twice as long after each further change, up to DHTRepublishInterval.
const dhtChangeInterval = 10 * time.Second

func dhtChangeWait(changes int) time.Duration {
	return min(dhtChangeInterval<<min(changes, 16), DHTRepublishInterval)
}

// publish puts a record at most once per DHTRepublishInterval per target
// while its content stays the same; a changed one soon (dhtChangeInterval):
// peers must not read the addresses of a socket or a network this device has
// left. A record found in the DHT counts as well, so a restarted device
// repeats nothing and replaces what is no longer true.
func (directory *DHTDirectory) publish(ctx context.Context, locator DHTLocator, salt []byte, sequence int64, sealed, signature []byte, content dhtContent) (int, error) {
	ctx, done, err := directory.operation(ctx)
	if err != nil {
		return 0, err
	}
	defer done()
	target := dhtTarget(locator, salt)
	now := directory.now()
	directory.mu.Lock()
	for key, sent := range directory.publishing {
		if !sent.busy && now.Sub(sent.at) >= DHTRepublishInterval {
			delete(directory.publishing, key)
		}
	}
	previous, exists := directory.publishing[target]
	if exists {
		wait := DHTRepublishInterval
		if !content.same(previous.value, content.value) {
			wait = dhtChangeWait(previous.changes)
		}
		if previous.busy || now.Sub(previous.at) < wait {
			directory.mu.Unlock()
			return 0, ErrDHTPublishLimited
		}
	} else if len(directory.publishing) >= dhtMaxRecords {
		directory.mu.Unlock()
		return 0, ErrDHTBusy
	}
	directory.publishing[target] = dhtPublication{busy: true}
	directory.mu.Unlock()
	next, keep := previous, exists // what stays noted when nothing is put
	defer func() {
		directory.mu.Lock()
		defer directory.mu.Unlock()
		if keep {
			directory.publishing[target] = next
		} else {
			delete(directory.publishing, target)
		}
	}()
	// the lookup leaves a third of the caller's time to the puts
	limit := dhtOperationTimeout - dhtPutTimeout
	if deadline, ok := ctx.Deadline(); ok {
		limit = min(limit, time.Until(deadline)*2/3)
	}
	lookup, stop := context.WithTimeout(ctx, limit)
	responses := directory.walk(lookup, target, "get")
	stop()
	for _, response := range responses {
		if known, valid := dhtVerify(response.reply, locator, salt); valid {
			if known.Sequence > sequence {
				return 0, ErrDHTStale
			}
			age := time.Duration(sequence-known.Sequence) * time.Millisecond
			if exists || age >= DHTRepublishInterval {
				continue
			}
			plain, ours := content.read(known)
			if ours && content.same(plain, content.value) {
				next, keep = dhtPublication{at: now.Add(-age), value: plain}, true
				return 0, ErrDHTPublishLimited
			}
			if !ours && age < dhtChangeInterval { // our own from before a restart is replaced at once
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
	next, keep = dhtPublication{at: directory.now(), value: bytes.Clone(content.value)}, true
	if exists {
		next.changes = previous.changes + 1
	}
	for _, replica := range targets {
		go func() {
			reply := directory.query(ctx, replica.candidate.addr, "put", dhtDict{
				"token": replica.reply.bytes("token"), "k": locator[:], "salt": salt,
				"seq": sequence, "v": sealed, "sig": signature,
			})
			result <- reply != nil
		}()
	}
	// once a replica has acknowledged, the others get dhtQueryTimeout more
	stored := 0
	var enough <-chan time.Time
	for answered := 0; answered < len(targets); answered++ {
		select {
		case ok := <-result:
			if ok {
				stored++
				if enough == nil {
					enough = time.After(dhtQueryTimeout)
				}
			}
		case <-enough:
			return stored, nil
		}
	}
	if stored == 0 {
		return 0, directory.operationError(ctx, errors.New("no DHT replica acknowledged the publication"))
	}
	return stored, nil
}
