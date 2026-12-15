package mesh

import (
	"bytes"
	"container/heap"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"slices"
)

// Replay of the membership DAG.
//
// Order: a topological order of the entries (Kahn). Among the entries ready
// at a step the next is the one with the highest priority: revocations
// first, then the higher role of the author in the state replayed so far,
// then the smaller hash. Clocks never order entries; authors choose them.
//
// Revocations: Remove, Leave, a demotion to member, and a Transfer (it
// demotes its author). An entry waits for every revocation of its author (or
// of the issuer of the invite it lands) that is concurrent with it — neither
// its ancestor nor its descendant — so the revocation applies first and the
// entry is judged against it: an author removed by a revocation it never saw
// loses that entry; a demoted one is judged with the demoted role. Waits that
// close a cycle (two parties revoking each other with entries in between) are
// broken by the same priority, so the outcome stays a function of the entry
// set alone.
//
// The causal view of an entry — what its author saw — is the same replay over
// its ancestors only. An entry invalid in its causal view rejects the batch
// (its author could not have written it); one valid there but losing the
// replay of the whole set stays in history with no effect.
//
// Quotas are per author per epoch; an entry over its author's quota has no
// effect. Nothing here reads the local clock: every device replays the same
// set to the same state.

const membershipMaxFrontier = 512 // tips an entry names (an entry with more covers them over several entries)

type membershipNode struct {
	hash     MembershipHash
	entry    MembershipEntry
	deps     []int
	children []int
	ancestors membershipAncestors
	maxClock MembershipClock // the largest clock among the ancestors
	revokes  DeviceID        // the device a revocation revokes ("" = none)
	removes  bool            // a removal (Remove or Leave), not a demotion
	waitFor  []int           // concurrent revocations of the author or issuer
	waiters  []int
	// equivocates: concurrent with an earlier entry of its own author — the
	// author forked itself, which no honest device does
	equivocates bool
}

type membershipGraph struct {
	nodes        []membershipNode
	index        map[MembershipHash]int
	epochMembers []map[DeviceID]MembershipRole
}

func membershipRevocation(entry MembershipEntry) (DeviceID, bool) {
	switch entry.Change.Kind {
	case MembershipRemove:
		return entry.Change.Target, true
	case MembershipLeave:
		return entry.Author, true
	case MembershipRoleChange:
		if entry.Change.Role == RoleMember {
			return entry.Change.Target, false
		}
	case MembershipTransfer:
		return entry.Author, false
	}
	return "", false
}

// membershipAuthorities: the devices whose rights an entry relies on.
func membershipAuthorities(entry MembershipEntry) []DeviceID {
	if entry.Join != nil && entry.Join.Invite.Issuer != entry.Author {
		return []DeviceID{entry.Author, entry.Join.Invite.Issuer}
	}
	return []DeviceID{entry.Author}
}

type hashHeap struct {
	nodes []membershipNode
	items []int
}

func (h *hashHeap) Len() int { return len(h.items) }
func (h *hashHeap) Less(i, j int) bool {
	return bytes.Compare(h.nodes[h.items[i]].hash[:], h.nodes[h.items[j]].hash[:]) < 0
}
func (h *hashHeap) Swap(i, j int) { h.items[i], h.items[j] = h.items[j], h.items[i] }
func (h *hashHeap) Push(x any)    { h.items = append(h.items, x.(int)) }
func (h *hashHeap) Pop() any {
	last := h.items[len(h.items)-1]
	h.items = h.items[:len(h.items)-1]
	return last
}

type membershipHashQueue []MembershipHash

func (q membershipHashQueue) Len() int           { return len(q) }
func (q membershipHashQueue) Less(i, j int) bool { return compareMembershipHash(q[i], q[j]) < 0 }
func (q membershipHashQueue) Swap(i, j int)      { q[i], q[j] = q[j], q[i] }
func (q *membershipHashQueue) Push(x any)        { *q = append(*q, x.(MembershipHash)) }
func (q *membershipHashQueue) Pop() any {
	last := (*q)[len(*q)-1]
	*q = (*q)[:len(*q)-1]
	return last
}

func buildMembershipGraph(records map[MembershipHash]MembershipEntry) (*membershipGraph, error) {
	hashes := slices.Collect(maps.Keys(records))
	slices.SortFunc(hashes, compareMembershipHash)
	pending := make(map[MembershipHash]int, len(hashes))
	dependents := make(map[MembershipHash][]MembershipHash)
	for _, hash := range hashes {
		entry := records[hash]
		if len(entry.Frontier) > membershipMaxFrontier {
			return nil, errors.New("membership frontier too large")
		}
		var previous MembershipHash
		for position, dependency := range entry.Frontier {
			if position > 0 && compareMembershipHash(dependency, previous) <= 0 {
				return nil, errors.New("duplicate or unordered membership dependency")
			}
			previous = dependency
			if _, ok := records[dependency]; !ok {
				return nil, errors.New("missing membership dependency")
			}
			dependents[dependency] = append(dependents[dependency], hash)
		}
		pending[hash] = len(entry.Frontier)
	}
	graph := &membershipGraph{index: make(map[MembershipHash]int, len(hashes))}
	// a deterministic topological numbering (smallest ready hash first)
	queue := &membershipHashQueue{}
	for _, hash := range hashes {
		if pending[hash] == 0 {
			heap.Push(queue, hash)
		}
	}
	for queue.Len() > 0 {
		hash := heap.Pop(queue).(MembershipHash)
		entry := records[hash]
		node := membershipNode{hash: hash, entry: entry}
		for _, dependency := range entry.Frontier {
			parent := graph.index[dependency]
			node.deps = append(node.deps, parent)
			node.ancestors.union(graph.nodes[parent].ancestors)
			if clock := graph.nodes[parent].entry.Clock; clock.compare(node.maxClock) > 0 {
				node.maxClock = clock
			}
			if clock := graph.nodes[parent].maxClock; clock.compare(node.maxClock) > 0 {
				node.maxClock = clock
			}
		}
		for _, parent := range node.deps {
			if node.ancestors.has(parent) {
				return nil, errors.New("membership frontier contains a non-tip dependency")
			}
		}
		for _, parent := range node.deps {
			node.ancestors.add(parent)
		}
		node.revokes, node.removes = membershipRevocation(entry)
		position := len(graph.nodes)
		graph.index[hash] = position
		graph.nodes = append(graph.nodes, node)
		for _, parent := range node.deps {
			graph.nodes[parent].children = append(graph.nodes[parent].children, position)
		}
		for _, child := range dependents[hash] {
			pending[child]--
			if pending[child] == 0 {
				heap.Push(queue, child)
			}
		}
	}
	if len(graph.nodes) != len(hashes) {
		return nil, errors.New("membership dependency cycle")
	}
	last := make(map[DeviceID]int)
	for position := range graph.nodes {
		node := &graph.nodes[position]
		author := node.entry.Author
		if previous, ok := last[author]; ok && !node.ancestors.has(previous) {
			node.equivocates = true
		}
		last[author] = position
	}
	revocations := make(map[DeviceID][]int)
	for position, node := range graph.nodes {
		if node.revokes != "" {
			revocations[node.revokes] = append(revocations[node.revokes], position)
		}
	}
	for position := range graph.nodes {
		node := &graph.nodes[position]
		for _, device := range membershipAuthorities(node.entry) {
			for _, revocation := range revocations[device] {
				// only another author's revocation: an author's own concurrent
				// entries are a fork of itself (equivocated), and waiting on
				// its own would let both of its branches wait on each other
				if revocation != position && graph.nodes[revocation].entry.Author != node.entry.Author &&
					graph.concurrent(position, revocation) && !slices.Contains(node.waitFor, revocation) {
					node.waitFor = append(node.waitFor, revocation)
					graph.nodes[revocation].waiters = append(graph.nodes[revocation].waiters, position)
				}
			}
		}
	}
	graph.epochMembers = make([]map[DeviceID]MembershipRole, len(graph.nodes))
	return graph, nil
}

func (graph *membershipGraph) concurrent(left, right int) bool {
	return !graph.nodes[left].ancestors.has(right) && !graph.nodes[right].ancestors.has(left)
}

func membershipRoleRank(role MembershipRole) int {
	switch role {
	case RoleCreator:
		return 3
	case RoleAdmin:
		return 2
	case RoleMember:
		return 1
	}
	return 0
}

// membershipPool holds entries ready (or waiting) to be replayed, by class
// (revocation or not) and author.
type membershipPool struct {
	graph   *membershipGraph
	authors [2]map[DeviceID]*hashHeap
	size    int
}

func newMembershipPool(graph *membershipGraph) *membershipPool {
	return &membershipPool{graph: graph, authors: [2]map[DeviceID]*hashHeap{{}, {}}}
}

func (pool *membershipPool) add(position int) {
	node := &pool.graph.nodes[position]
	class := 0
	if node.revokes != "" {
		class = 1
	}
	queue := pool.authors[class][node.entry.Author]
	if queue == nil {
		queue = &hashHeap{nodes: pool.graph.nodes}
		pool.authors[class][node.entry.Author] = queue
	}
	heap.Push(queue, position)
	pool.size++
}

// take removes and returns the entry with the highest priority (-1: none);
// present filters out entries already taken elsewhere.
func (pool *membershipPool) take(state membershipState, present func(int) bool) int {
	for class := 1; class >= 0; class-- {
		best, bestRank := -1, -1
		var bestAuthor DeviceID
		for author, queue := range pool.authors[class] {
			for queue.Len() > 0 && !present(queue.items[0]) {
				heap.Pop(queue)
				pool.size--
			}
			if queue.Len() == 0 {
				delete(pool.authors[class], author)
				continue
			}
			top, rank := queue.items[0], membershipRoleRank(state.Members[author])
			if best < 0 || rank > bestRank || rank == bestRank &&
				compareMembershipHash(pool.graph.nodes[top].hash, pool.graph.nodes[best].hash) < 0 {
				best, bestRank, bestAuthor = top, rank, author
			}
		}
		if best >= 0 {
			heap.Pop(pool.authors[class][bestAuthor])
			pool.size--
			return best
		}
	}
	return -1
}

// walk replays the entries of subset (nil: all) in replay order from root,
// calling step with each entry before it is projected; step returning an
// error stops the walk. It returns the final state.
func (graph *membershipGraph) walk(subset membershipAncestors, root membershipState, step func(int, membershipState) error) (membershipState, error) {
	inSubset := func(position int) bool { return subset == nil || subset.has(position) }
	const (
		waiting = iota
		ready
		blocked
		done
	)
	status := make([]uint8, len(graph.nodes))
	missing := make([]int, len(graph.nodes))
	waits := make([]int, len(graph.nodes))
	readyPool, blockedPool := newMembershipPool(graph), newMembershipPool(graph)
	total := 0
	for position := range graph.nodes {
		if !inSubset(position) {
			status[position] = done
			continue
		}
		total++
		missing[position] = len(graph.nodes[position].deps)
		for _, revocation := range graph.nodes[position].waitFor {
			if inSubset(revocation) {
				waits[position]++
			}
		}
	}
	release := func(position int) {
		if waits[position] == 0 {
			status[position] = ready
			readyPool.add(position)
		} else {
			status[position] = blocked
			blockedPool.add(position)
		}
	}
	for position := range graph.nodes {
		if status[position] == waiting && missing[position] == 0 {
			release(position)
		}
	}
	state := root
	for placed := 0; placed < total; placed++ {
		position := readyPool.take(state, func(p int) bool { return status[p] == ready })
		if position < 0 {
			// every ready entry waits for a revocation that waits in turn:
			// the priority breaks the cycle
			position = blockedPool.take(state, func(p int) bool { return status[p] == blocked })
		}
		if position < 0 {
			return membershipState{}, errors.New("membership replay stalled")
		}
		status[position] = done
		if step != nil {
			if err := step(position, state); err != nil {
				return membershipState{}, err
			}
		}
		state, _ = graph.project(state, position, subset == nil)
		for _, child := range graph.nodes[position].children {
			if status[child] == waiting && inSubset(child) {
				missing[child]--
				if missing[child] == 0 {
					release(child)
				}
			}
		}
		for _, waiter := range graph.nodes[position].waiters {
			if !inSubset(waiter) || waits[waiter] == 0 {
				continue
			}
			waits[waiter]--
			if waits[waiter] == 0 && status[waiter] == blocked {
				status[waiter] = ready
				readyPool.add(waiter)
			}
		}
	}
	return state, nil
}

// project applies entry position to parent in the replay of the whole set
// (or of a causal view): an entry that loses keeps the parent state, with
// the error saying why.
func (graph *membershipGraph) project(parent membershipState, position int, global bool) (membershipState, error) {
	node := &graph.nodes[position]
	entry := node.entry
	if global && node.equivocates && parent.HasMember(entry.Author) && parent.Members[entry.Author] != RoleCreator {
		return graph.equivocated(parent, position), errors.New("its author forked its own history")
	}
	quotas := membershipQuotas(entry, parent.Epoch.Number)
	err := graph.revokedConcurrently(parent, position)
	if err == nil && overMembershipQuota(parent.quota, quotas) {
		err = errors.New("author's entry quota is exhausted")
	}
	var state membershipState
	if err == nil {
		state, _, err = applyMembershipChange(parent, entry, false)
	}
	if err != nil {
		state = parent
	}
	if len(quotas) > 0 {
		// every entry counts, with effect or not
		state.quota = maps.Clone(parent.quota)
		if state.quota == nil {
			state.quota = make(map[membershipQuotaKey]int)
		}
		for _, quota := range quotas {
			state.quota[quota.key]++
		}
	}
	if err == nil {
		if node.removes {
			state.removed = maps.Clone(parent.removed)
			if state.removed == nil {
				state.removed = make(map[DeviceID][]int)
			}
			state.removed[node.revokes] = append(slices.Clone(state.removed[node.revokes]), position)
		}
		if entry.Change.Kind == MembershipJoin || entry.Change.Kind == MembershipGenesis {
			device := entry.Change.Target
			if entry.Change.Kind == MembershipGenesis {
				device = entry.Author
			}
			state.joinRank = maps.Clone(parent.joinRank)
			if state.joinRank == nil {
				state.joinRank = make(map[DeviceID]int)
			}
			state.joinRank[device] = state.joinSeq
			state.joinSeq++
			state.joinedBy = maps.Clone(parent.joinedBy)
			if state.joinedBy == nil {
				state.joinedBy = make(map[DeviceID]MembershipHash)
			}
			state.joinedBy[device] = node.hash
		}
	}
	state.Head = node.hash
	if entry.Clock.compare(state.Clock) > 0 {
		state.Clock = entry.Clock
	}
	if err == nil && entry.Change.Kind == MembershipLeave {
		state.barriers = slices.Clone(state.barriers)
		state.barriers.add(position)
		state.NeedsRotation = true
	}
	if entry.Epoch != nil {
		state.maxEpoch = max(state.maxEpoch, entry.Epoch.Number)
		usable := err == nil && node.ancestors.covers(state.barriers) &&
			epochMembersMatch(state.Members, graph.epochMembers[position]) && entry.Epoch.Number >= state.Epoch.Number &&
			(state.epochSet == nil || node.ancestors.has(*state.epochSet))
		if usable {
			state.Epoch, state.NeedsRotation = *entry.Epoch, false
			setter := position
			state.epochSet = &setter
		}
		if entry.Change.Kind != MembershipRotate {
			state.barriers = slices.Clone(state.barriers)
			state.barriers.add(position)
			state.NeedsRotation = !usable
		} else if err == nil && !usable {
			err = errors.New("rotation does not follow the current epoch, the projected membership, or the key history")
		}
	}
	return state, err
}

// equivocated: in the replay of the whole set, an author that forked its own
// history is removed at its first such entry (which has no effect) and the
// membership must rotate past it; its later entries lose as a non-member's.
func (graph *membershipGraph) equivocated(parent membershipState, position int) membershipState {
	node := &graph.nodes[position]
	author := node.entry.Author
	state := parent
	state.Head = node.hash
	if node.entry.Clock.compare(state.Clock) > 0 {
		state.Clock = node.entry.Clock
	}
	state.Members = maps.Clone(parent.Members)
	delete(state.Members, author)
	state.removed = maps.Clone(parent.removed)
	if state.removed == nil {
		state.removed = make(map[DeviceID][]int)
	}
	state.removed[author] = append(slices.Clone(state.removed[author]), position)
	state.departures = maps.Clone(parent.departures)
	if state.departures == nil {
		state.departures = make(map[DeviceID]MembershipHash)
	}
	state.departures[author] = node.hash
	state.equivocators = maps.Clone(parent.equivocators)
	if state.equivocators == nil {
		state.equivocators = make(map[DeviceID]bool)
	}
	state.equivocators[author] = true
	state.barriers = slices.Clone(state.barriers)
	state.barriers.add(position)
	state.NeedsRotation = true
	return state
}

// revokedConcurrently: the author (or the issuer of the invite the entry
// lands) was removed by a revocation the entry did not observe.
func (graph *membershipGraph) revokedConcurrently(state membershipState, position int) error {
	for _, device := range membershipAuthorities(graph.nodes[position].entry) {
		for _, revocation := range state.removed[device] {
			if graph.concurrent(position, revocation) {
				return errors.New("the author or issuer was removed concurrently")
			}
		}
	}
	return nil
}

type membershipQuotaKey struct {
	author   DeviceID
	epoch    uint64
	reserved bool
}

// MaxMembershipReservedPerAuthor bounds an author's removals, leaves and
// rotations per epoch, counted apart from the ordinary quota so a full
// ordinary quota never blocks revoking or rekeying.
const MaxMembershipReservedPerAuthor = 64

// MaxMembershipRotationsPerAuthor bounds an author's rotations over the
// network's life: each rotation starts an epoch, so per-epoch quotas alone
// would let a rotating author reset them at will.
const MaxMembershipRotationsPerAuthor = 1024

// membershipLifetime is the epoch slot of lifetime counters.
const membershipLifetime = ^uint64(0)

type membershipQuotaLimit struct {
	key   membershipQuotaKey
	limit int
}

func membershipQuotas(entry MembershipEntry, epoch uint64) []membershipQuotaLimit {
	switch entry.Change.Kind {
	case MembershipGenesis:
		return nil
	case MembershipRotate:
		return []membershipQuotaLimit{{membershipQuotaKey{entry.Author, epoch, true}, MaxMembershipReservedPerAuthor},
			{membershipQuotaKey{entry.Author, membershipLifetime, true}, MaxMembershipRotationsPerAuthor}}
	case MembershipRemove, MembershipLeave:
		return []membershipQuotaLimit{{membershipQuotaKey{entry.Author, epoch, true}, MaxMembershipReservedPerAuthor}}
	}
	return []membershipQuotaLimit{{membershipQuotaKey{entry.Author, epoch, false}, MaxMembershipEntriesPerAuthor}}
}

func overMembershipQuota(counts map[membershipQuotaKey]int, quotas []membershipQuotaLimit) bool {
	for _, quota := range quotas {
		if counts[quota.key] >= quota.limit {
			return true
		}
	}
	return false
}

// causal: the state its author saw before entry position (memo: the state
// after each entry that has children, in its own causal view).
func (graph *membershipGraph) causal(position int, root membershipState, memo map[int]membershipState) (membershipState, error) {
	node := &graph.nodes[position]
	switch len(node.deps) {
	case 0:
		return root, nil
	case 1:
		state, ok := memo[node.deps[0]]
		if !ok {
			return membershipState{}, errors.New("membership causal state unavailable")
		}
		return state, nil
	}
	return graph.walk(node.ancestors, root, nil)
}

func replayMembershipEntries(root membershipState, records map[MembershipHash]MembershipEntry) (membershipState, []MembershipHash, []MembershipEvent, error) {
	state, tips, events, _, err := replayMembershipGraph(root, records)
	return state, tips, events, err
}

func replayMembershipGraph(root membershipState, records map[MembershipHash]MembershipEntry) (membershipState, []MembershipHash, []MembershipEvent, *membershipGraph, error) {
	graph, err := buildMembershipGraph(records)
	if err != nil {
		return membershipState{}, nil, nil, nil, err
	}
	memo := make(map[int]membershipState)
	remaining := make([]int, len(graph.nodes))
	for position := range graph.nodes {
		remaining[position] = len(graph.nodes[position].children)
	}
	var order []int
	verify := func(position int, _ membershipState) error {
		node := &graph.nodes[position]
		entry := node.entry
		public, ok := parseDevice(entry.Author)
		if !ok || !ed25519.Verify(public, entry.signaturePayload(), entry.Signature) {
			return errors.New("invalid membership entry signature")
		}
		causal, err := graph.causal(position, root, memo)
		if err != nil {
			return err
		}
		if !validMembershipClock(causal, entry) {
			return errors.New("wrong membership parent or logical clock")
		}
		if entry.PriorEpoch != causal.Epoch.Commitment {
			return errors.New("wrong membership prior epoch")
		}
		next, rotates, err := applyMembershipChange(causal, entry, true)
		if err == nil {
			err = validateMembershipEpoch(next, entry.Epoch, rotates)
		}
		if err != nil {
			return fmt.Errorf("invalid causal membership entry: %w", err)
		}
		if rotates {
			graph.epochMembers[position] = next.Members
		}
		if overMembershipQuota(causal.quota, membershipQuotas(entry, causal.Epoch.Number)) {
			// its author saw its own quota exhausted: no honest device writes it
			return errors.New("membership author quota exceeded in its own history")
		}
		after, _ := graph.project(causal, position, false)
		if len(node.children) > 0 {
			memo[position] = after
		}
		for _, dependency := range node.deps {
			remaining[dependency]--
			if remaining[dependency] == 0 {
				delete(memo, dependency)
			}
		}
		order = append(order, position)
		return nil
	}
	if _, err := graph.walk(nil, root, verify); err != nil {
		return membershipState{}, nil, nil, nil, err
	}
	// the replay of the whole set, with each entry's effect
	merged := root
	events := make([]MembershipEvent, 0, min(len(order), MaxMembershipEvents))
	for count, position := range order {
		node := &graph.nodes[position]
		entry := node.entry
		var err error
		merged, err = graph.project(merged, position, true)
		if err == nil && node.removes {
			merged.departures = maps.Clone(merged.departures)
			if merged.departures == nil {
				merged.departures = make(map[DeviceID]MembershipHash)
			}
			merged.departures[node.revokes] = node.hash
		}
		if count >= len(order)-MaxMembershipEvents {
			event := MembershipEvent{Kind: entry.Change.Kind, Author: entry.Author, Target: entry.Change.Target,
				At: entry.Clock.Physical, Valid: err == nil}
			if err != nil {
				event.Reason = err.Error()
			}
			events = append(events, event)
		}
	}
	var tips []MembershipHash
	for _, node := range graph.nodes {
		if len(node.children) == 0 {
			tips = append(tips, node.hash)
		}
	}
	slices.SortFunc(tips, compareMembershipHash)
	merged.Revision = sha256.Sum256(membershipPayload("revision", tips))
	slices.Reverse(events)
	return merged, tips, events, graph, nil
}

// partialFrontier picks membershipMaxFrontier of the tips for an entry of
// author: first the tips that cover the author's own latest entry (its own
// entries must stay one chain, or it forks itself), then by hash.
func (graph *membershipGraph) partialFrontier(tips []MembershipHash, author DeviceID) []MembershipHash {
	latest := -1
	for position := range graph.nodes {
		if graph.nodes[position].entry.Author == author {
			latest = position
		}
	}
	covers := func(hash MembershipHash) bool {
		position := graph.index[hash]
		return latest >= 0 && (position == latest || graph.nodes[position].ancestors.has(latest))
	}
	ordered := slices.Clone(tips)
	slices.SortStableFunc(ordered, func(left, right MembershipHash) int {
		if covers(left) != covers(right) {
			if covers(left) {
				return -1
			}
			return 1
		}
		return compareMembershipHash(left, right)
	})
	chosen := ordered[:min(len(ordered), membershipMaxFrontier)]
	slices.SortFunc(chosen, compareMembershipHash)
	return chosen
}

// subsetState: the replay of frontier and its ancestors (what an entry with
// that frontier sees).
func (graph *membershipGraph) subsetState(root membershipState, frontier []MembershipHash) (membershipState, error) {
	var subset membershipAncestors
	for _, hash := range frontier {
		position, ok := graph.index[hash]
		if !ok {
			return membershipState{}, errors.New("unknown membership frontier entry")
		}
		subset.union(graph.nodes[position].ancestors)
		subset.add(position)
	}
	return graph.walk(subset, root, nil)
}
