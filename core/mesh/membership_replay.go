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
// loses that entry; a demoted one is judged with the demoted role. This holds
// for the author's own hand-over, leave or demotion too, so a former creator
// forking from before its Transfer is judged as the admin it made itself. A
// Join also waits for a concurrent Revoke of its invite (the revocation wins).
// Waits that close a cycle are broken by the same priority; the entry taken
// loses when a revocation it still waits for comes from a higher role (or the
// same role with a smaller hash), always when it waits on its invite's
// revocation or its own author's hand-over. The outcome stays a function of
// the entry set alone.
//
// Forks of an author's own history: an entry concurrent with an already
// replayed entry of its author removes that author (no effect, rotation
// needed), except a creator's — a restored device may fork — unless it forked
// its hand-over: two concurrent own revocations, neither answered by others
// revoking the author after seeing it, both lose and remove the creator; the
// network then has no creator.
//
// The causal view of an entry — what its author saw — is the same replay over
// its ancestors only. An entry invalid in its causal view rejects the batch
// (its author could not have written it); one valid there but losing the
// replay of the whole set stays in history with no effect.
//
// Quotas are per author per epoch; an entry over its author's quota has no
// effect. A device keeps at most two leaves per author (pruneMembershipForks)
// and at most MaxMembershipEntries entries. Nothing here reads the local
// clock: every device replays the same set to the same state.

const membershipMaxFrontier = 512 // tips an entry names (an entry with more covers them over several entries)

type membershipNode struct {
	hash      MembershipHash
	entry     MembershipEntry
	deps      []int
	children  []int
	ancestors membershipAncestors
	maxClock  MembershipClock // the largest clock among the ancestors
	revokes   DeviceID        // the device a revocation revokes ("" = none)
	removes   bool            // a removal (Remove or Leave), not a demotion
	// revokesInvite: the possession key of the invite a Revoke spends
	revokesInvite string
	// contested: other revocations of this author by itself (Transfer,
	// Leave, demotion) concurrent with this one: it forked its hand-over
	contested []int
	waitFor   []int // concurrent revocations of the author or issuer, and of the invite
	waiters   []int
}

type membershipGraph struct {
	nodes        []membershipNode
	index        map[MembershipHash]int
	epochMembers []map[DeviceID]MembershipRole
	// idle: entries without effect in the replay of the whole set (and not
	// the evidence that removed a forking author)
	idle []bool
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
		// an honest device's tips hold at most one entry of an honest author
		// and at most membershipForkWidth of one that forked itself
		perAuthor := make(map[DeviceID]int, len(entry.Frontier))
		for _, dependency := range entry.Frontier {
			if perAuthor[records[dependency].Author]++; perAuthor[records[dependency].Author] > membershipForkWidth {
				return nil, errors.New("membership frontier names too many entries of one author")
			}
		}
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
	revocations := make(map[DeviceID][]int)
	inviteRevocations := make(map[string][]int)
	for position := range graph.nodes {
		node := &graph.nodes[position]
		if node.revokes != "" {
			revocations[node.revokes] = append(revocations[node.revokes], position)
		}
		if node.entry.Change.Kind == MembershipRevoke && node.entry.Revoke != nil {
			node.revokesInvite = node.entry.Revoke.PossessionKey
			inviteRevocations[node.revokesInvite] = append(inviteRevocations[node.revokesInvite], position)
		}
	}
	wait := func(position, on int) {
		node := &graph.nodes[position]
		if on != position && graph.concurrent(position, on) && !slices.Contains(node.waitFor, on) {
			node.waitFor = append(node.waitFor, on)
			graph.nodes[on].waiters = append(graph.nodes[on].waiters, position)
		}
	}
	// first the waits on other authors' revocations and on invite revocations
	for position := range graph.nodes {
		node := &graph.nodes[position]
		for _, device := range membershipAuthorities(node.entry) {
			for _, revocation := range revocations[device] {
				if graph.nodes[revocation].entry.Author != node.entry.Author || device != node.entry.Author {
					wait(position, revocation)
				}
			}
		}
		if node.entry.Join != nil {
			for _, revocation := range inviteRevocations[node.entry.Join.Invite.PossessionKey] {
				wait(position, revocation) // a revoked invite admits no one it did not admit first
			}
		}
	}
	// then the author's own hand-over, leave or demotion: the author's other
	// branch is judged after it, with the rights it left itself — unless
	// others already answered that revocation by revoking the author after
	// seeing the entry (the revocation then loses anyway, and waiting on it
	// would close a cycle with the entries before it). Two such revocations
	// of one author are contested instead of waiting on each other.
	for position := range graph.nodes {
		node := &graph.nodes[position]
		author := node.entry.Author
		own := node.revokes != "" && node.revokes == author
		for _, revocation := range revocations[author] {
			if graph.nodes[revocation].entry.Author != author || revocation == position || !graph.concurrent(position, revocation) {
				continue
			}
			switch {
			case own:
				node.contested = append(node.contested, revocation)
			case !graph.answered(revocation, position):
				wait(position, revocation)
			}
		}
	}
	graph.epochMembers = make([]map[DeviceID]MembershipRole, len(graph.nodes))
	graph.idle = make([]bool, len(graph.nodes))
	return graph, nil
}

// waitLoss: an entry taken while still waiting (a wait cycle) loses to the
// revocations it waits for when their author ranks above its own (or ranks
// the same with the smaller hash), always to a revocation of its invite or
// to a hand-over of its own author's; it applies otherwise.
// contested: the loss is its author forking itself.
func (graph *membershipGraph) waitLoss(state membershipState, position int, pending func(int) bool) (loses, contested bool) {
	node := &graph.nodes[position]
	rank := membershipRoleRank(state.Members[node.entry.Author])
	for _, on := range node.waitFor {
		if !pending(on) {
			continue
		}
		other := &graph.nodes[on]
		switch {
		case other.revokesInvite != "" && node.entry.Join != nil && other.revokesInvite == node.entry.Join.Invite.PossessionKey:
			loses = true
		case other.revokes != "" && slices.Contains(membershipAuthorities(node.entry), other.revokes):
			if other.entry.Author == node.entry.Author {
				return true, true
			}
			otherRank := membershipRoleRank(state.Members[other.entry.Author])
			if otherRank > rank || otherRank == rank && compareMembershipHash(other.hash, node.hash) < 0 {
				loses = true
			}
		}
	}
	return loses, false
}

// answered: entry other waits for a revocation of its author by another
// author that descends from entry by — others saw by and revoked the author
// after it, so other is judged after that revocation (and loses).
func (graph *membershipGraph) answered(other, by int) bool {
	node := &graph.nodes[other]
	for _, on := range node.waitFor {
		revocation := &graph.nodes[on]
		if revocation.revokes == node.entry.Author && revocation.entry.Author != node.entry.Author && revocation.ancestors.has(by) {
			return true
		}
	}
	return false
}

// membershipForkWidth: the entries of one author an honest frontier names
// at most (one for an honest author), and the leaves of one author a device
// keeps (pruneMembershipForks).
const membershipForkWidth = 2

// pruneIdleMembership drops the entries of a replayed graph that had no
// effect and that no kept entry depends on: an entry over a budget in the
// replay of the whole set (concurrent branches each within budget in their
// own view) is stored nowhere. A function of the set alone, like the replay.
func pruneIdleMembership(graph *membershipGraph) (map[MembershipHash]MembershipEntry, bool) {
	keep := make([]bool, len(graph.nodes))
	dropped := false
	for position := len(graph.nodes) - 1; position >= 0; position-- {
		keep[position] = !graph.idle[position]
		for _, child := range graph.nodes[position].children {
			keep[position] = keep[position] || keep[child]
		}
		dropped = dropped || !keep[position]
	}
	if !dropped {
		return nil, false
	}
	kept := make(map[MembershipHash]MembershipEntry, len(graph.nodes))
	for position, node := range graph.nodes {
		if keep[position] {
			kept[node.hash] = node.entry
		}
	}
	return kept, true
}

// MaxMembershipEntries bounds a network's history: a merge that would keep
// more is refused. Replay keeps per-entry ancestor sets (n²/8 bytes).
const MaxMembershipEntries = 16384

// pruneMembershipForks returns the entries of records a device keeps: every
// entry a kept entry depends on, and at most membershipForkWidth leaves (no
// kept entry depends on them) per author. An honest author has one leaf at
// most; an author that forked itself keeps two branches as evidence, and its
// other sibling entries are dropped unless someone built on them. The result
// is a function of the set alone, so devices converge whatever the order in
// which entries reach them.
func pruneMembershipForks(records map[MembershipHash]MembershipEntry) (map[MembershipHash]MembershipEntry, error) {
	graph, err := buildMembershipGraph(records)
	if err != nil {
		return nil, err
	}
	keep := make([]bool, len(graph.nodes))
	leaves := make(map[DeviceID]int)
	dropped := 0
	for position := len(graph.nodes) - 1; position >= 0; position-- {
		node := &graph.nodes[position]
		for _, child := range node.children {
			if keep[child] {
				keep[position] = true
				break
			}
		}
		if !keep[position] && leaves[node.entry.Author] < membershipForkWidth {
			leaves[node.entry.Author]++
			keep[position] = true
		}
		if !keep[position] {
			dropped++
		}
	}
	if dropped == 0 {
		return records, nil
	}
	kept := make(map[MembershipHash]MembershipEntry, len(records)-dropped)
	for position, node := range graph.nodes {
		if keep[position] {
			kept[node.hash] = node.entry
		}
	}
	return kept, nil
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
	if node.revokes != "" || node.entry.Change.Kind == MembershipRevoke {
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

// replayFlags: what the walk decided about an entry beyond its own content.
type replayFlags struct {
	loses bool // lost a wait cycle to a revocation it waits for
	// equivocates: its author has an entry already replayed that is
	// concurrent with it (whole-set replay only)
	equivocates bool
	// contested: its author forked its own hand-over (two concurrent own
	// revocations both ready, or a cycle on its own): removed, creator or not
	contested bool
}

// walk replays the entries of subset (nil: all) in replay order from root,
// calling step with each entry before it is projected; step returning an
// error stops the walk. It returns the final state.
func (graph *membershipGraph) walk(subset membershipAncestors, root membershipState, step func(int, membershipState, replayFlags) error) (membershipState, error) {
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
	// authorTips: per author, its replayed entries no later replayed entry of
	// it descends from (one for an author that never forked itself). A fork
	// is judged the same in every view: an entry is never concurrent with its
	// own ancestors, so a causal view sees only forks its author saw.
	authorTips := make(map[DeviceID][]int)
	for placed := 0; placed < total; placed++ {
		var flags replayFlags
		position := readyPool.take(state, func(p int) bool { return status[p] == ready })
		if position < 0 {
			// every ready entry waits for a revocation that waits in turn:
			// the priority picks one, and its waits decide whether it applies
			position = blockedPool.take(state, func(p int) bool { return status[p] == blocked })
			if position >= 0 {
				flags.loses, flags.contested = graph.waitLoss(state, position, func(p int) bool { return inSubset(p) && status[p] != done })
			}
		}
		if position < 0 {
			return membershipState{}, errors.New("membership replay stalled")
		}
		node := &graph.nodes[position]
		{
			author := node.entry.Author
			var tips []int
			for _, tip := range authorTips[author] {
				if !node.ancestors.has(tip) {
					flags.equivocates = true
					tips = append(tips, tip)
				}
			}
			authorTips[author] = append(tips, position)
			for _, other := range node.contested {
				if status[other] != done && !graph.answered(other, position) {
					// another hand-over of the author still to come, which no
					// one answered by revoking the author after this one:
					// neither is chosen
					flags.contested = true
				}
			}
		}
		status[position] = done
		if step != nil {
			if err := step(position, state, flags); err != nil {
				return membershipState{}, err
			}
		}
		state, _ = graph.project(state, position, subset == nil, flags)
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
func (graph *membershipGraph) project(parent membershipState, position int, global bool, flags replayFlags) (membershipState, error) {
	node := &graph.nodes[position]
	entry := node.entry
	// a creator that forks keeps its rights (a restored device may), unless
	// it forked its hand-over; any other author is removed
	if parent.HasMember(entry.Author) && (flags.contested || flags.equivocates && parent.Members[entry.Author] != RoleCreator) {
		return graph.equivocated(parent, position), errors.New("its author forked its own history")
	}
	quotas := membershipQuotas(entry, parent)
	var err error
	if flags.loses {
		err = errors.New("lost to a concurrent revocation it waits for")
	}
	if err == nil {
		err = graph.revokedConcurrently(parent, position)
	}
	if err == nil && overMembershipQuota(parent.quota, quotas) {
		err = errMembershipQuota
	}
	var state membershipState
	if err == nil {
		state, _, err = applyMembershipChange(parent, entry, false)
	}
	if err != nil {
		state = parent
	}
	if len(quotas) > 0 && err != errMembershipQuota {
		// every entry counts, with effect or not, except one over its quota
		// (the quota is spent; this keeps such entries removable,
		// pruneIdleMembership)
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
			if entry.Join != nil {
				state.sponsor = maps.Clone(parent.sponsor)
				if state.sponsor == nil {
					state.sponsor = make(map[DeviceID]DeviceID)
				}
				state.sponsor[device] = entry.Join.Invite.Issuer
			}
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
	if state.Owner == author {
		// a creator that forked its hand-over: the network has none
		state.Owner = ""
	}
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

// errMembershipQuota: an entry over a quota in the replay.
var errMembershipQuota = errors.New("author's entry quota is exhausted")

type membershipQuotaKey struct {
	author   DeviceID
	epoch    uint64
	reserved bool
	tree     bool // MaxMembershipMemberTreeEntries: author is the budget root
}

// MaxMembershipMemberTreeEntries bounds, over the network's life, the
// ordinary entries (joins, invite revocations) written by members that are
// not admins, counted together for a member and every device admitted with
// its invites, and theirs in turn: admitting devices does not add budget.
const MaxMembershipMemberTreeEntries = 512

// membershipBudgetRoot: the device whose budget author's member entries use —
// up the chain of invite issuers while the issuer is no admin or creator now.
func membershipBudgetRoot(state membershipState, author DeviceID) DeviceID {
	root := author
	for range 64 {
		sponsor, ok := state.sponsor[root]
		if !ok || sponsor == root || membershipRoleRank(state.Members[sponsor]) >= membershipRoleRank(RoleAdmin) {
			break
		}
		root = sponsor
	}
	return root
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

func membershipQuotas(entry MembershipEntry, state membershipState) []membershipQuotaLimit {
	epoch := state.Epoch.Number
	switch entry.Change.Kind {
	case MembershipGenesis:
		return nil
	case MembershipRotate:
		// a member rotates only when a removal or leave requires it
		return []membershipQuotaLimit{{membershipQuotaKey{author: entry.Author, epoch: epoch, reserved: true}, MaxMembershipReservedPerAuthor},
			{membershipQuotaKey{author: entry.Author, epoch: membershipLifetime, reserved: true}, MaxMembershipRotationsPerAuthor}}
	case MembershipRemove, MembershipLeave:
		return []membershipQuotaLimit{{membershipQuotaKey{author: entry.Author, epoch: epoch, reserved: true}, MaxMembershipReservedPerAuthor}}
	}
	quotas := []membershipQuotaLimit{{membershipQuotaKey{author: entry.Author, epoch: epoch}, MaxMembershipEntriesPerAuthor}}
	// a member's entries, and every admission with a member's invite
	// (whoever lands it), use that member's tree budget
	charged := []DeviceID{entry.Author}
	if entry.Join != nil && entry.Join.Invite.Issuer != entry.Author {
		charged = append(charged, entry.Join.Invite.Issuer)
	}
	var roots []DeviceID
	for _, device := range charged {
		if membershipRoleRank(state.Members[device]) >= membershipRoleRank(RoleAdmin) {
			continue
		}
		if root := membershipBudgetRoot(state, device); !slices.Contains(roots, root) {
			roots = append(roots, root)
			quotas = append(quotas, membershipQuotaLimit{membershipQuotaKey{author: root, epoch: membershipLifetime, tree: true}, MaxMembershipMemberTreeEntries})
		}
	}
	return quotas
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
	flagsOf := make(map[int]replayFlags)
	verify := func(position int, _ membershipState, flags replayFlags) error {
		if flags != (replayFlags{}) {
			flagsOf[position] = flags
		}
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
		if overMembershipQuota(causal.quota, membershipQuotas(entry, causal)) {
			// its author saw its own quota exhausted: no honest device writes it
			return errors.New("membership author quota exceeded in its own history")
		}
		after, _ := graph.project(causal, position, false, replayFlags{})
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
	joinKeys := make(map[string]bool)
	forked := make(map[DeviceID]bool)
	ownTips := make(map[DeviceID][]int)
	for position := range graph.nodes {
		node := &graph.nodes[position]
		if node.entry.Join != nil {
			joinKeys[node.entry.Join.Invite.PossessionKey] = true
		}
		author := node.entry.Author
		var tips []int
		for _, tip := range ownTips[author] {
			if !node.ancestors.has(tip) {
				forked[author] = true
				tips = append(tips, tip)
			}
		}
		ownTips[author] = append(tips, position)
	}
	// the replay of the whole set, with each entry's effect
	merged := root
	events := make([]MembershipEvent, 0, min(len(order), MaxMembershipEvents))
	for count, position := range order {
		node := &graph.nodes[position]
		entry := node.entry
		var err error
		merged, err = graph.project(merged, position, true, flagsOf[position])
		// removable without changing the replay of the rest: over a quota
		// (so it counted toward none), no revocation or epoch others wait
		// on or build on, no invite a join uses, its author never forked
		if err == errMembershipQuota && node.revokes == "" && entry.Epoch == nil && !forked[entry.Author] &&
			(node.revokesInvite == "" || !joinKeys[node.revokesInvite]) {
			graph.idle[position] = true
		}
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
	var chosen []MembershipHash
	perAuthor := make(map[DeviceID]int)
	for _, hash := range ordered {
		tipAuthor := graph.nodes[graph.index[hash]].entry.Author
		if len(chosen) < membershipMaxFrontier && perAuthor[tipAuthor] < membershipForkWidth {
			perAuthor[tipAuthor]++
			chosen = append(chosen, hash)
		}
	}
	slices.SortFunc(chosen, compareMembershipHash)
	return chosen
}

// membershipFrontierFits: tips an entry may name all of.
func membershipFrontierFits(records map[MembershipHash]MembershipEntry, tips []MembershipHash) bool {
	if len(tips) > membershipMaxFrontier {
		return false
	}
	perAuthor := make(map[DeviceID]int, len(tips))
	for _, hash := range tips {
		if perAuthor[records[hash].Author]++; perAuthor[records[hash].Author] > membershipForkWidth {
			return false
		}
	}
	return true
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
