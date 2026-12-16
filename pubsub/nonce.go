// SPDX-License-Identifier: MIT

package pubsub

import (
	"container/list"
	"encoding/binary"
	"errors"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/ua"
)

// The MessageNonce of the PubSub-Aes128-CTR and PubSub-Aes256-CTR policies
// is four random bytes followed by a UInt32 SequenceNumber "as defined in
// 7.2.3", which the Publisher resets to 1 when the key and SecurityTokenId
// are updated (Part 14 v1.05 §7.2.4.4.3.2 Table 156). A sender keeps one
// counter per token (nonceCounter); a receiver keeps the last sequence
// number it processed per sender and token and ignores a message that is
// not newer (§7.2.3), before the message is delivered or executed
// (nonceTracker).

// nonceCounter is the MessageNonce sequence of a sender for one SecurityGroup:
// 1, 2, ... under one SecurityTokenId, from 1 again under the next. The
// sequences of the last maxNonceTokens tokens go on: a token that is used again
// is not counted from 1, which repeats numbers under its keys.
type nonceCounter struct {
	mu sync.Mutex
	// tokens are the sequences, the one used last first.
	tokens []tokenSequence
}

type tokenSequence struct{ token, seq uint32 }

const maxNonceTokens = 16

// next returns the sequence number of the next message secured with the
// keys of tokenID.
func (n *nonceCounter) next(tokenID uint32) uint32 {
	n.mu.Lock()
	defer n.mu.Unlock()
	i := slices.IndexFunc(n.tokens, func(s tokenSequence) bool { return s.token == tokenID })
	if i < 0 {
		i = min(len(n.tokens), maxNonceTokens-1)
		n.tokens = append(n.tokens[:i], tokenSequence{token: tokenID})
	}
	s := n.tokens[i]
	copy(n.tokens[1:], n.tokens[:i])
	s.seq++
	n.tokens[0] = s
	return s.seq
}

// requestNonces are the MessageNonce sequences of the ActionRequests of a
// runtime, one per SecurityGroup: the SecurityTokenIds are those of the group.
type requestNonces struct {
	mu     sync.Mutex
	groups map[string]*nonceCounter
}

func (n *requestNonces) of(securityGroupID string) *nonceCounter {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.groups == nil {
		n.groups = map[string]*nonceCounter{}
	}
	c := n.groups[securityGroupID]
	if c == nil {
		c = &nonceCounter{}
		n.groups[securityGroupID] = c
	}
	return c
}

// nonceKind separates the sequences of a sender that come from different
// sources: each is a subsequence of the sender's counter and so increases
// on its own, whatever the order in which the sources send.
type nonceKind uint8

const (
	nonceDataSet nonceKind = iota + 1
	nonceActionRequest
	nonceActionResponse
)

// nonceKey identifies a sequence of MessageNonces at the receiver.
type nonceKey struct {
	kind nonceKind
	// sender is the PublisherId of the NetworkMessage or, for an
	// ActionRequest, the RequestorId of its ActionHeader.
	sender  string
	senderT message.PublisherIDType
	hasWG   bool
	wg      uint16
	// writers are the DataSetWriterIds of a message without
	// WriterGroupId; corr the CorrelationData of an ActionRequest without
	// RequestorId, for which single is set.
	writers string
	corr    string
	single  bool
	group   string
	token   uint32
	// keys are the keys of the token: an SKS that lost its state gives a
	// token other keys, under which the sequence starts again.
	keys keyFingerprint
}

// of is the key of the sender, whatever the keys its messages are secured with.
func (k nonceKey) of() nonceKey {
	k.token, k.keys = 0, keyFingerprint{}
	return k
}

// nonceTable is what a bound on the records is for.
type nonceTable struct {
	group string
	kind  nonceKind
	// single is set for the ActionRequests without RequestorId, each of
	// which is a sender of its own.
	single bool
}

func (k nonceKey) table() nonceTable {
	return nonceTable{group: k.group, kind: k.kind, single: k.single}
}

// limit is the number of records of a table.
func (t nonceTable) limit() int {
	if t.single {
		return maxSingleRecords
	}
	return maxNonceRecords
}

type nonceRecord struct {
	ks   security.KeySource
	last uint32
	// accepted is when the record last took a message, expiry how long
	// it is kept without one of its sender (0: as long as the token is held).
	accepted time.Time
	expiry   time.Duration
	// unchecked is set for a sender whose numbers are not a sequence (see
	// accept).
	unchecked bool
	// gen counts the messages the record took: a record checked without
	// the lock is dropped only if it did not change.
	gen uint64
	// elem is the place of the record in the order of its table.
	elem *list.Element
}

// nonceSender is a sender with records: accepted is when one of them last took
// a message.
type nonceSender struct {
	accepted time.Time
	records  int
}

const (
	// maxNonceRecords bounds the records of a connection for the messages
	// of a kind of one SecurityGroup, maxSingleRecords those for its
	// ActionRequests without RequestorId.
	maxNonceRecords  = 4096
	maxSingleRecords = 16384
	// nonceSweepInterval is how often the records of tokens that left
	// their KeyRing, and expired ones, are dropped. Whether the token of a
	// record is still held is asked once the record had no message for
	// nonceTokenCheck: a token in use is held.
	nonceSweepInterval = time.Second
	nonceTokenCheck    = time.Minute
	// nonceWindow is the §7.2.3 window of a 32 bit sequence number: a
	// number less than 2^30 ahead is newer.
	nonceWindow = 1 << 30
)

// nonceTracker keeps the last MessageNonce sequence number processed per
// sender, group and SecurityTokenId of a connection. It is safe for
// concurrent use; a nil tracker accepts everything.
type nonceTracker struct {
	// source returns the KeySource a SecurityGroup has now, nil for none.
	source func(group string) security.KeySource

	mu      sync.Mutex
	records map[nonceKey]*nonceRecord
	senders map[nonceKey]*nonceSender
	// order are the keys of the records of a table, the one that took a
	// message least recently first.
	order     map[nonceTable]*list.List
	lastSweep time.Time
}

func newNonceTracker(source func(group string) security.KeySource) *nonceTracker {
	return &nonceTracker{
		source:  source,
		records: map[nonceKey]*nonceRecord{},
		senders: map[nonceKey]*nonceSender{},
		order:   map[nonceTable]*list.List{},
	}
}

// nonceSequence returns the SequenceNumber of the MessageNonce of a
// received message secured with a policy whose nonce has the layout of
// Table 156.
func nonceSequence(h *message.SecurityHeader, p security.Policy) (uint32, bool) {
	if h == nil || !h.Signed || len(h.MessageNonce) != security.MessageNonceLength {
		return 0, false
	}
	if p == nil || (p.URI() != security.PolicyURIAes128CTR && p.URI() != security.PolicyURIAes256CTR) {
		return 0, false
	}
	return binary.LittleEndian.Uint32(h.MessageNonce[4:]), true
}

// accept checks the sequence number seq of a message verified with the
// keys of ks under key, received at now, and records it if it is newer
// than the last one (Part 14 §7.2.3: newer if less than 2^30 ahead; the
// same and older numbers, less than 2^30 behind, are ignored). A record is
// discarded after expiry without a message taken from its sender, under any
// token (expiry 0: never), and when its token is no longer in the KeySource.
//
// A number 2^30 or more away from the last one is invalid by §7.2.3. A
// sender that counts its messages under one token does not produce one
// before its 2^30th message, and a copy of an earlier message is older or
// the same: such a number means that the sender's MessageNonces are not a
// sequence (random, as a sender that does not implement Table 156 makes
// them). Its messages are taken and no longer checked under this record,
// instead of ignoring three quarters of them.
//
// A message of a new sender is ignored while its table is full of records that
// still count: none is given up for it, as a copy of a message of its sender would
// then be taken again.
//
// The KeySources are application code: they are asked without t.mu, and a
// record is dropped only if it did not take a message meanwhile.
func (t *nonceTracker) accept(key nonceKey, ks security.KeySource, seq uint32, expiry time.Duration, now time.Time) bool {
	if t == nil {
		return true
	}
	t.mu.Lock()
	sweep := now.Sub(t.lastSweep) >= nonceSweepInterval || now.Before(t.lastSweep)
	if sweep {
		t.lastSweep = now
	}
	t.mu.Unlock()
	if sweep {
		t.sweep(now)
	}
	for range nonceRoomTries {
		ok, done := t.acceptOnce(key, ks, seq, expiry, now)
		if done {
			return ok
		}
	}
	// The oldest record of the table took messages while it was checked:
	// it counts.
	return false
}

// nonceRoomTries bounds the checks of the oldest record of a full table for
// one message.
const nonceRoomTries = 4

// acceptOnce is one attempt of accept; done is false when the oldest record of
// a full table was checked and changed meanwhile.
func (t *nonceTracker) acceptOnce(key nonceKey, ks security.KeySource, seq uint32, expiry time.Duration, now time.Time) (ok, done bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	r := t.records[key]
	if r != nil && t.expiredLocked(key, r, now) {
		t.removeLocked(key)
		r = nil
	}
	if r == nil {
		switch room, old := t.roomLocked(key.table(), now); {
		case old != nil:
			// Asked without the lock, then dropped if it did not
			// change.
			oldKey, last, gen := old.key, old.r.ks, old.r.gen
			held := t.heldUnlocked(oldKey, last)
			if x := t.records[oldKey]; t.records[key] != nil || x != old.r || x.gen != gen {
				// The sender, or the oldest record, took a message
				// meanwhile: checked again.
				return false, false
			}
			if !held {
				// One record is dropped for a message: a table over
				// its limit (mergedNonces) stays full.
				t.removeLocked(oldKey)
			}
			if t.fullLocked(key.table()) {
				return false, true
			}
			return false, false
		case !room:
			return false, true
		}
		r = t.addLocked(key)
	} else {
		switch d := seq - r.last; {
		case r.unchecked:
		case d == 0 || d > 1<<32-nonceWindow:
			return false, true
		case d >= nonceWindow:
			r.unchecked = true
		}
		t.order[key.table()].MoveToBack(r.elem)
	}
	r.last, r.accepted, r.expiry, r.ks = seq, now, expiry, ks
	r.gen++
	t.senders[key.of()].accepted = now
	return true, true
}

// fullLocked reports whether a table has no room for a record.
func (t *nonceTracker) fullLocked(tab nonceTable) bool {
	o := t.order[tab]
	return o != nil && o.Len() >= tab.limit()
}

// heldUnlocked is held, called with t.mu held, which it releases meanwhile.
// t.mu is held again when it returns, also when the KeySource panics.
func (t *nonceTracker) heldUnlocked(key nonceKey, last security.KeySource) bool {
	t.mu.Unlock()
	defer t.mu.Lock()
	return t.held(key, last)
}

// oldestRecord is the record that took a message least recently in a full
// table, which counts unless its token left its KeySource.
type oldestRecord struct {
	key nonceKey
	r   *nonceRecord
}

// roomLocked reports whether a table has room for a record. In a full one the
// record that took a message least recently is dropped if it expired;
// otherwise it is returned, to be checked without the lock (held).
func (t *nonceTracker) roomLocked(tab nonceTable, now time.Time) (bool, *oldestRecord) {
	o := t.order[tab]
	if o == nil || o.Len() < tab.limit() {
		return true, nil
	}
	key := o.Front().Value.(nonceKey)
	r := t.records[key]
	if !t.expiredLocked(key, r, now) {
		return false, &oldestRecord{key: key, r: r}
	}
	t.removeLocked(key)
	return o.Len() < tab.limit(), nil
}

// addLocked adds a record, the last one of its table.
func (t *nonceTracker) addLocked(key nonceKey) *nonceRecord {
	tab := key.table()
	r := &nonceRecord{}
	t.records[key] = r
	s := t.senders[key.of()]
	if s == nil {
		s = &nonceSender{}
		t.senders[key.of()] = s
	}
	s.records++
	if t.order[tab] == nil {
		t.order[tab] = list.New()
	}
	r.elem = t.order[tab].PushBack(key)
	return r
}

// mergedNonces returns a tracker with the records of several, the number of a
// record several of them have being the newest one. It has all of them, also more
// than the limit of a table.
func mergedNonces(source func(group string) security.KeySource, trackers []*nonceTracker) *nonceTracker {
	records := map[nonceKey]nonceRecord{}
	for _, t := range trackers {
		t.mu.Lock()
		for k, r := range t.records {
			m, ok := records[k]
			if !ok {
				records[k] = *r
				continue
			}
			if r.last-m.last < 1<<31 {
				m.last, m.ks, m.expiry = r.last, r.ks, r.expiry
			}
			if r.accepted.After(m.accepted) {
				m.accepted = r.accepted
			}
			m.unchecked = m.unchecked && r.unchecked
			records[k] = m
		}
		t.mu.Unlock()
	}
	keys := slices.SortedFunc(maps.Keys(records), func(a, b nonceKey) int {
		return records[a].accepted.Compare(records[b].accepted)
	})
	n := newNonceTracker(source)
	for _, k := range keys {
		x := records[k]
		r := n.addLocked(k)
		r.ks, r.last, r.accepted, r.expiry, r.unchecked = x.ks, x.last, x.accepted, x.expiry, x.unchecked
		n.senders[k.of()].accepted = x.accepted
	}
	return n
}

// expiredLocked tells whether the sender of a record was silent for its expiry.
func (t *nonceTracker) expiredLocked(key nonceKey, r *nonceRecord, now time.Time) bool {
	return r.expiry > 0 && now.Sub(t.senders[key.of()].accepted) >= r.expiry
}

func (t *nonceTracker) removeLocked(key nonceKey) {
	tab := key.table()
	t.order[tab].Remove(t.records[key].elem)
	if t.order[tab].Len() == 0 {
		delete(t.order, tab)
	}
	delete(t.records, key)
	s := t.senders[key.of()]
	if s.records--; s.records == 0 {
		delete(t.senders, key.of())
	}
}

// sweep drops the records whose token left the KeySource of their group, or
// the last one it had (a token the keys of which are gone verifies no message
// any more, and a new token starts its sequence at 1), and the expired ones.
// The KeySources are asked without t.mu; a record that took a message
// meanwhile stays.
func (t *nonceTracker) sweep(now time.Time) {
	type check struct {
		key  nonceKey
		r    *nonceRecord
		last security.KeySource
		gen  uint64
	}
	var checks []check
	t.mu.Lock()
	for k, r := range t.records {
		if t.expiredLocked(k, r, now) {
			t.removeLocked(k)
			continue
		}
		if now.Sub(r.accepted) < nonceTokenCheck {
			continue
		}
		checks = append(checks, check{key: k, r: r, last: r.ks, gen: r.gen})
	}
	t.mu.Unlock()
	sources := map[string]security.KeySource{}
	var gone []check
	for _, c := range checks {
		ks, ok := sources[c.key.group]
		if !ok {
			ks = t.sourceOf(c.key.group)
			sources[c.key.group] = ks
		}
		if !heldBy(c.key, ks, c.last) {
			gone = append(gone, c)
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, c := range gone {
		if x := t.records[c.key]; x == c.r && x.gen == c.gen {
			t.removeLocked(c.key)
		}
	}
}

// sourceOf returns the KeySource a SecurityGroup has now, nil for none. It
// calls application code: t.mu is not held.
func (t *nonceTracker) sourceOf(group string) security.KeySource {
	if t.source == nil {
		return nil
	}
	return t.source(group)
}

// held reports whether the KeySource of the group of a record, or last, the
// last one it had, has its token. t.mu is not held.
func (t *nonceTracker) held(key nonceKey, last security.KeySource) bool {
	return heldBy(key, t.sourceOf(key.group), last)
}

// heldBy reports whether ks, or last if it is nil, has the token of key. It
// calls application code: no lock is held.
func heldBy(key nonceKey, ks, last security.KeySource) bool {
	if ks == nil {
		ks = last
	}
	keys, err := ks.KeysForToken(key.token)
	if errors.Is(err, security.ErrKeyExpired) {
		// Still held: SetKeys may make it usable again.
		return true
	}
	return err == nil && keys != nil
}

// len returns the number of records.
func (t *nonceTracker) len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.records)
}

// ungatedSource returns the KeySource of a SecurityGroup without its restart
// gate, nil for none: which tokens it holds does not depend on the gate.
func (p *PubSub) ungatedSource(securityGroupID string) security.KeySource {
	ks, _, _ := p.sourceOf(securityGroupID)
	if ks == nil {
		return nil
	}
	return safeSource{p: p, ks: p.isolated(ks, securityGroupID)}
}

func publisherKey(id message.PublisherID) (string, message.PublisherIDType) {
	return id.String(), id.Type
}

// freshNonce applies the MessageNonce sequence check to a received secured
// UADP NetworkMessage (a chunk too) verified with the keys of keyGroup. It
// returns false, and counts the message, if the message is to be ignored. used is
// the KeySource its decoder had: the one of the group may be another one by now, or
// none.
// expiry is how long the record of the sender stays without a message it
// took: two MessageReceiveTimeouts of the readers for DataSetMessages, the
// time after which §7.2.3 discards the sequence records.
func (p *PubSub) freshNonce(c *connection, gen uint64, nm *message.NetworkMessage, used *usedKeys, expiry time.Duration, now time.Time) bool {
	if nm == nil || used == nil {
		return true
	}
	seq, ok := nonceSequence(nm.Security, used.policy)
	if !ok {
		return true
	}
	key := nonceKey{kind: nonceDataSet, token: nm.Security.SecurityTokenID, group: used.group, keys: fingerprint(used.keys)}
	if nm.UADPMask&ua.UADPNetworkMessageContentMaskPublisherID != 0 {
		key.sender, key.senderT = publisherKey(nm.PublisherID)
	}
	if nm.UADPMask&ua.UADPNetworkMessageContentMaskGroupHeader != 0 && nm.UADPMask&ua.UADPNetworkMessageContentMaskWriterGroupID != 0 {
		key.hasWG, key.wg = true, nm.GroupHeader.WriterGroupID
	} else {
		var b []byte
		for _, m := range nm.Messages {
			if m != nil {
				b = binary.LittleEndian.AppendUint16(b, m.DataSetWriterID)
			}
		}
		key.writers = string(b)
	}
	tracker := c.nonces
	request := false
	if a := nm.Action; a != nil {
		expiry = 0
		if a.Type == message.ActionRequest {
			request, tracker = true, c.requests
			key.kind = nonceActionRequest
			key.sender, key.senderT = "", 0
			if r := a.RequestorID; r != nil {
				key.sender, key.senderT = publisherKey(*r)
			} else {
				// Without a RequestorId the requests of several
				// Requestors cannot be told apart by sender.
				key.corr, key.single = string(a.CorrelationData), true
			}
		} else {
			key.kind = nonceActionResponse
		}
	}
	if tracker.accept(key, used.ungated(), seq, expiry, now) {
		return true
	}
	if request {
		p.refusedAction(DropReplay, c, nil, nm, nil, used.group)
	} else {
		p.dropped(DropReplay, c, nil, nm, 0, used.group)
	}
	p.lock()
	if c.gen == gen {
		c.ctr.NonceSequenceDiscards++
		if request {
			c.ctr.ActionRequestsRejected++
		}
	}
	p.unlock()
	p.log.Debug("pubsub: secured message ignored, its MessageNonce sequence number is not newer, or there are too many senders or their records took messages while checked", "connection", c.name, "sequence", seq, "token", key.token)
	return false
}

// maxRequestRecords bounds the removed connections whose records of
// ActionRequests are kept; those removed first make room for new ones.
const maxRequestRecords = 256

// requestRecord are the MessageNonces of the ActionRequests that a connection
// which was removed received for its PublisherId.
type requestRecord struct {
	url, name string
	pub       string
	pubType   message.PublisherIDType
	nonces    *nonceTracker
}

func (c *connection) requestRecord() requestRecord {
	r := requestRecord{url: c.url, name: c.name, nonces: c.requests}
	r.pub, r.pubType = publisherKey(c.pubID)
	return r
}

// requestRecords are the records of ActionRequests of the connections that were
// removed, for those that are added again or in their place: they are kept as
// long as the token is held, also when a change of a configuration removes a
// connection and adds it with another name or address. A connection that was
// added again may have the records of one that is kept here. They are guarded by
// PubSub.mu.
type requestRecords []requestRecord

func (s *requestRecords) keep(c *connection) {
	if !c.hasPub {
		return // answers no ActionRequests
	}
	k := c.requestRecord()
	*s = slices.DeleteFunc(*s, func(r requestRecord) bool {
		return r.url == k.url && r.name == k.name && r.pub == k.pub && r.pubType == k.pubType
	})
	if len(*s) >= maxRequestRecords {
		*s = slices.Delete(*s, 0, 1)
	}
	*s = append(*s, k)
}

// take returns the records a new connection starts with: those of the removed
// ones with its PublisherId that had its address or its name, else of all with
// its PublisherId. Connections at the same time, conns, have records of their
// own: a Requestor may number its requests to each.
func (s *requestRecords) take(c *connection, conns []*connection, source func(string) security.KeySource) *nonceTracker {
	k := c.requestRecord()
	var all, near []int
	for i, r := range *s {
		if r.pub != k.pub || r.pubType != k.pubType {
			continue
		}
		all = append(all, i)
		if r.url == k.url || r.name == k.name {
			near = append(near, i)
		}
	}
	if len(near) == 0 {
		near = all
	}
	var trackers []*nonceTracker
	for _, i := range near {
		if t := (*s)[i].nonces; !slices.Contains(trackers, t) {
			trackers = append(trackers, t)
		}
	}
	if len(trackers) == 1 && !slices.ContainsFunc(conns, func(x *connection) bool { return x.requests == trackers[0] }) {
		return trackers[0]
	}
	t := mergedNonces(source, trackers)
	for _, i := range near {
		(*s)[i].nonces = t
	}
	return t
}
