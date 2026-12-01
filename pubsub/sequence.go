// SPDX-License-Identifier: MIT

package pubsub

import (
	"slices"
	"sync/atomic"

	"github.com/otfabric/go-opcua/pubsub/message"
)

// maxSequenceRecords bounds the sequence numbers kept of removed writers and
// groups; those removed first make room for new ones.
const maxSequenceRecords = 4096

// groupSequences are the sequence numbers of a WriterGroup: that of its next
// NetworkMessage, which belongs to the publish cycle. "The SequenceNumber starts
// at 0" (Part 14 §7.2.3).
type groupSequences struct {
	nm atomic.Uint32

	// pubMu serialises the publish cycles, the last one of a group that was
	// removed with those of the group that goes on with its numbers. The
	// nonces are shared with the discovery announcements, which are sent
	// from the receive loop, and the action responses; actMu serialises the
	// encoding and sending of the action responses. The messages go out in
	// the order of their numbers.
	pubMu, actMu chanMutex
}

func newGroupSequences() *groupSequences {
	s := &groupSequences{}
	s.pubMu.init()
	s.actMu.init()
	return s
}

// next is the SequenceNumber of the next NetworkMessage.
func (s *groupSequences) next() uint16 { return uint16(s.nm.Load()) }

// nextAnnouncement is the SequenceNumber of the next discovery announcement,
// "incremented by exactly one, for each discovery announcement sent in the scope
// of a PublisherId" (Part 14 §7.2.4.6.3 Table 168): the connections of a
// PublisherId share it.
func (c *connection) nextAnnouncement() uint16 { return uint16(c.annSeq.Add(1) - 1) }

// sequenceKey identifies a DataSetWriter or a WriterGroup of a publisher to its
// subscribers, whatever the configuration calls it, or without an url the
// publisher or the MessageNonces of a WriterGroup. These are numbered per key
// (Part 14 §7.2.4.4.3.2 Table 156), so that a group of another SecurityGroup is
// another one, and one at another address is not.
type sequenceKey struct {
	url, pub      string
	pubType       message.PublisherIDType
	writer        bool
	id            uint16
	securityGroup string
}

func (g *writerGroup) sequenceKey() sequenceKey {
	k := sequenceKey{url: g.conn.url, id: g.cfg.WriterGroupID, securityGroup: g.cfg.SecurityGroupID}
	k.pub, k.pubType = publisherKey(g.conn.pubID)
	return k
}

func (w *dataSetWriter) sequenceKey() sequenceKey {
	k := w.group.sequenceKey()
	k.writer, k.id, k.securityGroup = true, w.cfg.DataSetWriterID, ""
	return k
}

type sequenceRecord struct {
	n     uint64 // when it was kept
	seq   uint32 // the next of a writer
	group *groupSequences
	ann   *atomic.Uint32 // the announcements of a PublisherId
	nonce *nonceCounter  // the MessageNonces of a group
}

// sequenceRecords are the sequence numbers of the writers, groups and publishers
// that were removed, for those that are added again: a change of a configuration removes
// and adds components, and "every time a new message is sent the sequence
// number is incremented by exactly one" (Part 14 §7.2.3). The rule for a
// Publisher "not able to continue from the last used SequenceNumber" is for one
// that restarted. The records are guarded by PubSub.mu.
type sequenceRecords struct {
	n       uint64
	records map[sequenceKey]sequenceRecord
}

func (s *sequenceRecords) keep(k sequenceKey, r sequenceRecord) {
	if s.records == nil {
		s.records = map[sequenceKey]sequenceRecord{}
	}
	if _, ok := s.records[k]; !ok && len(s.records) >= maxSequenceRecords {
		var oldest sequenceKey
		n := s.n
		for x, v := range s.records {
			if v.n < n {
				oldest, n = x, v.n
			}
		}
		delete(s.records, oldest)
	}
	r.n = s.n
	s.n++
	s.records[k] = r
}

// take returns the record of k and forgets it.
func (s *sequenceRecords) take(k sequenceKey) sequenceRecord {
	r := s.records[k]
	delete(s.records, k)
	return r
}

// keepWriter keeps the sequence number of a writer that is removed. One that is
// added again without a record starts at 0.
func (s *sequenceRecords) keepWriter(w *dataSetWriter) {
	if w.seq != 0 {
		s.keep(w.sequenceKey(), sequenceRecord{seq: w.seq})
	}
}

// keepGroup keeps the sequence numbers of a group that is removed. Its last
// publish cycle may still count on.
func (s *sequenceRecords) keepGroup(g *writerGroup) {
	s.keep(g.sequenceKey(), sequenceRecord{group: g.seqs})
}

// announcementKey is the key of the announcements of the PublisherId of c.
func (c *connection) announcementKey() sequenceKey {
	var k sequenceKey
	k.pub, k.pubType = publisherKey(c.pubID)
	return k
}

// announcementSequence returns the sequence number of the announcements of a new
// connection: that of the application if it has the default PublisherId. p.mu is
// held.
func (p *PubSub) announcementSequence(c *connection) *atomic.Uint32 {
	if samePublisher(c.pubID, p.defaultPub, encUADP) {
		return p.appSeq
	}
	return p.seqs.takeAnnouncements(c, p.conns)
}

// keepAnnouncements keeps the sequence number of the announcements of a
// PublisherId whose last connection is removed. The connection is not in conns.
func (s *sequenceRecords) keepAnnouncements(c *connection, conns []*connection) {
	if !slices.ContainsFunc(conns, func(x *connection) bool { return x.annSeq == c.annSeq }) && c.annSeq.Load() != 0 {
		s.keep(c.announcementKey(), sequenceRecord{ann: c.annSeq})
	}
}

// takeAnnouncements returns the sequence number of the announcements of a new
// connection.
func (s *sequenceRecords) takeAnnouncements(c *connection, conns []*connection) *atomic.Uint32 {
	k := c.announcementKey()
	for _, x := range conns {
		if x.announcementKey() == k {
			return x.annSeq
		}
	}
	if r := s.take(k); r.ann != nil {
		return r.ann
	}
	return new(atomic.Uint32)
}

// nonceSequenceKey is the key of the MessageNonces of the group.
func (g *writerGroup) nonceSequenceKey() sequenceKey {
	k := g.sequenceKey()
	k.url = ""
	return k
}

// liveNonces returns the MessageNonces of the groups with the key k, nil without
// one.
func liveNonces(k sequenceKey, conns []*connection) *nonceCounter {
	for _, c := range conns {
		for _, g := range c.wgs {
			if g.nonceSequenceKey() == k {
				return g.nonces
			}
		}
	}
	return nil
}

// keepNonces keeps the MessageNonces of a secured group that is removed, unless
// another group goes on with them. The group is not in conns.
func (s *sequenceRecords) keepNonces(g *writerGroup, conns []*connection) {
	if k := g.nonceSequenceKey(); k.securityGroup != "" && liveNonces(k, conns) == nil {
		s.keep(k, sequenceRecord{nonce: g.nonces})
	}
}

// takeNonces returns the MessageNonces of a new group, which is not in conns:
// those of the groups with its PublisherId, WriterGroupId and SecurityGroupId,
// at any address, that are there or were removed.
func (s *sequenceRecords) takeNonces(g *writerGroup, conns []*connection) *nonceCounter {
	k := g.nonceSequenceKey()
	if n := liveNonces(k, conns); n != nil {
		return n
	}
	if r := s.take(k); r.nonce != nil {
		return r.nonce
	}
	return &nonceCounter{}
}

// takeGroup returns the sequence numbers a new group starts with.
func (s *sequenceRecords) takeGroup(g *writerGroup) *groupSequences {
	if r := s.take(g.sequenceKey()); r.group != nil {
		return r.group
	}
	return newGroupSequences()
}
