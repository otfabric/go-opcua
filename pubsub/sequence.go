// SPDX-License-Identifier: MIT

package pubsub

import (
	"sync/atomic"

	"github.com/otfabric/go-opcua/pubsub/message"
)

// maxSequenceRecords bounds the sequence numbers kept of removed writers and
// groups; those removed first make room for new ones.
const maxSequenceRecords = 4096

// groupSequences are the sequence numbers of a WriterGroup: that of its next
// NetworkMessage, which belongs to the publish cycle, and those of its
// MessageNonces. "The SequenceNumber starts at 0" (Part 14 §7.2.3).
type groupSequences struct {
	nm     atomic.Uint32
	nonces nonceCounter
}

// next is the SequenceNumber of the next NetworkMessage.
func (s *groupSequences) next() uint16 { return uint16(s.nm.Load()) }

// nextAnnouncement is the SequenceNumber of the next discovery announcement of
// a connection, "incremented by exactly one, for each discovery announcement"
// (Part 14 §7.2.4.6.3 Table 168).
func (c *connection) nextAnnouncement() uint16 { return uint16(c.annSeq.Add(1) - 1) }

// sequenceKey identifies a DataSetWriter or a WriterGroup of a publisher to its
// subscribers, whatever the configuration calls it. The MessageNonces of a
// group are numbered per key (Part 14 §7.2.4.4.3.2 Table 156), so that a group
// of another SecurityGroup is another one.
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
}

// sequenceRecords are the sequence numbers of the writers and groups that were
// removed, for those that are added again: a change of a configuration removes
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

// takeGroup returns the sequence numbers a new group starts with.
func (s *sequenceRecords) takeGroup(g *writerGroup) *groupSequences {
	if r := s.take(g.sequenceKey()); r.group != nil {
		return r.group
	}
	return &groupSequences{}
}
