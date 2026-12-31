// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/otfabric/go-opcua/pubsub/jsonmsg"
	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/pubsub/uadp"
	"github.com/otfabric/go-opcua/ua"
)

// streamKey identifies the DataSetMessages of one writer as a reader sees
// them.
type streamKey struct {
	pub string
	pt  message.PublisherIDType
	wg  uint16
	dsw uint16
}

// stream is what a reader keeps per writer: the sequence number and the
// fields of the last key frame with the deltas merged onto them.
type stream struct {
	hasSeq bool
	seq    uint32
	fields []*ua.DataValue
	key    bool
	// bytes is the memory of the values of fields (dataSetSize).
	bytes int
	// seen is when the stream last had a message, accepted when it last
	// took one. Two MessageReceiveTimeouts after accepted the sequence
	// number is expired: the writer may have restarted its sequence
	// numbers meanwhile (see processDSM).
	seen     time.Time
	accepted time.Time
}

// maxReaderStreams bounds the streams a reader keeps: a reader that does
// not filter on PublisherId, WriterGroupId or DataSetWriterId would else
// keep one for every identity a sender makes up. The least recently seen
// stream makes room for a new one.
const maxReaderStreams = 1024

// staleWindow is how far behind the last sequence number a message may be,
// after a MessageReceiveTimeout, and still count as a late copy of an old
// message rather than the start of a restarted publisher.
const staleWindow = 16

// readerSnap is the filter of a running reader, copied for the decoder
// callbacks that run outside the lock.
type readerSnap struct {
	r         *dataSetReader
	pub       message.PublisherID
	hasPub    bool
	wgid      uint16
	dswid     uint16
	mode      ua.MessageSecurityMode
	groupID   string
	topic     string
	metaTopic string
	// timeout is the MessageReceiveTimeout of the reader.
	timeout time.Duration
	// groupVersion, nmNumber, dsOffset and classID are those of a UADP
	// reader.
	groupVersion uint32
	nmNumber     uint16
	dsOffset     uint16
	classID      *ua.GUID
}

func (p *PubSub) snapshotReaders(c *connection) []readerSnap {
	var out []readerSnap
	for _, g := range c.rgs {
		if g.state != ua.PubSubStateOperational {
			continue
		}
		for _, r := range g.readers {
			if !r.running {
				continue
			}
			s := readerSnap{r: r, pub: r.pub, hasPub: r.hasPub, wgid: r.cfg.WriterGroupID, dswid: r.cfg.DataSetWriterID, mode: r.mode, groupID: r.groupID, timeout: r.timeout,
				groupVersion: r.groupVersion, nmNumber: r.nmNumber, dsOffset: r.dsOffset, classID: r.classID}
			if r.brokerTS != nil {
				s.topic, s.metaTopic = r.brokerTS.QueueName, r.brokerTS.MetaDataQueueName
			}
			out = append(out, s)
		}
	}
	return out
}

// samePublisher compares PublisherIds: "PublisherIds are only equal if they
// have the same DataTypes and equal values" (Part 14 §7.2.4.4.2 Table 154). The
// JSON mapping carries them as strings (§7.2.5.3): there the values
// decide.
func samePublisher(a, b message.PublisherID, enc encoding) bool {
	if enc == encJSON {
		return a.String() == b.String()
	}
	return a.Equal(b)
}

// pubOf returns the PublisherId of a DataSetMessage: its own (JSON) or the
// one of the NetworkMessage, if the message carries one.
func pubOf(nm *message.NetworkMessage, dsm *message.DataSetMessage) (message.PublisherID, bool) {
	if dsm != nil && dsm.PublisherID != nil {
		return *dsm.PublisherID, true
	}
	if nm.UADPMask&ua.UADPNetworkMessageContentMaskPublisherID != 0 || nm.JSONMask&ua.JSONNetworkMessageContentMaskPublisherID != 0 {
		return nm.PublisherID, true
	}
	return message.PublisherID{}, false
}

// wgOf returns the WriterGroupId of a UADP NetworkMessage, if it has one.
func wgOf(nm *message.NetworkMessage) (uint16, bool) {
	m := nm.UADPMask
	if m&ua.UADPNetworkMessageContentMaskGroupHeader != 0 && m&ua.UADPNetworkMessageContentMaskWriterGroupID != 0 {
		return nm.GroupHeader.WriterGroupID, true
	}
	return 0, false
}

// numberOf returns the NetworkMessageNumber of a UADP NetworkMessage. The
// field "is required if more than one NetworkMessage is needed to transfer all
// DataSets of the group" (Part 14 §6.3.1.1.4 Table 97): without it the
// NetworkMessage is the only one, number 1 (§6.3.1.3.4).
func numberOf(nm *message.NetworkMessage) uint16 {
	m := nm.UADPMask
	if m&ua.UADPNetworkMessageContentMaskGroupHeader != 0 && m&ua.UADPNetworkMessageContentMaskNetworkMessageNumber != 0 {
		return nm.GroupHeader.NetworkMessageNumber
	}
	return 1
}

// hasPayloadHeader reports whether a UADP NetworkMessage has a PayloadHeader.
func hasPayloadHeader(nm *message.NetworkMessage) bool {
	return nm.UADPMask&ua.UADPNetworkMessageContentMaskPayloadHeader != 0
}

// version tells whether a UADP NetworkMessage has the GroupVersion a reader
// expects (Part 14 §6.3.1.4.1), 0 for any. One without the field is not of a
// version the reader knows.
func (s *readerSnap) version(nm *message.NetworkMessage, enc encoding) bool {
	if enc != encUADP || s.groupVersion == 0 || nm.Type != message.NetworkMessageDataSet {
		return true
	}
	return groupVersionOf(nm) == s.groupVersion
}

// groupVersionOf returns the GroupVersion of a UADP NetworkMessage, 0 if it has
// none.
func groupVersionOf(nm *message.NetworkMessage) uint32 {
	m := nm.UADPMask
	if m&ua.UADPNetworkMessageContentMaskGroupHeader != 0 && m&ua.UADPNetworkMessageContentMaskGroupVersion != 0 {
		return nm.GroupHeader.GroupVersion
	}
	return 0
}

// topicMatch matches an MQTT topic against a filter with + and #.
func topicMatch(filter, topic string) bool {
	if filter == topic {
		return true
	}
	f := strings.Split(filter, "/")
	t := strings.Split(topic, "/")
	for i, part := range f {
		if part == "#" {
			return true
		}
		if i >= len(t) {
			return false
		}
		if part != "+" && part != t[i] {
			return false
		}
	}
	return len(f) == len(t)
}

// matches tells whether a reader takes a DataSetMessage (dsm nil: any
// message of the NetworkMessage header).
func (s *readerSnap) matches(nm *message.NetworkMessage, dsm *message.DataSetMessage, enc encoding, topic string) bool {
	if s.topic != "" && topic != "" && !topicMatch(s.topic, topic) && (s.metaTopic == "" || !topicMatch(s.metaTopic, topic)) {
		return false
	}
	if s.hasPub {
		id, ok := pubOf(nm, dsm)
		if !ok {
			// A JSON NetworkMessage without header may still carry the
			// PublisherId in its DataSetMessages.
			if enc != encJSON || dsm != nil {
				return false
			}
		} else if !samePublisher(id, s.pub, enc) {
			return false
		}
	}
	if nm.Type != message.NetworkMessageDataSet {
		// Announcements have no group header and describe writers by
		// themselves.
		return true
	}
	if s.wgid != 0 && enc == encUADP {
		wg, ok := wgOf(nm)
		if !ok || wg != s.wgid {
			return false
		}
	}
	if s.classID != nil && enc == encUADP &&
		(nm.UADPMask&ua.UADPNetworkMessageContentMaskDataSetClassID == 0 || !sameGUID(nm.DataSetClassID, s.classID)) {
		// The "DataSet class related filter" (Part 14 §6.3.1.4.4).
		return false
	}
	if s.nmNumber != 0 && enc == encUADP && (nm.Chunk == nil || !hasPayloadHeader(nm)) && numberOf(nm) != s.nmNumber {
		// The chunks of a DataSetMessage have numbers of their own:
		// their PayloadHeader says whose it is.
		return false
	}
	if s.dswid != 0 {
		if dsm != nil {
			return dsm.DataSetWriterID == 0 || dsm.DataSetWriterID == s.dswid
		}
		if len(nm.Messages) == 0 {
			return true
		}
		for _, m := range nm.Messages {
			if m.DataSetWriterID == 0 || m.DataSetWriterID == s.dswid {
				return true
			}
		}
		return false
	}
	return true
}

// receive handles a message received on a connection.
func (p *PubSub) receive(c *connection, gen uint64, m *transport.Message) {
	p.receiveOn(c, gen, m, atAddress, nil)
}

// receiveOn handles a message received on a connection, at its address or a
// DiscoveryAddress, or at rc, the Address of its readers, nil for the others.
func (p *PubSub) receiveOn(c *connection, gen uint64, m *transport.Message, at receivePlace, rc *addressReceiver) {
	var enc encoding
	var encErr error
	if isGzipped(m) {
		limit := p.opts.inflateLimit
		if limit <= 0 {
			limit = DefaultJSONDecompressionLimit
		}
		var dm *transport.Message
		if dm, encErr = decompress(m, limit); encErr == nil {
			m = dm
		}
	}
	if encErr == nil {
		enc, encErr = messageEncoding(m)
	}
	probe, announced := false, false
	if encErr == nil && enc == encUADP {
		t, chunk, err := uadp.PeekType(m.Payload)
		probe = err == nil && !chunk && t == message.NetworkMessageDiscoveryRequest
		announced = err == nil && t == message.NetworkMessageDiscoveryResponse
	}
	reasm := c.reasm
	if rc != nil {
		if encErr == nil && (probe || rc.auth == (brokerAuth{}) && isActionMessage(enc, m)) {
			return // for the Address of a connection
		}
		reasm = rc.reasm
	}
	if encErr == nil && !probe && isActionMessage(enc, m) {
		p.receiveAction(c, gen, enc, m, rc, false)
		return
	}
	if rc == nil && encErr == nil && !probe && isAnnouncement(enc, m) && p.receiveAnnouncement(c, gen, enc, m) {
		return
	}
	p.lock()
	if c.gen != gen {
		p.unlock()
		return
	}
	snap := slices.DeleteFunc(p.snapshotReaders(c), func(s readerSnap) bool {
		if rc != nil {
			return s.r.at != rc.at || s.r.auth != rc.auth
		}
		// The announcements are for all readers.
		return s.r.at != (receiveAddress{}) && !announced || s.r.auth != (brokerAuth{})
	})
	if len(snap) == 0 && !probe {
		// A publisher listening for probes on its address hears its
		// own messages as well.
		p.unlock()
		return
	}
	c.ctr.NetworkMessagesReceived++
	c.ctr.BytesReceived += uint64(len(m.Payload))
	p.unlock()
	if probe {
		p.handleProbe(c, gen, m.Payload, at)
		return
	}
	recv := m.Received
	if recv.IsZero() {
		recv = time.Now()
	}
	if encErr != nil {
		p.decodeFailed(c, gen, snap, nil, encErr, nil, "", 0)
		return
	}
	if enc == encJSON {
		// The JSON mapping has no message security: its messages are
		// only for the readers that require none.
		n := 0
		for _, s := range snap {
			if s.mode <= ua.MessageSecurityModeNone {
				snap[n] = s
				n++
			}
		}
		if n == 0 {
			p.decodeFailed(c, gen, snap, nil, fmt.Errorf("%w: unsecured JSON message, the readers require message security", uadp.ErrSecurityMode), nil, "", 0)
			return
		}
		snap = snap[:n]
	}
	cd := p.codecs(enc)
	// keyGroup is the SecurityGroup whose keys verified the message, tried are
	// those whose keys did not, and used is the KeySource of keyGroup.
	var keyGroup string
	var tried []string
	var used *usedKeys
	// hdr are the readers whose filter the header of the message matched,
	// for the diagnostics.
	var hdr []*readerSnap
	// cur are those of them that expect its GroupVersion; head is the header.
	var cur []readerSnap
	var head *message.NetworkMessage
	// positions are the readers of the positions of opts.Layout.
	var positions []*readerSnap
	// failed are the readers of DataSetMessages that could not be decoded
	// beside others, with the first error.
	// failure has the DataSetWriterId of its DataSetMessage, for the
	// SecurityObserver.
	var failed []*readerSnap
	var failure struct {
		err   error
		dswid uint16
	}
	opts := &decodeOptions{Indexes: c.indexes}
	opts.DecodeOptions = uadp.DecodeOptions{
		RawDataTypes: c.rawTypes,
		Accept: func(h *message.NetworkMessage) bool {
			head, hdr, cur = h, hdr[:0], cur[:0]
			for i := range snap {
				if snap[i].matches(h, nil, enc, m.Topic) {
					hdr = append(hdr, &snap[i])
					if snap[i].version(h, enc) {
						cur = append(cur, snap[i])
					}
				}
			}
			return len(hdr) > 0
		},
		// The decoder requires the least security a matching reader
		// requires and verifies with the keys of the secured ones in turn;
		// every reader then only takes what satisfies its own security
		// (readerSnap.secured).
		Security: func(h *message.NetworkMessage) (ua.MessageSecurityMode, security.KeySource, error) {
			mode := ua.MessageSecurityModeInvalid
			var ks security.KeySource
			keyGroup, used = "", nil
			for i := range snap {
				s := &snap[i]
				if !s.matches(h, nil, enc, m.Topic) {
					continue
				}
				if rm := max(s.mode, ua.MessageSecurityModeNone); mode == ua.MessageSecurityModeInvalid || rm < mode {
					mode = rm
				}
				if s.mode > ua.MessageSecurityModeNone && used == nil && !slices.Contains(tried, s.groupID) {
					if used = p.keysFor(s.groupID); used != nil {
						ks, keyGroup = used, s.groupID
					}
				}
			}
			return max(mode, ua.MessageSecurityModeNone), ks, nil
		},
		MetaData: func(pub message.PublisherID, wgid, dswid uint16) *ua.DataSetMetaDataType {
			if enc == encUADP {
				return p.lookupMetaData(cur, enc, pub, wgid, dswid, securityOf(head), keyGroup)
			}
			return p.lookupMetaData(snap, enc, pub, wgid, dswid, ua.MessageSecurityModeNone, "")
		},
		Layout: func(*message.NetworkMessage) []uadp.MessagePosition {
			var ps []uadp.MessagePosition
			ps, positions = p.layoutOf(cur, len(hdr) > len(cur))
			return ps
		},
		// A DataSetMessage that cannot be decoded costs the readers that
		// take it; "A Subscriber can skip DataSetMessages" it does not
		// expect (§7.2.4.5.2).
		MessageError: func(i int, dswid uint16, err error) {
			for j := range cur {
				s := &cur[j]
				switch {
				case positions != nil && s != positions[i] && (positions[i] != nil || s.dsOffset != 0):
				case positions == nil && s.dswid != 0 && s.dswid != dswid:
				default:
					failed = append(failed, s)
					if failure.err == nil {
						failure.err, failure.dswid = err, dswid
					}
				}
			}
		},
	}

	// With MQTT 5.0 the message says what it is (Part 14 §7.3.4.8).
	mt, _ := m.UserProperty(transport.UAMessageTypeProperty)
	isMeta := mt == transport.MessageTypeMetaData
	for i := range snap {
		if snap[i].metaTopic != "" && m.Topic != "" && topicMatch(snap[i].metaTopic, m.Topic) {
			isMeta = true
		}
	}
	if enc == encJSON && (isMeta || isJSONMetaData(m.Payload)) {
		md, err := cd.DecodeMetaData(m.Payload, opts)
		if err == nil {
			err = checkNetworkMetaData(md.MetaData)
		}
		if err != nil {
			p.decodeFailed(c, gen, snap, hdr, err, nil, "", 0)
			return
		}
		p.applyMetaData(c, gen, enc, md.PublisherID, md.DataSetWriterID, md.MetaData, ua.MessageSecurityModeNone, "")
		return
	}
	if enc == encJSON {
		// Headerless JSON messages: the writer follows from the topic.
		var only *readerSnap
		n := 0
		for i := range snap {
			if snap[i].topic != "" && m.Topic != "" && topicMatch(snap[i].topic, m.Topic) {
				only = &snap[i]
				n++
			}
		}
		if n == 1 {
			opts.DataSetWriterID = only.dswid
			if only.hasPub {
				pub := only.pub
				opts.PublisherID = &pub
			}
		}
	}
	nm, err := cd.Decode(m.Payload, opts)
	// The header of a message does not name its SecurityGroup, and several
	// readers may match it: the keys of each are tried.
	for first := err; isSecurityError(err) && used != nil && used.asked; {
		tried = append(tried, keyGroup)
		if nm, err = cd.Decode(m.Payload, opts); isSecurityError(err) {
			err = first
		}
	}
	// A secured announcement does not name the group it is for before it is
	// decrypted: it matches the readers of its publisher whatever their group
	// (readerSnap.matches), and one for a group without reader here is not a
	// failure.
	announcement := head != nil && head.Type == message.NetworkMessageDiscoveryResponse
	if announcement && isSecurityError(err) && securityOf(head) != ua.MessageSecurityModeNone {
		p.log.Debug("pubsub: announcement secured with other keys ignored", "connection", c.name, "error", err)
		return
	}
	if head != nil && head.Type == message.NetworkMessageDataSet && !isSecurityError(err) {
		p.heard(c, gen, hdr)
	}
	if err != nil {
		if errors.Is(err, uadp.ErrFiltered) {
			return
		}
		// Without a reader of its GroupVersion a message that passed the
		// security checks is of another layout, not malformed.
		old := head != nil && len(hdr) > len(cur) && !isSecurityError(err)
		if !old || len(cur) > 0 {
			p.decodeFailed(c, gen, snap, hdr, err, head, keyGroup, 0)
		}
		if old {
			p.groupVersionMismatch(c, gen, hdr, head, enc, keyGroup)
		}
		return
	}
	if nm.Action != nil && nm.Chunk == nil {
		// An action message isActionMessage did not recognise: a JSON
		// MessageType beyond the bytes it looks at or escaped, or an
		// MQTT 5.0 message type that says otherwise.
		if rc == nil || rc.auth != (brokerAuth{}) {
			p.receiveAction(c, gen, enc, m, rc, true)
		}
		return
	}
	if nm.Type == message.NetworkMessageDataSet && nm.Action == nil {
		// Part 14 §7.2.4.4.3.2: a secured message whose MessageNonce
		// sequence number is not newer than the last one of its sender
		// and token is ignored, before it is reassembled or delivered.
		var expiry time.Duration
		for _, s := range hdr {
			expiry = max(expiry, 2*s.timeout)
		}
		if p.opts.nonceForToken {
			expiry = 0
		}
		if !p.freshNonce(c, gen, nm, used, expiry, recv) {
			return
		}
		p.requestKeys(nm, keyGroup)
	}
	if nm.Chunk != nil {
		if nm, err = p.reassemble(c, gen, reasm, cd, nm, keyGroup, opts, recv); nm == nil {
			if err != nil {
				p.decodeFailed(c, gen, snap, hdr, err, head, keyGroup, 0)
			}
			return
		}
		if hasPayloadHeader(nm) {
			// The number of its last chunk is not that of the message.
			for i := range snap {
				snap[i].nmNumber = 0
			}
		}
	}
	if failure.err != nil {
		p.decodeFailed(c, gen, nil, failed, failure.err, nm, keyGroup, failure.dswid)
	}
	got := securityOf(nm)
	if nm.Type == message.NetworkMessageDiscoveryResponse {
		p.lock()
		if c.gen == gen {
			c.ctr.DiscoveryResponsesReceived++
			p.countReceived(hdr, got, keyGroup)
		}
		p.unlock()
		if d := nm.Discovery; d != nil && d.Type == message.DiscoveryDataSetMetaData && d.MetaData != nil && isGood(d.StatusCode) {
			if err := checkNetworkMetaData(d.MetaData); err != nil {
				p.decodeFailed(c, gen, snap, hdr, err, nm, keyGroup, 0)
				return
			}
			p.applyMetaData(c, gen, enc, nm.PublisherID, d.DataSetWriterID, d.MetaData, securityOf(nm), keyGroup)
		}
		if d := nm.Discovery; d != nil && d.Type == message.DiscoveryDataSetMetaData && !isGood(d.StatusCode) {
			p.denyMetaData(c, gen, nm.PublisherID, d.DataSetWriterID, got, keyGroup)
		}
		if d := nm.Discovery; d != nil && d.Type == message.DiscoveryDataSetWriterConfig && d.WriterGroup != nil {
			p.applyWriterConfig(c, gen, nm.PublisherID, d, got, keyGroup)
		}
		return
	}
	if nm.Type != message.NetworkMessageDataSet {
		return
	}
	p.lock()
	defer p.unlock()
	if c.gen != gen {
		return
	}
	p.countReceived(hdr, got, keyGroup)
	p.refuseVersion(hdr, nm, enc, got, keyGroup)
	spare := maxAbsentFields
	for j, dsm := range nm.Messages {
		if dsm == nil {
			continue // MessageError
		}
		for i := range snap {
			s := &snap[i]
			if positions != nil && positions[j] != nil {
				if s.r != positions[j].r {
					continue
				}
			} else if s.dsOffset != 0 && enc == encUADP && !hasPayloadHeader(nm) {
				continue
			}
			if !s.matches(nm, dsm, enc, m.Topic) || !s.version(nm, enc) || !s.secured(got, keyGroup) || !s.r.active() {
				continue
			}
			p.processDSM(s.r, nm, dsm, enc, recv, &spare)
		}
	}
}

// active reports whether the reader takes messages. p.mu is held.
func (r *dataSetReader) active() bool {
	return r.running && r.group.state == ua.PubSubStateOperational
}

// layoutOf returns the places of the DataSetMessages in a NetworkMessage
// without PayloadHeader that the readers have a DataSetOffset for (Part 14
// §6.3.1.4.3), with the reader of each, and the beginning of the payload, with
// no reader, if one has none. refused: readers of another GroupVersion matched
// the header. The result is nil if no reader knows a place and none was
// refused.
func (p *PubSub) layoutOf(readers []readerSnap, refused bool) ([]uadp.MessagePosition, []*readerSnap) {
	p.lock()
	defer p.unlock()
	first, known := false, refused && len(readers) == 0
	ps := []uadp.MessagePosition{}
	var of []*readerSnap
	for i := range readers {
		s := &readers[i]
		if s.dsOffset == 0 {
			first = true
			continue
		}
		known = true
		pos := uadp.MessagePosition{DataSetOffset: s.dsOffset, DataSetWriterID: s.dswid}
		if s.r.md != nil && len(s.r.md.Fields) > 0 {
			pos.MetaData = s.r.md
		}
		ps = append(ps, pos)
		of = append(of, s)
	}
	switch {
	case !known:
		return nil, nil
	case first:
		ps = append(ps, uadp.MessagePosition{})
		of = append(of, nil)
	}
	return ps, of
}

// groupVersionMismatch refuses a message that could not be decoded for the
// readers of another GroupVersion.
func (p *PubSub) groupVersionMismatch(c *connection, gen uint64, hdr []*readerSnap, nm *message.NetworkMessage, enc encoding, keyGroup string) {
	p.lock()
	defer p.unlock()
	if c.gen == gen {
		p.refuseVersion(hdr, nm, enc, securityOf(nm), keyGroup)
	}
}

// refuseVersion counts a NetworkMessage of another GroupVersion than a reader
// expects: the layout the reader knows is not that of the message. p.mu is
// held.
func (p *PubSub) refuseVersion(hdr []*readerSnap, nm *message.NetworkMessage, enc encoding, got ua.MessageSecurityMode, keyGroup string) {
	for _, s := range hdr {
		switch {
		case !s.secured(got, keyGroup) || !s.r.active():
		case s.version(nm, enc):
			s.r.layout.needed = false
		default:
			p.dropped(DropVersion, nil, s.r, nm, 0, keyGroup)
			p.versionMismatch(s.r, ua.ConfigurationVersionDataType{})
			p.layoutMismatch(s.r, groupVersionOf(nm))
		}
	}
}

// versionMismatch counts a message of another version than the reader knows
// and asks for the DataSetMetaData of that version. p.mu is held.
func (p *PubSub) versionMismatch(r *dataSetReader, v ua.ConfigurationVersionDataType) {
	r.ctr.VersionMismatches++
	p.count(&r.base, CounterFailedDataSetMessages, 1)
	p.metaDataMismatch(r, v)
}

// reassemble adds a received chunk to the reassembly of its connection
// (Part 14 §7.2.4.4.4) and, with the last chunk of a message, decodes the
// message. keyGroup is the SecurityGroup whose keys verified the chunk. It returns nil while the message is incomplete or if the chunk
// was discarded; err is the decoding error of a complete message.
func (p *PubSub) reassemble(c *connection, gen uint64, reasm *uadp.Reassembler, cd codec, chunk *message.NetworkMessage, keyGroup string, opts *decodeOptions, recv time.Time) (*message.NetworkMessage, error) {
	payload := p.addChunk(c, gen, reasm, chunk, keyGroup, recv)
	if payload == nil {
		return nil, nil
	}
	nm, err := cd.DecodeReassembled(chunk, payload, opts)
	if err != nil {
		return nil, err
	}
	p.lock()
	if c.gen == gen {
		c.ctr.ChunkedMessagesReceived++
	}
	p.unlock()
	return nm, nil
}

// addChunk adds a chunk to the reassembly and counts it. It returns the
// payload of the message the chunk completes.
func (p *PubSub) addChunk(c *connection, gen uint64, reasm *uadp.Reassembler, chunk *message.NetworkMessage, keyGroup string, recv time.Time) []byte {
	payload, dropped, err := reasm.AddOfGroup(chunk, keyGroup, recv)
	discarded := uint64(dropped)
	if err != nil {
		discarded++
		payload = nil
		p.log.Debug("pubsub: chunk discarded", "connection", c.name, "error", err)
	}
	for range discarded {
		p.dropped(DropChunk, c, nil, chunk, 0, keyGroup)
	}
	p.lock()
	if c.gen == gen {
		c.ctr.ChunksReceived++
		c.ctr.ChunksDiscarded += discarded
	}
	p.unlock()
	return payload
}

func isGood(s ua.StatusCode) bool { return uint32(s)&0xc0000000 == 0 }

// securityOf returns the security mode of a received NetworkMessage.
func securityOf(nm *message.NetworkMessage) ua.MessageSecurityMode {
	switch h := nm.Security; {
	case h == nil || !h.Signed:
		return ua.MessageSecurityModeNone
	case h.Encrypted:
		return ua.MessageSecurityModeSignAndEncrypt
	default:
		return ua.MessageSecurityModeSign
	}
}

// secured tells whether a message secured with mode by the keys of the
// SecurityGroup keyGroup satisfies the security a reader requires.
func (s *readerSnap) secured(mode ua.MessageSecurityMode, keyGroup string) bool {
	if s.mode <= ua.MessageSecurityModeNone {
		return true
	}
	return mode >= s.mode && s.groupID == keyGroup
}

// countReceived counts a received NetworkMessage for the reader groups of the
// readers whose filter its header matched and whose security it satisfies
// (ReceivedNetworkMessages, Part 14 §9.1.11.10). p.mu is held.
func (p *PubSub) countReceived(hdr []*readerSnap, got ua.MessageSecurityMode, keyGroup string) {
	var done []*readerGroup
	for _, s := range hdr {
		g := s.r.group
		if !s.secured(got, keyGroup) || slices.Contains(done, g) {
			continue
		}
		done = append(done, g)
		p.count(&g.base, CounterReceivedNetworkMessages, 1)
	}
}

// decodeFailed records a message that could not be decoded. hdr are the
// readers whose filter its header matched (none if the header could not be
// decoded: then all readers of the connection are concerned). A failure of
// the message security counts as a DecryptionError of the secured readers
// and of their groups, any other as a ReceivedInvalidNetworkMessage of the
// groups (Part 14 §9.1.11.10, §9.1.11.12). nm is what the message claims
// (nil: unknown), keyGroup the SecurityGroup whose keys verified it and dswid
// the DataSetWriterId of a DataSetMessage that failed, for the
// SecurityObserver.
func (p *PubSub) decodeFailed(c *connection, gen uint64, snap []readerSnap, hdr []*readerSnap, err error, nm *message.NetworkMessage, keyGroup string, dswid uint16) {
	if len(hdr) == 0 {
		for i := range snap {
			hdr = append(hdr, &snap[i])
		}
	}
	p.dropped(dropReason(err), c, nil, nm, dswid, expectedGroup(keyGroup, hdr))
	sec := isSecurityError(err)
	p.lock()
	c.ctr.DecodeErrors++
	c.err = err
	if c.gen == gen {
		var done []*readerGroup
		for _, s := range hdr {
			if sec && s.mode <= ua.MessageSecurityModeNone {
				continue
			}
			if sec {
				p.count(&s.r.base, CounterDecryptionErrors, 1)
			}
			g := s.r.group
			if slices.Contains(done, g) {
				continue
			}
			done = append(done, g)
			if sec {
				p.count(&g.base, CounterDecryptionErrors, 1)
			} else {
				p.count(&g.base, CounterReceivedInvalidNetworkMessages, 1)
			}
		}
	}
	p.unlock()
	p.log.Debug("pubsub: decode failed", "connection", c.name, "error", err)
}

// lookupMetaData returns the DataSetMetaData of the reader that takes the
// messages of a writer. Without a PayloadHeader the writer id is 0. got and
// keyGroup are the security of the message: the DataSetMetaData is that of a reader
// that takes it, and of a secured one, whose DataSetMetaData is of its SecurityGroup,
// if there is one.
func (p *PubSub) lookupMetaData(snap []readerSnap, enc encoding, pub message.PublisherID, wgid, dswid uint16, got ua.MessageSecurityMode, keyGroup string) *ua.DataSetMetaDataType {
	p.lock()
	defer p.unlock()
	// The reader with the most specific filter: an unfiltered reader may
	// have learned the metadata of any writer.
	var best *ua.DataSetMetaDataType
	bestScore, bestSecured := -1, false
	for i := range snap {
		s := &snap[i]
		if s.hasPub && !samePublisher(s.pub, pub, enc) {
			continue
		}
		if s.wgid != 0 && wgid != 0 && s.wgid != wgid {
			continue
		}
		if s.dswid != 0 && dswid != 0 && s.dswid != dswid {
			continue
		}
		if dswid == 0 && s.dsOffset != 0 {
			// The message of an unknown writer is at the beginning of
			// the payload, that of this reader at its DataSetOffset.
			continue
		}
		secured := s.mode > ua.MessageSecurityModeNone
		if !s.secured(got, keyGroup) || bestSecured && !secured {
			continue
		}
		if secured && !bestSecured {
			best, bestScore, bestSecured = nil, -1, true
		}
		if s.r.md == nil || len(s.r.md.Fields) == 0 {
			// No DataSetMetaData yet (a reader configured without
			// it has an empty one): nothing to decode against.
			continue
		}
		score := 0
		if s.hasPub {
			score++
		}
		if s.wgid != 0 {
			score++
		}
		if s.dswid != 0 {
			score++
		}
		if score > bestScore {
			best, bestScore = s.r.md, score
		}
	}
	return best
}

// maxNetworkMetaDataFields is the largest number of fields of a
// DataSetMetaData a reader takes from the network (a "ua-metadata" message
// or a UADP announcement): the most a DataSetMessage can carry, whose field
// indices are UInt16 (jsonmsg.DefaultMaxFields).
const maxNetworkMetaDataFields = jsonmsg.DefaultMaxFields

// The limits of a DataSetMetaData received from the network beside its fields, of
// this library: the DataTypes of a kind (Structures, Enumerations and simple
// DataTypes) and the namespaces it describes, the length of the URI of a namespace,
// and the length of all these in the binary encoding.
const (
	maxNetworkMetaDataTypes      = 4096
	maxNetworkMetaDataNamespaces = 1024
	maxNetworkNamespaceURI       = 1024
	maxNetworkMetaDataSchema     = 4 << 20
)

// checkNetworkMetaData refuses a DataSetMetaData received from the network that
// describes more fields than a DataSetMessage can carry, or too many DataTypes or
// namespaces.
func checkNetworkMetaData(md *ua.DataSetMetaDataType) error {
	if md == nil {
		return nil
	}
	for _, x := range []struct {
		what      string
		have, max int
	}{
		{"fields", len(md.Fields), maxNetworkMetaDataFields},
		{"Structures", len(md.StructureDataTypes), maxNetworkMetaDataTypes},
		{"Enumerations", len(md.EnumDataTypes), maxNetworkMetaDataTypes},
		{"simple DataTypes", len(md.SimpleDataTypes), maxNetworkMetaDataTypes},
		{"namespaces", len(md.Namespaces), maxNetworkMetaDataNamespaces},
	} {
		if x.have > x.max {
			return fmt.Errorf("%w: DataSetMetaData of %d %s, at most %d are accepted", errMetaDataTooLarge, x.have, x.what, x.max)
		}
	}
	for _, uri := range md.Namespaces {
		if len(uri) > maxNetworkNamespaceURI {
			return fmt.Errorf("%w: namespace URI of %d bytes, at most %d are accepted", errMetaDataTooLarge, len(uri), maxNetworkNamespaceURI)
		}
	}
	b, err := ua.Encode(&ua.DataTypeSchemaHeader{Namespaces: md.Namespaces, StructureDataTypes: md.StructureDataTypes,
		EnumDataTypes: md.EnumDataTypes, SimpleDataTypes: md.SimpleDataTypes})
	if err != nil || len(b) > maxNetworkMetaDataSchema {
		return fmt.Errorf("%w: DataTypes and namespaces of %d bytes, at most %d are accepted (%v)", errMetaDataTooLarge, len(b), maxNetworkMetaDataSchema, err)
	}
	return nil
}

// errMetaDataTooLarge is the decode error of a DataSetMetaData with more
// fields, DataTypes or namespaces than it accepts.
var errMetaDataTooLarge = errors.New("pubsub: DataSetMetaData too large")

// applyMetaData updates the readers of a connection that take the messages
// of a writer with DataSetMetaData received from it. mode and keyGroup are
// the security of the message the DataSetMetaData came with: readers that
// require more do not take it.
func (p *PubSub) applyMetaData(c *connection, gen uint64, enc encoding, pub message.PublisherID, dswid uint16, md *ua.DataSetMetaDataType, mode ua.MessageSecurityMode, keyGroup string) {
	if md == nil {
		return
	}
	p.lock()
	defer p.unlock()
	if c.gen != gen {
		return
	}
	for _, g := range c.rgs {
		for _, r := range g.readers {
			if !r.running || (r.hasPub && !samePublisher(r.pub, pub, enc)) || (r.cfg.DataSetWriterID != 0 && r.cfg.DataSetWriterID != dswid) {
				continue
			}
			if r.mode > ua.MessageSecurityModeNone && (mode < r.mode || r.groupID != keyGroup) {
				continue
			}
			r.ctr.MetaDataReceived++
			r.needMeta, r.denied = false, nil
			if r.md != nil && len(r.md.Fields) > 0 && sameVersion(r.md.ConfigurationVersion, md.ConfigurationVersion) {
				continue
			}
			if !c.broker && unversioned(r.md) && sameFields(r.md, md) {
				// The DataSetMetaData of the configuration is for
				// every version with these fields. A reader that took
				// the version of the announcement would refuse the
				// messages of a publisher that restarts with another
				// one, which it does not announce.
				continue
			}
			r.meta.wait = 0
			cp, err := clone(md)
			if err != nil {
				continue
			}
			c.forget(r.md)
			r.md = cp
			// The fields of earlier frames follow the old metadata; the
			// sequence numbers of the writers go on, and a late or
			// duplicated copy of a message delivered before stays stale.
			for _, st := range r.streams {
				st.forget()
			}
			p.log.Info("pubsub: reader metadata updated", "reader", r.name, "fields", len(cp.Fields))
		}
	}
}

// denyMetaData ends the probes for a DataSetMetaData the Publisher does not
// have: "until all needed announcements are received or denied" (Part 14
// §7.2.4.6.12.2). The readers ask again when they receive messages of the next
// version.
func (p *PubSub) denyMetaData(c *connection, gen uint64, pub message.PublisherID, dswid uint16, mode ua.MessageSecurityMode, keyGroup string) {
	p.lock()
	defer p.unlock()
	if c.gen != gen {
		return
	}
	for _, g := range c.rgs {
		for _, r := range g.readers {
			if !r.running || !r.hasPub || !samePublisher(r.pub, pub, encUADP) || r.cfg.DataSetWriterID != dswid {
				continue
			}
			if r.mode > ua.MessageSecurityModeNone && (mode < r.mode || r.groupID != keyGroup) {
				continue
			}
			r.needMeta = false
			v := r.wanted
			r.denied = &v
		}
	}
}

// unversioned reports whether a DataSetMetaData is for every version.
func unversioned(md *ua.DataSetMetaDataType) bool {
	return md.ConfigurationVersion == nil || md.ConfigurationVersion.MajorVersion == 0
}

// sameFields reports whether the messages of two DataSetMetaData are the same:
// the names and the types of their fields.
func sameFields(a, b *ua.DataSetMetaDataType) bool {
	return slices.EqualFunc(a.Fields, b.Fields, func(x, y *ua.FieldMetaData) bool {
		return x != nil && y != nil && x.Name == y.Name && x.BuiltInType == y.BuiltInType && x.DataType.Equal(y.DataType) && x.ValueRank == y.ValueRank &&
			slices.Equal(x.ArrayDimensions, y.ArrayDimensions) && x.MaxStringLength == y.MaxStringLength
	})
}

func sameVersion(a, b *ua.ConfigurationVersionDataType) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.MajorVersion == b.MajorVersion && a.MinorVersion == b.MinorVersion
}

// Sequence number windows (Part 14 §7.2.3): a message is newer if it is
// less than a quarter of the number space ahead, older if less than a
// quarter behind; any other result is invalid and the message is ignored.
const (
	seqWindow16 = 1 << 14
	seqWindow32 = 1 << 30
)

type seqVerdict uint8

const (
	seqNewer seqVerdict = iota
	seqDuplicate
	seqOlder
	seqInvalid
)

// compareSeq compares a received sequence number with the last one, with
// wraparound, in the 16 bits of UADP or the 32 bits of JSON.
func compareSeq(recv, last uint32, uadpSeq bool) seqVerdict {
	var d, n, w uint64
	if uadpSeq {
		d, n, w = uint64(uint16(recv-last)), 1<<16, seqWindow16
	} else {
		d, n, w = uint64(recv-last), 1<<32, seqWindow32
	}
	switch {
	case d == 0:
		return seqDuplicate
	case d < w:
		return seqNewer
	case d > n-w:
		return seqOlder
	default:
		return seqInvalid
	}
}

func hasSeq(dsm *message.DataSetMessage, enc encoding) bool {
	if enc == encJSON {
		return dsm.JSONMask&ua.JSONDataSetMessageContentMaskSequenceNumber != 0
	}
	return dsm.UADPMask&ua.UADPDataSetMessageContentMaskSequenceNumber != 0
}

func hasMajorVersion(dsm *message.DataSetMessage, enc encoding) bool {
	if enc == encJSON {
		return dsm.JSONMask&ua.JSONDataSetMessageContentMaskMetaDataVersion != 0
	}
	return dsm.UADPMask&ua.UADPDataSetMessageContentMaskMajorVersion != 0
}

// minorMismatch reports whether a UADP DataSetMessage has another MinorVersion
// than the DataSetMetaData of its reader, "used as consistency check with the
// DataSetMetaData available on the Subscriber side" (Part 14 §7.2.4.5.4
// Table 162).
func minorMismatch(md *ua.DataSetMetaDataType, dsm *message.DataSetMessage) bool {
	return md != nil && md.ConfigurationVersion != nil && md.ConfigurationVersion.MinorVersion != 0 &&
		dsm.UADPMask&ua.UADPDataSetMessageContentMaskMinorVersion != 0 &&
		dsm.MetaDataVersion.MinorVersion != md.ConfigurationVersion.MinorVersion
}

const (
	// maxAbsentFields bounds the fields of the DataSets of one NetworkMessage
	// that its DataSetMessages do not carry: a DataSet has every field of its
	// DataSetMetaData. DataSetMessages beyond it are not delivered.
	maxAbsentFields = 1 << 20
	// maxReaderFields bounds the fields that the streams of a reader keep.
	maxReaderFields = 1 << 20
	// maxReaderBytes bounds the memory of their values.
	maxReaderBytes = 64 << 20
)

// forget drops the merged fields: a key frame starts the stream again.
func (st *stream) forget() { st.fields, st.key, st.bytes = nil, false, 0 }

// boundFields forgets the fields of the streams that were heard least recently,
// not those of st, until the streams of the reader keep no more than
// maxReaderFields and maxReaderBytes. Their delta frames have no key frame then.
func (r *dataSetReader) boundFields(st *stream) {
	n, bytes := 0, 0
	for _, s := range r.streams {
		n += len(s.fields)
		bytes += s.bytes
	}
	if n <= maxReaderFields && bytes <= maxReaderBytes {
		return
	}
	others := make([]*stream, 0, len(r.streams))
	for _, s := range r.streams {
		if s != st && len(s.fields) > 0 {
			others = append(others, s)
		}
	}
	slices.SortFunc(others, func(a, b *stream) int { return a.seen.Compare(b.seen) })
	for _, s := range others {
		if n <= maxReaderFields && bytes <= maxReaderBytes {
			return
		}
		n -= len(s.fields)
		bytes -= s.bytes
		s.forget()
	}
}

// processDSM handles a DataSetMessage for a reader: sequence and version
// checks, state, merging of delta frames, delivery and target writes. spare is
// how many fields that the messages do not carry the DataSets of nm may still
// have. p.mu is held.
func (p *PubSub) processDSM(r *dataSetReader, nm *message.NetworkMessage, dsm *message.DataSetMessage, enc encoding, recv time.Time, spare *int) {
	if enc == encUADP && !dsm.Valid {
		return
	}
	switch dsm.Type {
	case message.DataSetMessageKeyFrame, message.DataSetMessageDeltaFrame, message.DataSetMessageEvent, message.DataSetMessageKeepAlive:
	default:
		// Action messages are handled by receiveAction; one that gets
		// here (a reassembled chunk without ActionHeader) is malformed.
		return
	}
	pub, _ := pubOf(nm, dsm)
	wgid, _ := wgOf(nm)
	key := streamKey{pub: pub.String(), pt: pub.Type, wg: wgid, dsw: dsm.DataSetWriterID}
	st := r.streams[key]
	if st == nil {
		if len(r.streams) >= maxReaderStreams {
			var oldest streamKey
			var at time.Time
			for k, s := range r.streams {
				if at.IsZero() || s.seen.Before(at) {
					oldest, at = k, s.seen
				}
			}
			delete(r.streams, oldest)
		}
		st = &stream{}
		r.streams[key] = st
	}
	st.seen = recv
	keepAlive := dsm.Type == message.DataSetMessageKeepAlive
	if hasSeq(dsm, enc) {
		// UADP carries 16 bits; JSON publishers wrap at 16 bits as well
		// (open62541 rejects larger values), so both compare in 16 bits.
		seq := dsm.SequenceNumber & 0xffff
		// Part 14 §7.2.3: the sequence records are discarded when no
		// message arrived for two MessageReceiveTimeouts.
		expired := st.hasSeq && r.timeout > 0 && recv.Sub(st.accepted) >= 2*r.timeout
		if expired {
			// A publisher that restarted starts again at a lower
			// number: resynchronise to it, unless the message is the
			// last one again or just behind it, a late or duplicated
			// copy that crossed the timeout.
			behind := uint16(st.seq - seq)
			if (behind == 0 && !keepAlive) || (behind > 0 && behind < staleWindow) {
				r.ctr.SequenceDiscards++
				p.dropped(DropSequence, nil, r, nm, dsm.DataSetWriterID, "")
				return
			}
			if !keepAlive {
				if v := compareSeq(seq, st.seq, true); v == seqOlder || v == seqInvalid {
					r.ctr.SequenceResyncs++
				}
			}
		} else if st.hasSeq {
			switch compareSeq(seq, st.seq, true) {
			case seqDuplicate:
				if !keepAlive {
					r.ctr.SequenceDiscards++
					p.dropped(DropSequence, nil, r, nm, dsm.DataSetWriterID, "")
					return
				}
			case seqOlder, seqInvalid:
				// Older, or invalid: ignored.
				r.ctr.SequenceDiscards++
				p.dropped(DropSequence, nil, r, nm, dsm.DataSetWriterID, "")
				return
			case seqNewer:
			}
		}
		if !keepAlive {
			st.seq, st.hasSeq, st.accepted = seq, true, recv
		}
	}
	if !keepAlive && r.md != nil && r.md.ConfigurationVersion != nil && r.md.ConfigurationVersion.MajorVersion != 0 &&
		hasMajorVersion(dsm, enc) && dsm.MetaDataVersion.MajorVersion != r.md.ConfigurationVersion.MajorVersion {
		p.dropped(DropVersion, nil, r, nm, dsm.DataSetWriterID, "")
		p.versionMismatch(r, dsm.MetaDataVersion)
		return
	}
	if enc == encJSON && r.brokerTS != nil && r.brokerTS.MetaDataQueueName != "" &&
		slices.ContainsFunc(dsm.Fields, func(f *message.Field) bool { return f.Untyped }) {
		// The DataSetMetaData, "the information necessary to decode
		// DataSetMessages" (Part 14 §6.2.9.4), is yet to come from the
		// metadata queue: without it a 64-bit integer is a String. The
		// message is of a version the reader does not know.
		p.dropped(DropVersion, nil, r, nm, dsm.DataSetWriterID, "")
		p.versionMismatch(r, dsm.MetaDataVersion)
		return
	}
	if !keepAlive && enc == encUADP && minorMismatch(r.md, dsm) {
		if !hasMajorVersion(dsm, enc) {
			// The MinorVersion changes with the MajorVersion too (Part 14
			// §6.2.3.2.6): alone it does not say that the DataSetMetaData
			// of the reader still describes the fields.
			p.dropped(DropVersion, nil, r, nm, dsm.DataSetWriterID, "")
			p.versionMismatch(r, dsm.MetaDataVersion)
			return
		}
		// Fields were appended: the others are those the reader knows.
		p.metaDataMismatch(r, dsm.MetaDataVersion)
	}

	r.lastRecv = recv
	p.armTimer(r)
	p.setState(&r.base, ua.PubSubStateOperational, nil)
	if keepAlive {
		r.ctr.KeepAlivesReceived++
		return
	}
	r.ctr.DataSetMessagesReceived++

	var mdFields []*ua.FieldMetaData
	if r.md != nil {
		mdFields = r.md.Fields
	}
	// The field index of a delta frame is bounded by the DataSet: its
	// DataSetMetaData or, without, the last key frame. Fields beyond it
	// are dropped; they must not size the DataSet.
	limit := max(len(dsm.Fields), len(mdFields))
	if dsm.Type == message.DataSetMessageDeltaFrame {
		limit = len(mdFields)
		if limit == 0 {
			limit = max(len(st.fields), len(dsm.Fields))
		}
	}
	idxs := make([]int, 0, len(dsm.Fields))
	msgFields := make([]*message.Field, 0, len(dsm.Fields))
	n := len(mdFields)
	var names map[string]int
	if enc == encJSON {
		names = r.fieldNames()
	}
	for j, f := range dsm.Fields {
		i := fieldIndex(names, mdFields, f, j, dsm.Type, enc)
		if i < 0 || i >= limit {
			continue
		}
		idxs = append(idxs, i)
		msgFields = append(msgFields, f)
		if i >= n {
			n = i + 1
		}
	}
	if len(msgFields) < len(dsm.Fields) {
		r.ctr.DecodeErrors++
		p.count(&r.base, CounterFailedDataSetMessages, 1)
	}
	if absent := n - len(msgFields); absent > *spare {
		r.ctr.DecodeErrors++
		p.count(&r.base, CounterFailedDataSetMessages, 1)
		return
	} else if absent > 0 {
		*spare -= absent
	}
	r.diag.lastStatus = dsm.Status
	if hasSeq(dsm, enc) {
		r.diag.lastSeq = uint16(dsm.SequenceNumber)
	}
	var fields []*ua.DataValue
	complete := true
	switch dsm.Type {
	case message.DataSetMessageKeyFrame:
		// Nothing else has the slice.
		clear(st.fields)
		st.fields = slices.Grow(st.fields[:0], n)[:n]
		st.key = true
	case message.DataSetMessageDeltaFrame:
		for len(st.fields) < n {
			st.fields = append(st.fields, nil)
		}
		complete = st.key
	case message.DataSetMessageEvent, message.DataSetMessageKeepAlive,
		message.DataSetMessageActionRequest, message.DataSetMessageActionResponse:
		// Action messages are handled by receiveAction.
	}
	if dsm.Type == message.DataSetMessageEvent {
		fields = make([]*ua.DataValue, n)
	} else {
		fields = st.fields
	}
	for j, f := range msgFields {
		fields[idxs[j]] = headerStatus(normalizeValue(f.Value, mdFields, idxs[j]), dsm, enc)
	}

	ds := &ReceivedDataSet{
		Reader:          r.id,
		ReaderName:      r.name,
		PublisherID:     pub,
		WriterGroupID:   wgid,
		DataSetWriterID: dsm.DataSetWriterID,
		Status:          dsm.Status,
		MessageType:     dsm.Type,
		MetaDataVersion: dsm.MetaDataVersion,
		Changed:         idxs,
		Complete:        complete,
	}
	if hasSeq(dsm, enc) {
		ds.SequenceNumber = dsm.SequenceNumber
	}
	if wgid == 0 {
		ds.WriterGroupID = r.cfg.WriterGroupID
	}
	switch {
	case !dsm.Timestamp.IsZero():
		ds.Timestamp = dsm.Timestamp
	case !nm.Timestamp.IsZero():
		ds.Timestamp = nm.Timestamp
	default:
		ds.Timestamp = recv
	}
	if !hasMajorVersion(dsm, enc) && r.md != nil && r.md.ConfigurationVersion != nil {
		ds.MetaDataVersion = *r.md.ConfigurationVersion
	}
	ds.Fields = make([]ReceivedField, n)
	for i := range n {
		rf := ReceivedField{Index: i}
		if i < len(fields) && fields[i] != nil {
			v := *fields[i]
			rf.Value = &v
		}
		if i < len(mdFields) {
			rf.Name = mdFields[i].Name
		}
		ds.Fields[i] = rf
	}
	for j, f := range msgFields {
		if ds.Fields[idxs[j]].Name == "" {
			ds.Fields[idxs[j]].Name = f.Name
		}
	}

	size, values := dataSetSize(ds)
	if dsm.Type != message.DataSetMessageEvent {
		st.bytes = values
		r.boundFields(st)
	}
	if len(p.opts.dataSetHandlers) > 0 {
		l := p.laneLocked(r)
		p.process(r, n, size, func() { p.deliver(l, ds, size) })
	}
	p.writeTargets(r, ds, size)
	if r.mirror != nil {
		if mw, ok := p.opts.targetWriter.(MirrorWriter); ok {
			m := &MirrorWrite{Reader: r.id, ReaderName: r.name, Mirror: r.mirror, MetaData: r.md, Fields: ds.Fields, Changed: ds.Changed}
			l, it := p.itemLocked(r, 1, size, false, func(ctx context.Context) []error { return []error{mw.WriteMirror(ctx, m)} })
			p.process(r, n, size, func() { p.submit(l, it) })
		}
	}
}

// fieldIndex returns the DataSet index of the j-th field of a message: by
// name if the message names it (JSON), by the index of a delta frame, by
// position otherwise. names is the index of the field names of md
// (dataSetReader.fieldNames): a name is looked up, not searched for, and
// the field found is compared with it once. UADP carries no field names:
// the names the decoder gives the fields come from the DataSetMetaData of
// some reader of the writer, not necessarily this one's.
func fieldIndex(names map[string]int, md []*ua.FieldMetaData, f *message.Field, j int, t message.DataSetMessageType, enc encoding) int {
	if f.Name != "" && enc == encJSON {
		if i, ok := names[f.Name]; ok && i < len(md) && md[i] != nil && sameFieldName(md[i].Name, f.Name) {
			return i
		}
	}
	if t == message.DataSetMessageDeltaFrame {
		return int(f.Index)
	}
	return j
}

// nameCompared, if set, is called for every comparison of a field name of
// a message with one of the DataSetMetaData of a reader; a test seam.
var nameCompared func()

func sameFieldName(a, b string) bool {
	if nameCompared != nil {
		nameCompared()
	}
	return a == b
}

// jsonDataValueBits select the DataValue representation of JSON fields.
const jsonDataValueBits = ua.DataSetFieldContentMaskStatusCode | ua.DataSetFieldContentMaskSourceTimestamp |
	ua.DataSetFieldContentMaskServerTimestamp | ua.DataSetFieldContentMaskSourcePicoSeconds | ua.DataSetFieldContentMaskServerPicoSeconds

// headerStatus applies the Status of a DataSetMessage header to a field (Part
// 14 §6.2.4.2 Tables 34 and 35): a Bad one leaves no value, an Uncertain one is
// that of the fields which have none of their own, RawData fields of UADP and
// those of JSON in the Variant representation with a value.
func headerStatus(dv *ua.DataValue, dsm *message.DataSetMessage, enc encoding) *ua.DataValue {
	own := dsm.FieldEncoding != message.FieldEncodingRawData
	if enc == encJSON {
		own = dsm.FieldContentMask&jsonDataValueBits != 0 || isBad(dv.Status)
	}
	switch {
	case isBad(dsm.Status):
		return &ua.DataValue{EncodingMask: ua.DataValueStatusCode, Status: dsm.Status}
	case !isGood(dsm.Status) && !own:
		cp := *dv
		cp.Status = dsm.Status
		cp.EncodingMask |= ua.DataValueStatusCode
		return &cp
	}
	return dv
}

// normalizeValue turns a field received with the Variant encoding whose
// value is a StatusCode in place of the value (a Bad status) or a DataValue
// of the value and an Uncertain status back into a DataValue with that status
// (Part 14 §6.2.4.2 Table 34).
func normalizeValue(dv *ua.DataValue, md []*ua.FieldMetaData, i int) *ua.DataValue {
	if dv == nil {
		return &ua.DataValue{EncodingMask: ua.DataValueStatusCode, Status: ua.StatusBadNoData}
	}
	if dv.Value != nil && i < len(md) && md[i] != nil && md[i].BuiltInType != uint8(ua.TypeIDDataValue) {
		if in, ok := dv.Value.Value().(*ua.DataValue); ok && in != nil && !isGood(in.Status) {
			return in
		}
	}
	if dv.Value != nil && dv.Value.Type() == ua.TypeIDStatusCode && i < len(md) && md[i] != nil && md[i].BuiltInType != uint8(ua.TypeIDStatusCode) {
		if sc, ok := dv.Value.Value().(ua.StatusCode); ok && isBad(sc) {
			return &ua.DataValue{EncodingMask: ua.DataValueStatusCode, Status: sc}
		}
	}
	return dv
}

// targetIndex returns the DataSet field a target variable takes: the field
// with its DataSetFieldId, or the field at its position.
func (r *dataSetReader) targetIndex(j int) int {
	t := r.targets[j]
	if hasFieldID(t.DataSetFieldID) && r.md != nil {
		for i, f := range r.md.Fields {
			if f != nil && sameGUID(f.DataSetFieldID, t.DataSetFieldID) {
				return i
			}
		}
		return -1
	}
	return j
}

// writeTargets writes the fields of a received DataSet to the target
// variables of a reader, applying the OverrideValueHandling to Bad values.
// p.mu is held; the writes run after it is released, at the ProcessingOffset
// of the reader.
func (p *PubSub) writeTargets(r *dataSetReader, ds *ReceivedDataSet, size int) {
	tw := p.opts.targetWriter
	if tw == nil || len(r.targets) == 0 {
		return
	}
	changed := map[int]bool{}
	for _, i := range ds.Changed {
		changed[i] = true
	}
	var writes []TargetWrite
	for j, t := range r.targets {
		i := r.targetIndex(j)
		if i < 0 || i >= len(ds.Fields) || !changed[i] || ds.Fields[i].Value == nil {
			continue
		}
		dv := ds.Fields[i].Value
		if t.ReceiverIndexRange != "" && dv.Value != nil {
			v, sc := ua.SliceVariantRead(dv.Value, t.ReceiverIndexRange)
			if sc != ua.StatusOK {
				r.ctr.TargetWriteErrors++
				continue
			}
			cp := *dv
			cp.Value = v
			dv = &cp
		}
		if isBad(dv.Status) {
			switch t.OverrideValueHandling {
			case ua.OverrideValueHandlingLastUsableValue:
				if r.lastGood[j] != nil {
					dv = lastUsable(r.lastGood[j])
				}
			case ua.OverrideValueHandlingOverrideValue:
				dv = overrideValue(t)
			case ua.OverrideValueHandlingDisabled:
			}
		} else {
			r.lastGood[j] = dv
		}
		writes = append(writes, TargetWrite{Reader: r.id, Target: t, Value: dv})
	}
	if f := p.writesOf(r, writes, size, false); f != nil {
		p.process(r, len(writes), size, f)
	}
}

func lastUsable(dv *ua.DataValue) *ua.DataValue {
	out := &ua.DataValue{Value: dv.Value, Status: ua.StatusUncertainLastUsableValue, SourceTimestamp: dv.SourceTimestamp}
	out.UpdateMask()
	return out
}

func overrideValue(t *ua.FieldTargetDataType) *ua.DataValue {
	out := &ua.DataValue{Value: t.OverrideValue, SourceTimestamp: time.Now()}
	out.UpdateMask()
	return out
}

// applyOverrides writes the override values of the target variables of a
// reader that stopped being Operational (Error after a timeout, Paused,
// Disabled). p.mu is held.
func (p *PubSub) applyOverrides(r *dataSetReader) {
	if p.opts.targetWriter == nil {
		return
	}
	var writes []TargetWrite
	for j, t := range r.targets {
		switch t.OverrideValueHandling {
		case ua.OverrideValueHandlingLastUsableValue:
			if r.lastGood[j] != nil {
				writes = append(writes, TargetWrite{Reader: r.id, Target: t, Value: lastUsable(r.lastGood[j])})
			}
		case ua.OverrideValueHandlingOverrideValue:
			if variantValue(t.OverrideValue) != nil {
				writes = append(writes, TargetWrite{Reader: r.id, Target: t, Value: overrideValue(t)})
			}
		case ua.OverrideValueHandlingDisabled:
		}
	}
	if f := p.writesOf(r, writes, 0, true); f != nil {
		// What was received before is processed before.
		p.processNow(r, f)
	}
}

// writesOf returns what submits the writes of a reader, nil for none, of a
// DataSet of size bytes; override for its override values. p.mu is held.
func (p *PubSub) writesOf(r *dataSetReader, writes []TargetWrite, size int, override bool) func() {
	if len(writes) == 0 {
		return nil
	}
	tw := p.opts.targetWriter
	l, it := p.itemLocked(r, len(writes), size, override, func(ctx context.Context) []error { return tw.WriteTargets(ctx, writes) })
	return func() { p.submit(l, it) }
}

func (p *PubSub) targetErrors(r *dataSetReader, errs []error) {
	var n uint64
	var last error
	for _, err := range errs {
		if err != nil {
			n++
			last = err
		}
	}
	if n == 0 {
		return
	}
	p.lock()
	r.ctr.TargetWriteErrors += n
	r.err = last
	p.unlock()
	p.log.Debug("pubsub: target write failed", "reader", r.name, "error", last)
}
