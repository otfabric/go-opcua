// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"time"

	"github.com/google/uuid"

	"github.com/otfabric/go-opcua/pubsub/jsonmsg"
	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/pubsub/uadp"
	"github.com/otfabric/go-opcua/ua"
)

// keyCheckInterval is how often a writer group that does not publish
// checks the availability of its keys.
const keyCheckInterval = time.Second

// runWriterGroup publishes a writer group every PublishingInterval, at its
// offsets if it has a schedule, starting once the subscriptions of its
// connection are in place (ready), until ctx ends.
func (p *PubSub) runWriterGroup(ctx context.Context, g *writerGroup, gen uint64, ready <-chan struct{}) {
	defer p.wg.Done()
	returned := false
	defer func() {
		if !returned {
			p.writerGroupExited(g, gen)
		}
	}()
	p.runWriterGroupLoop(ctx, g, gen, ready)
	returned = true
}

func (p *PubSub) runWriterGroupLoop(ctx context.Context, g *writerGroup, gen uint64, ready <-chan struct{}) {
	select {
	case <-ctx.Done():
		return
	case <-ready:
	}
	if g.url != "" {
		tc := p.openGroup(ctx, g, gen)
		if tc == nil {
			return
		}
		defer func() { _ = tc.Close() }()
	}
	if g.interval <= 0 {
		// A group of Action writers on a reliable transport only answers
		// requests (Part 14 Table 85 in 1.05); a secured one checks its
		// keys, which make it Operational.
		t := time.NewTicker(keyCheckInterval)
		defer t.Stop()
		for {
			p.groupKeys(g, gen)
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}
	if g.schedule != nil {
		p.runSchedule(ctx, g, gen)
		return
	}
	p.publishCycle(ctx, g, gen, 0)
	t := time.NewTicker(g.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			p.publishCycle(ctx, g, gen, 0)
		}
	}
}

// planned is a writer of a publish cycle with the variables to sample.
type planned struct {
	w     *dataSetWriter
	items []*ua.PublishedVariableDataType
}

// outDSM is a DataSetMessage ready to be packed into a NetworkMessage.
type outDSM struct {
	dsm   *message.DataSetMessage
	w     *dataSetWriter
	topic string
	qos   byte
	// tc is where it is sent.
	tc transport.Connection
	// own: the writer has its own queue, its messages are sent alone.
	own bool
	// filler: not a message, the place of a writer without one in a
	// NetworkMessage of static layout.
	filler bool
	// lost: counted as not sent.
	lost bool
	// err is why it is sent as not valid.
	err error
	// size is the encoded size, set by measure.
	size int
}

// newOut returns a DataSetMessage of w with the queue it is sent to. p.mu is
// held.
func newOut(w *dataSetWriter, dsm *message.DataSetMessage) *outDSM {
	g := w.group
	o := &outDSM{dsm: dsm, w: w, tc: groupTC(g)}
	if g.brokerTS != nil {
		o.topic = g.brokerTS.QueueName
		o.qos = qosOf(g.brokerTS.RequestedDeliveryGuarantee, 0)
	}
	if w.brokerTS != nil && w.brokerTS.QueueName != "" {
		o.topic = w.brokerTS.QueueName
		o.qos = qosOf(w.brokerTS.RequestedDeliveryGuarantee, o.qos)
		o.own = true
		o.tc = w.tc()
	}
	return o
}

// sendStats are the counters of one publish cycle.
type sendStats struct {
	nm, bytes, encErr, sendErr uint64
	chunks, announced          uint64
	lastErr                    error
	dsm, ka                    map[*dataSetWriter]uint64
	meta                       map[*dataSetWriter]bool
	// secErr counts the encode errors of the message security.
	secErr uint64
	// lost are the writers of messages that could not be encoded or
	// sent: their next message is a key frame, so that a change carried
	// by a lost delta frame is not missing until the next regular one.
	lost map[*dataSetWriter]bool
	// failed counts the DataSetMessages per writer that were not sent.
	failed map[*dataSetWriter]uint64
}

// publishCycle samples the writers of a group, builds their DataSetMessages
// and sends them, at their offsets from begin if the group has a schedule. It
// begins again if the layout changes meanwhile, so that all the messages of a
// cycle have the GroupVersion of their layout.
func (p *PubSub) publishCycle(ctx context.Context, g *writerGroup, gen uint64, begin int64) {
	for {
		waited, ok := p.waitReleased(ctx, g, gen)
		if !ok || waited && g.schedule != nil {
			// The PublishingInterval of begin may be over.
			return
		}
		if p.publishLayout(ctx, g, gen, begin, p.presample(ctx, g, gen)) {
			return
		}
	}
}

// publishLayout is publishCycle for the layout the group has, with the values
// read before (presample). It returns false if that changed before the
// messages were built, or since the values were read.
func (p *PubSub) publishLayout(ctx context.Context, g *writerGroup, gen uint64, begin int64, pre map[*dataSetWriter]sampled) bool {
	if !g.seqs.pubMu.lock(ctx) {
		return true
	}
	defer g.seqs.pubMu.unlock()

	start := time.Now()
	ks, mode, ok := p.groupKeys(g, gen)
	if !ok {
		return true
	}

	p.lock()
	// Released with defer, also when the goroutine ends. The Action
	// announcements are encoded after the unlock (sendActionAnnouncements):
	// the NamespaceArray is application code.
	locked := true
	defer func() {
		if locked {
			p.unlock()
		}
	}()
	if g.gen != gen || g.state != ua.PubSubStateOperational || g.conn.tc == nil {
		return true
	}
	if g.held {
		return false
	}
	for _, w := range g.writers {
		if it := sampledItems(w); it != nil {
			if s, ok := pre[w]; !ok || !sameItems(s.items, it) {
				return false
			}
		}
	}
	version := g.version()
	tc := groupTC(g)
	pubID := g.conn.pubID
	announce := p.announceRate(g)
	var plan []planned
	var actions []*dataSetWriter
	mds := map[uint16]*ua.DataSetMetaDataType{}
	at := time.Now()
	for _, w := range g.writers {
		if w.running && w.state == ua.PubSubStateOperational && w.isAction() && announce > 0 && at.Sub(w.metaSentAt) >= announce {
			// The cyclic ActionMetaData announcement.
			actions = append(actions, w)
			w.metaSentAt = at
		}
		if !w.running || w.state != ua.PubSubStateOperational || w.isAction() {
			// Action writers send responses only (action.go).
			continue
		}
		e := planned{w: w}
		if w.pds != nil {
			e.items = w.pds.items
			mds[w.cfg.DataSetWriterID] = w.pds.md
		}
		plan = append(plan, e)
	}
	anns := p.actionAnnouncementsLocked(g, actions, false, at)
	changed := g.changed
	config := p.configAnnouncement(g, at)
	c, cgen := g.conn, g.conn.gen
	locked = false
	p.unlock()
	if len(anns) > 0 {
		p.sendActionAnnouncements(ctx, c, cgen, anns)
	}
	st := &sendStats{dsm: map[*dataSetWriter]uint64{}, ka: map[*dataSetWriter]uint64{}, meta: map[*dataSetWriter]bool{}, lost: map[*dataSetWriter]bool{}, failed: map[*dataSetWriter]uint64{}}
	enc := &encoder{p: p, g: g, tc: tc, pubID: pubID, ks: ks, mode: mode, st: st, start: start, begin: begin, version: version}
	if config != nil && !enc.announce(ctx, config) {
		// Announced in a later interval.
		p.lock()
		for id := range changed {
			p.writerChanged(g, id)
		}
		p.unlock()
	}
	if len(plan) == 0 {
		p.countSent(g, st, at)
		return true
	}

	values := make([][]*ua.DataValue, len(plan))
	for i, e := range plan {
		if len(e.items) > 0 {
			values[i] = pre[e.w].vals
		}
	}

	now := time.Now()
	var outs []*outDSM
	withMessage := map[*dataSetWriter]bool{}
	var metas, first []*dataSetWriter
	metaTCs := map[*dataSetWriter]transport.Connection{}
	p.lock()
	if g.gen != gen {
		p.unlock()
		return true
	}
	if g.held || g.version() != version {
		p.unlock()
		p.countSent(g, st, at)
		return false
	}
	g.use()
	for i, e := range plan {
		w := e.w
		if !w.running {
			continue
		}
		for _, dsm := range p.buildMessages(w, values[i], now) {
			o := newOut(w, dsm)
			o.err = w.checkRawData(dsm)
			outs = append(outs, o)
			withMessage[w] = true
		}
		if w.brokerTS != nil && w.brokerTS.MetaDataQueueName != "" && w.pds != nil {
			upd := duration(w.brokerTS.MetaDataUpdateTime)
			if w.metaPending || (upd > 0 && now.Sub(w.metaSentAt) >= upd) {
				metas = append(metas, w)
				metaTCs[w] = w.tc()
			}
		} else if w.pds != nil && w.pds.md != nil && w.metaPending {
			// Before the first messages that have it.
			first = append(first, w)
		} else if announce > 0 && w.pds != nil && w.pds.md != nil && now.Sub(w.metaSentAt) >= announce {
			// The cyclic DataSetMetaData announcement of the
			// DiscoveryAnnounceRate (Part 14 §6.4.1.2.3, §6.4.1.3.7).
			metas = append(metas, w)
		}
	}
	for _, w := range g.writers {
		if len(withMessage) == 0 || withMessage[w] || w.isAction() || !w.placed() {
			continue
		}
		// "If the DataSetWriter is disabled and the DataSetOffset is not
		// 0, the valid flag of the DataSetFlags1 in the DataSetMessage
		// header at the offset shall be false" (Part 14 §6.3.1.3.5); so
		// is that of a writer without a message in this interval.
		dsm := p.newDSM(w, message.DataSetMessageKeyFrame, now)
		dsm.Valid = false
		o := newOut(w, dsm)
		o.filler = true
		outs = append(outs, o)
	}
	p.unlock()

	enc.lookup = func(_ message.PublisherID, _ uint16, dswID uint16) *ua.DataSetMetaDataType {
		if md := mds[dswID]; md != nil {
			return md
		}
		if len(mds) == 1 {
			for _, md := range mds {
				return md
			}
		}
		return nil
	}
	enc.now = now
	for _, w := range first {
		enc.sendMetaData(ctx, w, nil)
	}
	if len(outs) > 0 {
		enc.sendData(ctx, outs)
	}
	for _, w := range metas {
		enc.sendMetaData(ctx, w, metaTCs[w])
	}
	p.countSent(g, st, now)
	return true
}

// countSent counts what a publish cycle of a writer group sent and failed to
// send.
func (p *PubSub) countSent(g *writerGroup, st *sendStats, now time.Time) {
	p.lock()
	defer p.unlock()
	g.ctr.NetworkMessagesSent += st.nm
	g.ctr.BytesSent += st.bytes
	g.ctr.EncodeErrors += st.encErr
	g.ctr.SendErrors += st.sendErr
	// Part 14 §9.1.11.9: the failures of the message security count as
	// EncryptionErrors, the other encode and send failures as
	// FailedTransmissions.
	p.count(&g.base, CounterSentNetworkMessages, st.nm)
	p.count(&g.base, CounterFailedTransmissions, st.encErr-st.secErr+st.sendErr)
	p.count(&g.base, CounterEncryptionErrors, st.secErr)
	for w, n := range st.failed {
		p.count(&w.base, CounterFailedDataSetMessages, n)
	}
	g.ctr.ChunksSent += st.chunks
	g.conn.ctr.DiscoveryResponsesSent += st.announced
	if st.lastErr != nil {
		g.err = st.lastErr
	}
	for w, n := range st.dsm {
		w.ctr.DataSetMessagesSent += n
	}
	for w, n := range st.ka {
		w.ctr.KeepAlivesSent += n
	}
	for w := range st.meta {
		w.ctr.MetaDataSent++
		w.metaPending = false
		w.metaSentAt = now
	}
	for w := range st.lost {
		w.needKey = true
	}
}

// groupKeys returns the security mode of a writer group and, for a secured
// group, its current keys. It records whether the keys are available, which
// makes the group Operational, PreOperational or, if they expired, Error. ok is false if the group
// was stopped or a secured group has no keys.
func (p *PubSub) groupKeys(g *writerGroup, gen uint64) (ks security.KeySource, mode ua.MessageSecurityMode, ok bool) {
	p.lock()
	if g.gen != gen {
		p.unlock()
		return nil, 0, false
	}
	mode, groupID := g.mode, g.cfg.SecurityGroupID
	p.unlock()
	if mode <= ua.MessageSecurityModeNone {
		return nil, mode, true
	}
	ks = p.source(groupID)
	ok = ks != nil
	var keysErr error
	if ok {
		_, err := ks.CurrentKeys()
		ok = err == nil
		if errors.Is(err, security.ErrKeyExpired) {
			keysErr = err
		}
	}
	p.lock()
	defer p.unlock()
	if g.gen != gen {
		return nil, mode, false
	}
	if g.keysOK != ok || (g.keysErr == nil) != (keysErr == nil) {
		g.keysOK, g.keysErr = ok, keysErr
		p.reconcileLocked()
	}
	return ks, mode, ok
}

// sample reads the values of published variables and applies their
// SubstituteValues.
func (p *PubSub) sample(ctx context.Context, g *writerGroup, items []*ua.PublishedVariableDataType) (_ []*ua.DataValue, late bool) {
	var vals []*ua.DataValue
	if p.opts.dataSource != nil {
		vals, late = p.readSource(ctx, g, items)
	}
	out := make([]*ua.DataValue, len(items))
	now := time.Now()
	for i, it := range items {
		var dv *ua.DataValue
		if i < len(vals) {
			dv = vals[i]
		}
		if dv == nil {
			if p.opts.dataSource == nil {
				dv = &ua.DataValue{EncodingMask: ua.DataValueStatusCode, Status: ua.StatusBadWaitingForInitialData}
			} else {
				dv = &ua.DataValue{EncodingMask: ua.DataValueStatusCode, Status: ua.StatusBadNoData}
			}
		}
		if isBad(dv.Status) && variantValue(it.SubstituteValue) != nil {
			dv = &ua.DataValue{
				EncodingMask:    ua.DataValueValue | ua.DataValueStatusCode | ua.DataValueSourceTimestamp,
				Value:           it.SubstituteValue,
				Status:          ua.StatusUncertainSubstituteValue,
				SourceTimestamp: now,
			}
		}
		out[i] = dv
	}
	return out, late
}

func isBad(s ua.StatusCode) bool { return uint32(s)&0x80000000 != 0 }

// sameValue reports whether two samples carry the same value and status.
func sameValue(a, b *ua.DataValue) bool {
	if a == nil || b == nil {
		return a == b
	}
	if a.Status != b.Status {
		return false
	}
	av, bv := variantValue(a.Value), variantValue(b.Value)
	return reflect.DeepEqual(av, bv)
}

// buildMessages builds the DataSetMessages of a writer for one cycle: a key
// frame, a delta frame with the changed fields, the queued events, or a
// keep-alive message when nothing was sent for KeepAliveTime. p.mu is held.
func (p *PubSub) buildMessages(w *dataSetWriter, vals []*ua.DataValue, now time.Time) []*message.DataSetMessage {
	g := w.group
	keepAliveDue := func() bool {
		if g.keepAlive <= 0 {
			return w.pds == nil
		}
		return w.lastSent.IsZero() || now.Sub(w.lastSent) >= g.keepAlive
	}
	var out []*message.DataSetMessage
	switch {
	case w.pds == nil || (w.pds.events == nil && len(w.pds.items) == 0):
		// Heartbeat writer.
	case w.pds.events != nil:
		n := len(w.events)
		if w.placed() {
			// The one place of the writer takes one event in an
			// interval; the others wait.
			n = min(n, 1)
		}
		for _, ev := range w.events[:n] {
			dsm := p.newDSM(w, message.DataSetMessageEvent, now)
			if g.enc == encUADP {
				// "The fields of Event DataSetMessages shall be encoded
				// as Variant" (Part 14 §7.2.4.5.7).
				dsm.FieldEncoding = message.FieldEncodingVariant
			} else if dsm.FieldEncoding == message.FieldEncodingDataValue {
				// "For MessageType "ua-event", only Variant or RawData
				// encoding shall be allowed. If bits for DataValue
				// encoding are set, the Variant encoding shall be used"
				// (§7.2.5.4.1).
				dsm.FieldEncoding, dsm.FieldContentMask = message.FieldEncodingVariant, 0
			}
			for i, v := range ev {
				dsm.Fields = append(dsm.Fields, p.field(w, dsm.FieldEncoding, i, &ua.DataValue{EncodingMask: ua.DataValueValue, Value: v}))
			}
			out = append(out, dsm)
		}
		w.events = w.events[n:]
	default:
		kfc := w.cfg.KeyFrameCount
		if kfc == 0 {
			kfc = 1
		}
		if w.needKey || kfc == 1 || w.sinceKey >= kfc-1 || len(w.last) != len(vals) {
			out = append(out, p.keyFrame(w, vals, now))
		} else if w.rawData() {
			// "RawField encoding shall only be applied to Data Key Frame
			// DataSetMessages" (Part 14 §7.2.4.5.11); the KeyFrameCount
			// is the maximum between two of them (§6.2.4.3).
			w.sinceKey++
			if !slices.EqualFunc(w.last, vals, sameValue) {
				out = append(out, p.keyFrame(w, vals, now))
			}
		} else {
			w.sinceKey++
			var dsm *message.DataSetMessage
			var changed []*ua.DataValue
			for i, v := range vals {
				if sameValue(w.last[i], v) {
					continue
				}
				if dsm == nil {
					dsm = p.newDSM(w, message.DataSetMessageDeltaFrame, now)
				}
				dsm.Fields = append(dsm.Fields, p.field(w, dsm.FieldEncoding, i, v))
				changed = append(changed, v)
				w.last[i] = v
			}
			if dsm != nil {
				w.setJSONStatus(dsm, changed)
				out = append(out, dsm)
			}
		}
	}
	if len(out) == 0 && keepAliveDue() {
		out = append(out, p.newDSM(w, message.DataSetMessageKeepAlive, now))
	}
	for _, dsm := range out {
		if dsm.Type == message.DataSetMessageKeepAlive {
			// A keep-alive carries the sequence number of the next data
			// message (Part 14 §7.2.4.5.8, §7.2.5.4).
			dsm.SequenceNumber = w.seq
		} else {
			dsm.SequenceNumber = w.seq
			w.seq++
		}
		if w.group.enc == encJSON {
			// open62541 rejects JSON sequence numbers above 65535.
			dsm.SequenceNumber &= 0xffff
		}
		w.diag.lastSeq, w.diag.lastStatus = uint16(dsm.SequenceNumber), dsm.Status
	}
	if len(out) > 0 {
		w.lastSent = now
	}
	return out
}

// keyFrame builds the key frame of a writer.
func (p *PubSub) keyFrame(w *dataSetWriter, vals []*ua.DataValue, now time.Time) *message.DataSetMessage {
	dsm := p.newDSM(w, message.DataSetMessageKeyFrame, now)
	for i, v := range vals {
		dsm.Fields = append(dsm.Fields, p.field(w, dsm.FieldEncoding, i, v))
	}
	if w.rawData() {
		dsm.Status = rawDataStatus(vals)
	}
	w.setJSONStatus(dsm, vals)
	w.last = vals
	w.sinceKey = 0
	w.needKey = false
	return dsm
}

// rawData reports whether the fields of the writer have the RawData field
// encoding of UADP; for JSON the bit of the DataSetFieldContentMask is
// another option (Part 14 §6.2.4.2 Table 32).
func (w *dataSetWriter) rawData() bool {
	return fieldEncoding(w.group.enc, w.cfg.DataSetFieldContentMask) == message.FieldEncodingRawData
}

// noRawValue reports whether a field has no value RawData can carry.
func noRawValue(dv *ua.DataValue) bool { return isBad(dv.Status) || variantValue(dv.Value) == nil }

// rawDataStatus returns the header Status of a RawData key frame, whose fields
// have none of their own (Part 14 §6.2.4.2 Table 34): Uncertain if one is,
// Uncertain_SubNormal if some have no value, Bad if none has one.
func rawDataStatus(vals []*ua.DataValue) ua.StatusCode {
	st, bad := ua.StatusGood, 0
	for _, v := range vals {
		switch {
		case noRawValue(v):
			bad++
		case !isGood(v.Status):
			st = ua.StatusUncertain
		}
	}
	switch {
	case bad == 0:
		return st
	case bad == len(vals):
		return ua.StatusBad
	default:
		return ua.StatusUncertainSubNormal
	}
}

// setJSONStatus sets the header Status of a JSON DataSetMessage with the
// fields vals in the Variant representation: "A uncertain status is ignored on
// the field level and results in a header status of Uncertain" (Part 14
// §6.2.4.2 Table 35, note b).
func (w *dataSetWriter) setJSONStatus(dsm *message.DataSetMessage, vals []*ua.DataValue) {
	if w.group.enc != encJSON || dsm.FieldEncoding != message.FieldEncodingVariant {
		return
	}
	for _, v := range vals {
		if !isGood(v.Status) && !isBad(v.Status) {
			dsm.Status = ua.StatusUncertain
			return
		}
	}
}

var errRawDataStatus = errors.New("pubsub: a RawData field has no value and the DataSetMessageContentMask no Status to say so")

// checkRawData checks a RawData DataSetMessage: "The DataSetMessage valid bit
// 0 in DataSetFlags1 shall be set to false if the fields do not fulfil these
// requirements at the time the DataSetMessage is created" (Part 14
// §7.2.4.5.11). Nor is one valid whose default values nothing tells from
// values.
func (w *dataSetWriter) checkRawData(dsm *message.DataSetMessage) error {
	if !w.rawData() || len(dsm.Fields) == 0 || dsm.FieldEncoding != message.FieldEncodingRawData {
		return nil
	}
	d := w.pds
	if !d.rawChecked {
		d.rawChecked, d.rawErr = true, uadp.CheckRawData(d.md)
	}
	err := d.rawErr
	if err == nil && w.uadpMask&ua.UADPDataSetMessageContentMaskStatus == 0 && (dsm.Status == ua.StatusBad || dsm.Status == ua.StatusUncertainSubNormal) {
		err = errRawDataStatus
	}
	if err != nil {
		dsm.Valid, dsm.Fields = false, nil
		err = fmt.Errorf("%w (writer %q)", err, w.name)
	}
	return err
}

func (p *PubSub) newDSM(w *dataSetWriter, t message.DataSetMessageType, now time.Time) *message.DataSetMessage {
	g := w.group
	mask := w.cfg.DataSetFieldContentMask
	dsm := &message.DataSetMessage{
		DataSetWriterID:   w.cfg.DataSetWriterID,
		Type:              t,
		Valid:             true,
		UADPMask:          w.uadpMask,
		JSONMask:          w.jsonMask,
		FieldContentMask:  mask,
		FieldEncoding:     fieldEncoding(g.enc, mask),
		Timestamp:         now,
		Status:            ua.StatusGood,
		DataSetWriterName: w.name,
		WriterGroupName:   g.name,
		ConfiguredSize:    w.size,
	}
	if w.placed() {
		dsm.DataSetOffset = w.dsOffset
	}
	if w.pds != nil && w.pds.md != nil && w.pds.md.ConfigurationVersion != nil {
		dsm.MetaDataVersion = *w.pds.md.ConfigurationVersion
	}
	if g.enc == encJSON && w.jsonMask&ua.JSONDataSetMessageContentMaskPublisherID != 0 {
		id := g.conn.pubID
		dsm.PublisherID = &id
	}
	return dsm
}

// fieldEncoding returns the field representation of a DataSetFieldContentMask.
// "If this bit is set for JSON message mapping, it is used as an option in
// VerboseEncoding and it can be combined with the other bits" (Part 14 §6.2.4.2
// Table 32): RawData is a representation for UADP only.
func fieldEncoding(enc encoding, mask ua.DataSetFieldContentMask) message.FieldEncoding {
	switch {
	case enc == encUADP && mask&ua.DataSetFieldContentMaskRawData != 0:
		return message.FieldEncodingRawData
	case mask&(ua.DataSetFieldContentMaskStatusCode|ua.DataSetFieldContentMaskSourceTimestamp|
		ua.DataSetFieldContentMaskServerTimestamp|ua.DataSetFieldContentMaskSourcePicoSeconds|
		ua.DataSetFieldContentMaskServerPicoSeconds) != 0:
		return message.FieldEncodingDataValue
	default:
		return message.FieldEncodingVariant
	}
}

// field builds a message field from a sample, keeping only what the
// DataSetFieldContentMask selects, in the field encoding enc.
func (p *PubSub) field(w *dataSetWriter, enc message.FieldEncoding, i int, dv *ua.DataValue) *message.Field {
	f := &message.Field{Index: uint16(i)}
	if md := w.pds.md; md != nil && i < len(md.Fields) {
		f.Name = md.Fields[i].Name
	}
	mask := w.cfg.DataSetFieldContentMask
	if w.rawData() && enc == message.FieldEncodingRawData && noRawValue(dv) {
		// The default value is sent (Part 14 §6.2.4.2 Table 34).
		f.Value = &ua.DataValue{EncodingMask: ua.DataValueStatusCode, Status: ua.StatusBad}
		return f
	}
	switch enc {
	case message.FieldEncodingVariant, message.FieldEncodingRawData:
		v := dv.Value
		switch {
		case enc != message.FieldEncodingVariant:
		case isBad(dv.Status):
			// With the Variant encoding a Bad status is sent in place of
			// the value (Part 14 §6.2.4.2 Table 34).
			v = ua.MustVariant(dv.Status)
		case w.group.enc == encUADP && !isGood(dv.Status) && v != nil:
			// "If the status is uncertain in variant encoding, the
			// value and the status are encoded as DataValue" (Table 34).
			v = ua.MustVariant(&ua.DataValue{EncodingMask: ua.DataValueValue | ua.DataValueStatusCode, Value: v, Status: dv.Status})
		}
		if v == nil {
			v = ua.MustVariant(nil)
		}
		f.Value = &ua.DataValue{EncodingMask: ua.DataValueValue, Value: v}
	default:
		out := &ua.DataValue{Value: dv.Value}
		if out.Value != nil {
			out.EncodingMask |= ua.DataValueValue
		}
		if mask&ua.DataSetFieldContentMaskStatusCode != 0 && dv.Status != ua.StatusGood {
			out.Status = dv.Status
			out.EncodingMask |= ua.DataValueStatusCode
		}
		if mask&ua.DataSetFieldContentMaskSourceTimestamp != 0 && !dv.SourceTimestamp.IsZero() {
			out.SourceTimestamp = dv.SourceTimestamp
			out.EncodingMask |= ua.DataValueSourceTimestamp
		}
		if mask&ua.DataSetFieldContentMaskSourcePicoSeconds != 0 && dv.SourcePicoseconds != 0 {
			out.SourcePicoseconds = dv.SourcePicoseconds
			out.EncodingMask |= ua.DataValueSourcePicoseconds
		}
		if mask&ua.DataSetFieldContentMaskServerTimestamp != 0 && !dv.ServerTimestamp.IsZero() {
			out.ServerTimestamp = dv.ServerTimestamp
			out.EncodingMask |= ua.DataValueServerTimestamp
		}
		if mask&ua.DataSetFieldContentMaskServerPicoSeconds != 0 && dv.ServerPicoseconds != 0 {
			out.ServerPicoseconds = dv.ServerPicoseconds
			out.EncodingMask |= ua.DataValueServerPicoseconds
		}
		f.Value = out
	}
	return f
}

// encoder packs, encodes and sends the messages of one publish cycle.
type encoder struct {
	p      *PubSub
	g      *writerGroup
	tc     transport.Connection
	pubID  message.PublisherID
	ks     security.KeySource
	mode   ua.MessageSecurityMode
	lookup message.MetaDataLookup
	now    time.Time
	st     *sendStats
	number uint16
	// start is when the cycle started, begin the beginning of the
	// PublishingInterval of a schedule and paced the number of
	// NetworkMessages that waited for their offset.
	start time.Time
	begin int64
	paced int
	// version is the GroupVersion of the messages.
	version uint32
}

var errTooLarge = errors.New("pubsub: DataSetMessage exceeds MaxNetworkMessageSize")

// sendData packs DataSetMessages into NetworkMessages: those with a static
// position where it is (sendStatic), the others per queue, in the
// DataSetOrdering of the group, as many as fit into MaxNetworkMessageSize.
func (e *encoder) sendData(ctx context.Context, outs []*outDSM) {
	g := e.g
	for _, o := range outs {
		if o.err != nil {
			e.fail(o.err, true)
			e.lose([]*outDSM{o})
		}
	}
	ordering := ua.DataSetOrderingTypeUndefined
	single := false
	if g.enc == encUADP {
		ordering = g.uadpMsg.DataSetOrdering
		// Any distribution is allowed for Undefined. Without a
		// PayloadHeader nothing in a NetworkMessage tells its
		// DataSetMessages apart: each is sent alone.
		single = ordering == ua.DataSetOrderingTypeAscendingWriterIDSingle ||
			(ordering == ua.DataSetOrderingTypeUndefined && !e.payloadHeader())
	}
	if ordering != ua.DataSetOrderingTypeUndefined {
		sort.SliceStable(outs, func(i, j int) bool {
			return outs[i].dsm.DataSetWriterID < outs[j].dsm.DataSetWriterID
		})
	}
	maxSize := int(g.cfg.MaxNetworkMessageSize)
	if maxSize == 0 {
		// That of the transport, whatever the credentials. The place of a
		// writer that is not running may have none.
		for _, o := range outs {
			if o.tc != nil {
				maxSize = o.tc.MaxMessageSize()
				break
			}
		}
	}
	outs = e.sendStatic(ctx, outs, ordering, maxSize)
	// Bucket by queue: the group queue first, then the writer queues.
	var chunks [][]*outDSM
	var shared []*outDSM
	own := map[*dataSetWriter]int{}
	for _, o := range outs {
		switch {
		case single:
			chunks = append(chunks, []*outDSM{o})
		case o.own:
			if i, ok := own[o.w]; ok {
				chunks[i] = append(chunks[i], o)
			} else {
				own[o.w] = len(chunks)
				chunks = append(chunks, []*outDSM{o})
			}
		default:
			shared = append(shared, o)
		}
	}
	if len(shared) > 0 {
		chunks = append([][]*outDSM{shared}, chunks...)
	}
	for _, chunk := range chunks {
		if g.enc != encUADP {
			for _, part := range e.packJSON(chunk) {
				e.sendMessages(ctx, part, maxSize)
			}
			continue
		}
		for _, part := range e.pack(chunk, maxSize) {
			e.sendMessages(ctx, part, maxSize)
		}
	}
}

// payloadHeader reports whether the UADP NetworkMessages of the group have a
// PayloadHeader.
func (e *encoder) payloadHeader() bool {
	return e.hasMask(ua.UADPNetworkMessageContentMaskPayloadHeader)
}

func (e *encoder) hasMask(m ua.UADPNetworkMessageContentMask) bool {
	return e.g.uadpMsg.NetworkMessageContentMask&m != 0
}

// packJSON distributes JSON DataSetMessages over NetworkMessages: each has one
// with SingleDataSetMessage; with DataSetClassId "If DataSetMessages have
// different DataSetClassIds they must be sent in individual NetworkMessages"
// (Part 14 §6.3.2.1.1 Table 107).
func (e *encoder) packJSON(outs []*outDSM) [][]*outDSM {
	mask := e.g.jsonMsg.NetworkMessageContentMask
	var parts [][]*outDSM
	for _, o := range outs {
		i := slices.IndexFunc(parts, func(part []*outDSM) bool {
			return mask&ua.JSONNetworkMessageContentMaskSingleDataSetMessage == 0 &&
				(mask&ua.JSONNetworkMessageContentMaskDataSetClassID == 0 || sameClass(part[0].classID(), o.classID()))
		})
		if i < 0 {
			i = len(parts)
			parts = append(parts, nil)
		}
		parts[i] = append(parts[i], o)
	}
	return parts
}

// pack distributes UADP DataSetMessages over NetworkMessages in their order:
// "the Publisher shall fill up each NetworkMessage with DataSets with an
// ascending order of the related DataSetWriterIds as long as the accumulated
// DataSet sizes will not exceed the MaxNetworkMessageSize" (Part 14
// §6.3.1.1.3). A NetworkMessage with several has a payload of at most 65535
// bytes ("If the payload size exceeds 65535, the DataSetMessages shall be
// allocated to separate NetworkMessages", §7.2.4.5.3), with PayloadHeader at
// most 255 (Table 160), one DataSetClassId (Table 97, Table 154) and no
// PromotedFields (Table 154). One DataSetMessage may exceed maxSize: it is
// sent in chunks.
func (e *encoder) pack(outs []*outDSM, maxSize int) [][]*outDSM {
	if len(outs) == 1 && outs[0].dsm.ConfiguredSize == 0 && outs[0].dsm.FieldEncoding != message.FieldEncodingRawData {
		return [][]*outDSM{outs}
	}
	header, trailer, err := e.p.codecs(encUADP).Overhead(e.dataMessage(outs[:1], 1), e.options())
	if err != nil {
		e.fail(err, true)
		e.lose(outs)
		return nil
	}
	ph := e.payloadHeader()
	var parts [][]*outDSM
	var cur []*outDSM
	bytes := 0
	for _, o := range outs {
		if err := e.measure(o, int(o.dsm.ConfiguredSize)); err != nil {
			e.fail(err, true)
			if !ph {
				// Without it the positions of the others would change.
				e.lose(outs)
				return nil
			}
			e.lose([]*outDSM{o})
			continue
		}
		if len(cur) > 0 && !e.fits(cur[0], o, len(cur)+1, bytes+o.size, header, trailer, maxSize) {
			parts = append(parts, cur)
			cur, bytes = nil, 0
		}
		cur = append(cur, o)
		bytes += o.size
	}
	if len(cur) > 0 {
		parts = append(parts, cur)
	}
	return parts
}

// fits tells whether o joins the NetworkMessage of first: it has n
// DataSetMessages of together size bytes then. header and trailer are those of
// a NetworkMessage of one.
func (e *encoder) fits(first, o *outDSM, n, size, header, trailer, maxSize int) bool {
	if e.payloadHeader() {
		if n > uadp.MaxMessages {
			return false
		}
		header += 2 * (n - 1) // DataSetWriterIds
		size += 2 * n         // Sizes
	}
	return size <= uadp.MaxPayloadSize && (maxSize <= 0 || header+size+trailer <= maxSize) && e.joins(first, o)
}

// joins tells whether the header of the NetworkMessage of first describes o
// too.
func (e *encoder) joins(first, o *outDSM) bool {
	return !e.hasMask(ua.UADPNetworkMessageContentMaskPromotedFields) &&
		(!e.hasMask(ua.UADPNetworkMessageContentMaskDataSetClassID) || sameClass(first.classID(), o.classID()))
}

// classID returns the DataSetClassId of the DataSet of the writer, nil if it
// has none.
func (o *outDSM) classID() *ua.GUID {
	if o.w.pds == nil || o.w.pds.md == nil || !hasFieldID(o.w.pds.md.DataSetClassID) {
		return nil
	}
	return o.w.pds.md.DataSetClassID
}

func sameClass(a, b *ua.GUID) bool { return (a == nil && b == nil) || sameGUID(a, b) }

// measure encodes a DataSetMessage that has room bytes in its NetworkMessage,
// 0 if it takes what it needs. One that is larger, "the Publisher shall set
// bit 0 of the DataSetFlags1 to false to indicate that the DataSetMessage is
// not valid" (Part 14 §6.3.1.3.3), and one with a fixed place that cannot be
// encoded (§7.2.4.5.11) is sent as not valid and counts as not sent.
func (e *encoder) measure(o *outDSM, room int) error {
	n, err := e.p.codecs(encUADP).MessageSize(e.dataMessage([]*outDSM{o}, 1), o.dsm, e.options())
	if err == nil && (room == 0 || n <= room) {
		o.size = max(n, room)
		return nil
	}
	if err == nil {
		err = fmt.Errorf("%w: %d > %d bytes (writer %q)", errNoRoom, n, room, o.w.name)
	}
	raw := o.dsm.FieldEncoding == message.FieldEncodingRawData && e.payloadHeader()
	if room == 0 && !o.w.placed() && !raw {
		return err
	}
	e.fail(err, true)
	e.lose([]*outDSM{o})
	o.dsm.Valid, o.dsm.Fields = false, nil
	o.size = room
	if room == 0 {
		// Its header only, which was encoded before.
		o.size, _ = e.p.codecs(encUADP).MessageSize(e.dataMessage([]*outDSM{o}, 1), o.dsm, e.options())
	}
	return nil
}

var (
	errNoRoom = errors.New("pubsub: DataSetMessage exceeds its ConfiguredSize or reaches the DataSetOffset of the next one")
	errLayout = errors.New("pubsub: NetworkMessageNumber and DataSetOffset of the writers contradict the DataSetOrdering or the header of their NetworkMessage")
)

// slotKey is a NetworkMessage of static layout: the NetworkMessageNumber and
// the writer with a queue of its own, nil for the queue of the group.
type slotKey struct {
	number uint16
	own    *dataSetWriter
}

// sendStatic sends the DataSetMessages of the writers with a static position
// (Part 14 §6.3.1.3): each at its DataSetOffset in the NetworkMessage with
// its NetworkMessageNumber. It returns the others, which go into
// NetworkMessages with higher numbers. A layout that cannot be sent is an
// error: nothing is sent in another place than the configured one.
func (e *encoder) sendStatic(ctx context.Context, outs []*outDSM, ordering ua.DataSetOrderingType, maxSize int) []*outDSM {
	slots := map[slotKey][]*outDSM{}
	var keys []slotKey
	var rest []*outDSM
	for _, o := range outs {
		if !o.w.placed() {
			rest = append(rest, o)
			continue
		}
		k := slotKey{number: o.w.nmNumber}
		if o.own {
			k.own = o.w
		}
		if slots[k] == nil {
			keys = append(keys, k)
		}
		slots[k] = append(slots[k], o)
		e.number = max(e.number, k.number)
	}
	if len(keys) == 0 {
		return outs
	}
	sort.SliceStable(keys, func(i, j int) bool { return keys[i].number < keys[j].number })
	var sequence []*outDSM
	for _, k := range keys {
		slot := slots[k]
		sort.SliceStable(slot, func(i, j int) bool { return slot[i].w.dsOffset < slot[j].w.dsOffset })
		sequence = append(sequence, slot...)
	}
	if ordering != ua.DataSetOrderingTypeUndefined && !ascending(append(sequence, rest...), ordering == ua.DataSetOrderingTypeAscendingWriterIDSingle) {
		e.fail(errLayout, true)
		e.lose(outs)
		return nil
	}
	for _, k := range keys {
		e.sendSlot(ctx, slots[k], k.number, maxSize)
	}
	return rest
}

// ascending checks the DataSetOrdering of DataSetMessages with a static
// position, in the order they are sent: the DataSetWriterIds ascend and, for
// AscendingWriterIdSingle, no two share a NetworkMessage.
func ascending(outs []*outDSM, single bool) bool {
	for i, o := range outs {
		if i == 0 || o.own || outs[i-1].own {
			continue
		}
		p := outs[i-1]
		if o.dsm.DataSetWriterID < p.dsm.DataSetWriterID || (single && o.w.placed() && o.w.nmNumber == p.w.nmNumber) {
			return false
		}
	}
	return true
}

// sendSlot sends a NetworkMessage of static layout, unless no writer has a
// message for it.
func (e *encoder) sendSlot(ctx context.Context, slot []*outDSM, number uint16, maxSize int) {
	live := false
	last := slot[len(slot)-1]
	for i, o := range slot {
		if i > 0 && !e.joins(slot[0], o) {
			e.fail(errLayout, true)
			e.lose(slot)
			return
		}
		if o.filler {
			continue
		}
		live = true
		room := int(o.dsm.ConfiguredSize)
		if room == 0 && i+1 < len(slot) {
			room = int(slot[i+1].w.dsOffset) - int(o.w.dsOffset)
		}
		// A placed message is sent, as not valid if need be.
		_ = e.measure(o, room)
	}
	if !live {
		return
	}
	b, err := e.encode(e.dataMessage(slot, number))
	if payload := int(last.w.dsOffset) + last.size - int(slot[0].w.dsOffset); err == nil && len(slot) > 1 && payload > uadp.MaxPayloadSize {
		err = fmt.Errorf("%w: NetworkMessage %d of static layout, payload of %d > %d bytes", errTooLarge, number, payload, uadp.MaxPayloadSize)
	}
	if err == nil && maxSize > 0 && len(b) > maxSize {
		err = fmt.Errorf("%w: NetworkMessage %d of static layout, %d > %d bytes", errTooLarge, number, len(b), maxSize)
	}
	if err != nil {
		e.fail(err, true)
		e.lose(slot)
		return
	}
	e.transmit(ctx, slot, b, encUADP.contentType())
}

// sendMessages sends DataSetMessages in one NetworkMessage. If it exceeds
// maxSize, a JSON one is halved and a UADP one, which has a single
// DataSetMessage then (pack), is sent in chunks.
func (e *encoder) sendMessages(ctx context.Context, outs []*outDSM, maxSize int) {
	b, err := e.encode(e.dataMessage(outs, e.number+1))
	large := maxSize > 0 && len(b) > maxSize
	var ct string
	if err == nil && !large {
		b, ct, err = e.p.body(e.g.conn, outs[0].tc, e.g.enc, b)
	}
	if err != nil {
		e.fail(err, true)
		e.lose(outs)
		return
	}
	if large {
		switch h := len(outs) / 2; {
		case h > 0:
			e.sendMessages(ctx, outs[:h], maxSize)
			e.sendMessages(ctx, outs[h:], maxSize)
		case e.g.enc == encUADP:
			e.sendChunks(ctx, outs[0], maxSize)
		default:
			e.fail(fmt.Errorf("%w: %d > %d bytes (writer %q)", errTooLarge, len(b), maxSize, outs[0].w.name), true)
			e.lose(outs)
		}
		return
	}
	e.number++
	e.transmit(ctx, outs, b, ct)
}

// transmit sends an encoded NetworkMessage of DataSetMessages.
func (e *encoder) transmit(ctx context.Context, outs []*outDSM, b []byte, contentType string) {
	g := e.g
	var own *dataSetWriter
	if outs[0].own {
		own = outs[0].w
	}
	opts := transport.PublishOptions{Topic: outs[0].topic, QoS: outs[0].qos,
		ContentType: contentType, MessageType: transport.MessageTypeData, Properties: messageProperties(g, own)}
	if !e.pace(ctx) || !e.send(ctx, outs[0].tc, b, opts) {
		e.lose(outs)
		return
	}
	g.seqs.nm.Add(1)
	for _, o := range outs {
		e.sent(o)
	}
}

// sent counts a DataSetMessage that was sent; one that is not valid is none.
func (e *encoder) sent(o *outDSM) {
	switch {
	case !o.dsm.Valid:
	case o.dsm.Type == message.DataSetMessageKeepAlive:
		e.st.ka[o.w]++
	default:
		e.st.dsm[o.w]++
	}
}

// sendChunks sends a UADP NetworkMessage of a single DataSetMessage that
// exceeds maxSize as chunks (Part 14 §7.2.4.4.4): each chunk is a
// NetworkMessage of its own, with its own GroupHeader numbers and, when
// the group is secured, its own security header and nonce.
func (e *encoder) sendChunks(ctx context.Context, o *outDSM, maxSize int) {
	g := e.g
	parts, err := e.p.codecs(g.enc).EncodeChunks(e.dataMessage([]*outDSM{o}, e.number+1), e.options(), maxSize)
	if err != nil {
		e.fail(fmt.Errorf("%w: chunks of writer %q: %w", errTooLarge, o.w.name, err), true)
		e.lose([]*outDSM{o})
		return
	}
	n := uint16(len(parts))
	e.number += n
	// The sequence numbers of the chunks are used even if a chunk is
	// not sent: a subscriber must not mistake a later chunk for one of
	// them.
	g.seqs.nm.Add(uint32(n))
	var own *dataSetWriter
	if o.own {
		own = o.w
	}
	opts := transport.PublishOptions{Topic: o.topic, QoS: o.qos,
		ContentType: g.enc.contentType(), MessageType: transport.MessageTypeData, Properties: messageProperties(g, own)}
	for _, b := range parts {
		if !e.pace(ctx) || !e.send(ctx, o.tc, b, opts) {
			e.lose([]*outDSM{o})
			return
		}
		e.st.chunks++
	}
	e.sent(o)
}

// announceMetaData sends the DataSetMetaData announcement of a writer of a
// datagram group.
func (e *encoder) announceMetaData(ctx context.Context, w *dataSetWriter) {
	if e.announce(ctx, &message.Discovery{
		Type:            message.DiscoveryDataSetMetaData,
		DataSetWriterID: w.cfg.DataSetWriterID,
		MetaData:        w.pds.md,
		StatusCode:      ua.StatusGood,
	}) {
		e.st.meta[w] = true
	}
}

// announce sends an announcement of a datagram group without a probe, chunked
// above the DiscoveryMaxMessageSize. It reports whether it was sent.
func (e *encoder) announce(ctx context.Context, d *message.Discovery) bool {
	g := e.g
	d.SequenceNumber = g.conn.nextAnnouncement()
	d.Layout = e.p.opts.discovery.Layout
	nm := &message.NetworkMessage{
		Type:        message.NetworkMessageDiscoveryResponse,
		UADPMask:    ua.UADPNetworkMessageContentMaskPublisherID,
		PublisherID: e.pubID,
		Discovery:   d,
	}
	cd := e.p.codecs(g.enc)
	opts := e.options()
	b, err := cd.Encode(nm, opts)
	parts := [][]byte{b}
	if maxSize := discoveryMaxSize(g.conn, e.tc); err == nil && maxSize > 0 && len(b) > maxSize {
		parts, err = cd.EncodeChunks(nm, opts, maxSize)
	}
	if err != nil {
		e.fail(err, true)
		return false
	}
	for _, b := range parts {
		if !e.send(ctx, e.tc, b, transport.PublishOptions{}) {
			return false
		}
		if len(parts) > 1 {
			e.st.chunks++
		}
	}
	e.st.announced++
	return true
}

// dataMessage builds the NetworkMessage of DataSetMessages, which has the
// NetworkMessageNumber number in its PublishingInterval.
func (e *encoder) dataMessage(chunk []*outDSM, number uint16) *message.NetworkMessage {
	g := e.g
	nm := &message.NetworkMessage{
		Type:        message.NetworkMessageDataSet,
		PublisherID: e.pubID,
		Timestamp:   e.now,
	}
	for _, o := range chunk {
		nm.Messages = append(nm.Messages, o.dsm)
	}
	if g.enc == encUADP {
		nm.UADPMask = g.uadpMsg.NetworkMessageContentMask
		nm.GroupHeader = message.GroupHeader{
			WriterGroupID:        g.cfg.WriterGroupID,
			GroupVersion:         e.version,
			NetworkMessageNumber: number,
			SequenceNumber:       g.seqs.next(),
		}
	} else {
		nm.JSONMask = g.jsonMsg.NetworkMessageContentMask
		nm.MessageID = uuid.NewString()
		nm.WriterGroupName = g.name
	}
	// The DataSetMessages of a NetworkMessage with a DataSetClassId have the
	// same one (pack, packJSON).
	nm.DataSetClassID = chunk[0].classID()
	return nm
}

func (e *encoder) encode(nm *message.NetworkMessage) ([]byte, error) {
	return e.p.codecs(e.g.enc).Encode(nm, e.options())
}

// options are the encoding options of the group: a secured UADP group
// takes a fresh nonce sequence number for every message and chunk.
func (e *encoder) options() *uadp.EncodeOptions {
	opts := &uadp.EncodeOptions{MetaData: e.lookup}
	if e.mode > ua.MessageSecurityModeNone && e.g.enc == encUADP {
		opts.SecurityMode = e.mode
		opts.Keys = e.ks
		opts.NextNonceSequenceForToken = e.g.nextNonce
	}
	return opts
}

// lose records the writers of DataSetMessages that were not sent.
func (e *encoder) lose(chunk []*outDSM) {
	for _, o := range chunk {
		if o.filler || o.lost {
			continue
		}
		o.lost = true
		e.st.failed[o.w]++
		if o.dsm.Type != message.DataSetMessageKeepAlive {
			e.st.lost[o.w] = true
		}
	}
}

// messageProperties returns the GroupProperties of g and, for a message of
// one writer, its DataSetWriterProperties, which take precedence: broker
// transports map some of them to message properties (AMQP, Part 14
// Table B.2). It is nil without properties.
func messageProperties(g *writerGroup, w *dataSetWriter) map[string]any {
	var props map[string]any
	add := func(kvs []*ua.KeyValuePair) {
		for _, kv := range kvs {
			if kv == nil || kv.Key == nil {
				continue
			}
			if props == nil {
				props = map[string]any{}
			}
			props[kv.Key.Name] = variantValue(kv.Value)
		}
	}
	add(g.cfg.GroupProperties)
	if w != nil {
		add(w.cfg.DataSetWriterProperties)
	}
	return props
}

func (e *encoder) fail(err error, encode bool) {
	if encode {
		e.st.encErr++
		if isSecurityError(err) {
			e.st.secErr++
		}
	} else {
		e.st.sendErr++
	}
	e.st.lastErr = err
	e.p.log.Warn("pubsub: publish failed", "writer_group", e.g.name, "error", err)
}

// send sends an encoded message, repeating it as the datagram transport
// settings ask.
func (e *encoder) send(ctx context.Context, tc transport.Connection, b []byte, opts transport.PublishOptions) bool {
	if err := tc.Send(ctx, b, opts); err != nil {
		if ctx.Err() == nil {
			e.fail(err, false)
		}
		return false
	}
	e.st.nm++
	e.st.bytes += uint64(len(b))
	if ts := e.g.dgramTS; ts != nil {
		delay := duration(ts.MessageRepeatDelay)
		for range ts.MessageRepeatCount {
			if delay > 0 {
				t := time.NewTimer(delay)
				select {
				case <-ctx.Done():
					t.Stop()
					return true
				case <-t.C:
				}
			}
			if err := tc.Send(ctx, b, opts); err != nil {
				return true
			}
			e.st.nm++
			e.st.bytes += uint64(len(b))
		}
	}
	return true
}

// sendMetaData announces the DataSetMetaData of a writer on its
// MetaDataQueueName over tc, retained by the broker for late subscribers, or on
// the datagram connection.
func (e *encoder) sendMetaData(ctx context.Context, w *dataSetWriter, tc transport.Connection) {
	g := e.g
	md := w.pds.md
	if w.brokerTS == nil {
		e.announceMetaData(ctx, w)
		return
	}
	var b []byte
	var err error
	if g.enc == encJSON {
		b, err = e.p.codecs(encJSON).EncodeMetaData(&jsonmsg.MetaDataMessage{
			MessageID:       uuid.NewString(),
			PublisherID:     e.pubID,
			DataSetWriterID: w.cfg.DataSetWriterID,
			WriterGroupName: g.name,
			MetaData:        md,
			Timestamp:       e.now,
		})
	} else {
		b, err = e.encode(&message.NetworkMessage{
			Type:        message.NetworkMessageDiscoveryResponse,
			UADPMask:    ua.UADPNetworkMessageContentMaskPublisherID,
			PublisherID: e.pubID,
			Discovery: &message.Discovery{
				Type:            message.DiscoveryDataSetMetaData,
				SequenceNumber:  g.conn.nextAnnouncement(),
				DataSetWriterID: w.cfg.DataSetWriterID,
				MetaData:        md,
				StatusCode:      ua.StatusGood,
			},
		})
	}
	if err != nil {
		e.fail(err, true)
		return
	}
	// The body of a metadata message is a JSON ua-metadata message or a
	// UADP discovery response: the content type is that of the mapping
	// (Part 14 §7.3.4.9).
	b, ct, err := e.p.body(g.conn, tc, g.enc, b)
	if err != nil {
		e.fail(err, true)
		return
	}
	opts := transport.PublishOptions{Topic: w.brokerTS.MetaDataQueueName, QoS: metaDataQoS(tc), Retain: true,
		ContentType: ct, MessageType: transport.MessageTypeMetaData, Properties: messageProperties(g, w)}
	if e.send(ctx, tc, b, opts) {
		e.st.meta[w] = true
	}
}
