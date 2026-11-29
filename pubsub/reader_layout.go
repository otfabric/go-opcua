// SPDX-License-Identifier: MIT

package pubsub

import (
	"slices"

	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/ua"
)

// readerLayout is the layout of a UADP reader with a GroupVersion, kept
// current from the network: "The Publisher shall send this message without a
// corresponding discovery probe if the configuration of the WriterGroup
// changed" (Part 14 §7.2.4.6.9), and a reader that meets another GroupVersion
// asks for it, like for a DataSetMetaData. The configuration of the reader stays
// what it is: the layout is that of the running reader. It is guarded by
// PubSub.mu.
type readerLayout struct {
	// number and offset tell whether the reader was configured with a
	// NetworkMessageNumber and a DataSetOffset.
	number, offset bool
	// needed: the messages have the GroupVersion seen, which is not that
	// of the reader; denied is one the Publisher has no usable layout
	// for.
	needed       bool
	seen, denied uint32
	// cached is the last configuration announced, nil if none was.
	cached *announcedLayout
}

type announcedLayout struct {
	version        uint32
	number, offset uint16
	// static: without a position the messages have a PayloadHeader.
	static bool
}

// layoutMismatch notes that the messages of a reader have the GroupVersion v,
// which is not that of the reader. The configuration of v that was announced
// is applied; without, the reader asks for it. p.mu is held.
func (p *PubSub) layoutMismatch(r *dataSetReader, v uint32) {
	l := &r.layout
	if v == 0 {
		return
	}
	l.seen = v
	if p.applyLayout(r) || l.denied == v {
		return
	}
	l.needed = true
	p.wantProbe(r, &r.conf)
}

// applyLayout applies the announced configuration of the GroupVersion the
// messages of a reader have. p.mu is held.
func (p *PubSub) applyLayout(r *dataSetReader) bool {
	l := &r.layout
	a := l.cached
	if a == nil || a.version != l.seen || a.version == r.groupVersion {
		return false
	}
	if l.offset && a.offset == 0 && a.static {
		// The position of the DataSetMessages of the reader is not
		// guaranteed, and nothing else says whose they are.
		l.denied, l.needed = l.seen, false
		return false
	}
	r.groupVersion = a.version
	if l.number {
		r.nmNumber = a.number
	}
	if l.offset {
		r.dsOffset = a.offset
	}
	l.needed = false
	r.conf.wait = 0
	p.log.Info("pubsub: reader layout updated", "reader", r.name, "groupVersion", r.groupVersion,
		"networkMessageNumber", r.nmNumber, "dataSetOffset", r.dsOffset)
	return true
}

// applyWriterConfig takes the DataSetWriter configuration announcement of a
// publisher for the readers of its DataSetWriters that have a GroupVersion.
// mode and keyGroup are the security of the message: readers that require more
// do not take it.
func (p *PubSub) applyWriterConfig(c *connection, gen uint64, pub message.PublisherID, d *message.Discovery, mode ua.MessageSecurityMode, keyGroup string) {
	gs, _ := eoValue(d.WriterGroup.MessageSettings).(*ua.UADPWriterGroupMessageDataType)
	p.lock()
	defer p.unlock()
	if c.gen != gen {
		return
	}
	for _, g := range c.rgs {
		for _, r := range g.readers {
			id := r.cfg.DataSetWriterID
			i := slices.Index(d.DataSetWriterIDs, id)
			if id == 0 || i < 0 || !r.running || r.groupVersion == 0 || (r.hasPub && !samePublisher(r.pub, pub, encUADP)) {
				continue
			}
			if r.cfg.WriterGroupID != 0 && r.cfg.WriterGroupID != d.WriterGroup.WriterGroupID {
				continue
			}
			if r.mode > ua.MessageSecurityModeNone && (mode < r.mode || r.groupID != keyGroup) {
				continue
			}
			l := &r.layout
			a := layoutOfWriter(d.WriterGroup, gs, id)
			if !isGood(d.StatusCodes[i]) || a == nil {
				// Until "all needed announcements are received or
				// denied" (§7.2.4.6.12.2).
				l.denied, l.needed = l.seen, false
				continue
			}
			l.cached = a
			p.applyLayout(r)
		}
	}
}

// layoutOfWriter returns the layout an announcement gives for a DataSetWriter,
// nil if it gives none.
func layoutOfWriter(g *ua.WriterGroupDataType, gs *ua.UADPWriterGroupMessageDataType, id uint16) *announcedLayout {
	i := slices.IndexFunc(g.DataSetWriters, func(w *ua.DataSetWriterDataType) bool { return w != nil && w.DataSetWriterID == id })
	if gs == nil || i < 0 {
		return nil
	}
	a := &announcedLayout{version: gs.GroupVersion, static: gs.NetworkMessageContentMask&ua.UADPNetworkMessageContentMaskPayloadHeader == 0}
	if ws, ok := eoValue(g.DataSetWriters[i].MessageSettings).(*ua.UADPDataSetWriterMessageDataType); ok {
		a.number, a.offset = ws.NetworkMessageNumber, ws.DataSetOffset
	}
	return a
}
