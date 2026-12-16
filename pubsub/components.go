// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"fmt"
	"slices"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-opcua/internal/keyservices"
	"github.com/otfabric/go-opcua/pubsub/jsonmsg"
	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/pubsub/uadp"
	"github.com/otfabric/go-opcua/ua"
)

// publishedDataSet is a PublishedDataSet. It has no state machine.
type publishedDataSet struct {
	base
	cfg    *ua.PublishedDataSetDataType
	items  []*ua.PublishedVariableDataType
	events *ua.PublishedEventsDataType
	md     *ua.DataSetMetaDataType
	// rawErr is the restriction of RawData the DataSet does not meet, once
	// rawChecked.
	rawErr     error
	rawChecked bool
	// action is the PublishedAction (Part 14 §6.2.3.10.3 in 1.05) of an
	// Action data set: md is the response DataSetMetaData, action holds
	// the request DataSetMetaData and the Action targets.
	action *ua.PublishedActionDataType
	// methods are the Methods of the targets of a PublishedActionMethod,
	// by ActionTargetId.
	methods map[uint16]*ua.ActionMethodDataType
}

func (d *publishedDataSet) config() *ua.PublishedDataSetDataType {
	c, _ := clone(d.cfg)
	return c
}

type connection struct {
	base
	cfg *ua.PubSubConnectionDataType // without groups
	// pubID is the PublisherId, the default one without a configured one;
	// hasPub tells that the configuration has it.
	pubID  message.PublisherID
	hasPub bool
	url    string
	iface  string
	broker bool
	wgs    []*writerGroup
	rgs    []*readerGroup

	// gen identifies the current run of the connection goroutine; cancel
	// stops it. tc is the open transport, nil until it is open.
	gen    uint64
	cancel context.CancelFunc
	tc     transport.Connection
	kick   chan struct{}
	// tcUnicast is what tc tells of its address (transportUnicast);
	// tcUnicastKnown is false when it tells nothing.
	tcUnicast, tcUnicastKnown bool
	// exited holds the connection in Error after application code ended
	// one of its goroutines, until the RetryInterval passed (exit.go).
	exited bool
	// topics are the subscriptions the connection should have.
	topics map[string]byte

	// disc is the discovery configuration; shared tells whether the
	// connection address reaches the publishers and the subscribers alike
	// (multicast). dtc is the open transport of the DiscoveryAddress, nil
	// without.
	disc   datagramDiscovery
	shared bool
	dtc    transport.Connection
	// addr and daddr are the discovery domains of the open address and
	// DiscoveryAddress.
	addr, daddr discoveryDomain
	// reasm reassembles the chunked NetworkMessages the connection
	// receives; annSeq numbers the announcements of its PublisherId and limiter
	// bounds those sent in answer to probes.
	reasm *uadp.Reassembler
	// rawTypes are the DataTypes of the DataSetMetaData of the readers, Action
	// writers and calls, indexes what their JSON messages are decoded with.
	rawTypes *uadp.RawDataTypes
	indexes  *jsonmsg.MetaDataIndexes
	annSeq   *atomic.Uint32
	// nonces are the MessageNonce sequence numbers of the secured
	// messages the connection received, requests those of the
	// ActionRequests (see nonceTracker).
	nonces   *nonceTracker
	requests *nonceTracker
	limiter  *discoveryLimiter
	// links are the transports of the queues with credentials of their own;
	// idle is set when the transport of the connection has no use.
	links map[brokerAuth]*queueLink
	idle  bool
	// receivers are the open addresses of the DataSetReaders.
	receivers map[receiveAddress]*addressReceiver
	// delayed are the announcements that wait for the limiter, answers is
	// the timer of the next one.
	delayed map[discoveryKey]*probeAnswer
	answers *timerRef
	// cyclic is the timer of the next cyclic announcement of the
	// PubSubConnection, due when that is.
	cyclic *timerRef
	due    time.Time
	// gzip compresses the JSON messages the connection sends
	// (JsonCompression); gzipWarned is set once it was logged that the
	// transport cannot carry the compressed content type.
	gzip       bool
	gzipWarned atomic.Bool

	// subsCh is closed (and replaced) whenever the connection goroutine
	// updated its subscriptions; subscribed are the topics it has. Both
	// belong to the current run (gen); subsCh is nil while stopped.
	// topicsSeq counts the changes of topics, syncedSeq is the change the
	// subscriptions reflect.
	subsCh     chan struct{}
	subscribed map[string]bool
	// ready is closed once the run's first subscriptions are in place (or
	// failed): the writer groups of the connection publish only then, so
	// that its own readers and probe listener hear the first messages.
	ready     chan struct{}
	topicsSeq uint64
	syncedSeq uint64
	// act is the state of the PubSub Actions of the current run.
	act actionState
}

func (c *connection) config() *ua.PubSubConnectionDataType {
	out, _ := clone(c.cfg)
	out.Enabled = c.enabled
	for _, g := range c.wgs {
		out.WriterGroups = append(out.WriterGroups, g.config())
	}
	for _, g := range c.rgs {
		out.ReaderGroups = append(out.ReaderGroups, g.config())
	}
	return out
}

type writerGroup struct {
	base
	conn *connection
	// sourceRead is closed when the read of the DataSource for the group
	// that runs ends, nil without one; sourceLate tells that the last cycle
	// did not read in time (readSource).
	sourceRead chan struct{}
	sourceLate bool
	// exited holds the group in Error after application code ended its
	// goroutine, until the RetryInterval passed (exit.go).
	exited   bool
	cfg      *ua.WriterGroupDataType // without writers
	enc      encoding
	uadpMsg  *ua.UADPWriterGroupMessageDataType
	jsonMsg  *ua.JSONWriterGroupMessageDataType
	brokerTS *ua.BrokerWriterGroupTransportDataType
	dgramTS  *ua.DatagramWriterGroupTransportDataType
	// announce is the DiscoveryAnnounceRate of the group
	// (DatagramWriterGroupTransport2DataType), 0 if it has none.
	announce time.Duration
	// auth is that of the queue of the group (queueAuth).
	auth brokerAuth
	// changed are the DataSetWriterIds of the writers added or removed
	// since the last configuration announcement, cfgSentAt is when the
	// last cyclic one was sent.
	changed   map[uint16]bool
	cfgSentAt time.Time
	// url is the Address of the group, "" without; tc is its open transport
	// (groupTC) and openErr why it is not open yet.
	url       string
	tc        transport.Connection
	openErr   error
	interval  time.Duration
	keepAlive time.Duration
	// schedule is the timing inside the PublishingInterval, nil if it is
	// not configured.
	schedule *schedule
	mode     ua.MessageSecurityMode
	writers  []*dataSetWriter
	// versions are the used GroupVersions, layout is the current layout and
	// versionUsed whether its version is used. configured is the configured
	// version until then, 0 for none. building: the group is added or
	// removed with its writers.
	versions    *groupVersions
	layout      groupLayout
	versionUsed bool
	configured  uint32
	building    bool
	// held: a change holds the group back (Change); versionChanged: it
	// changed the version, which was oldVersion.
	held, versionChanged bool
	oldVersion           uint32

	gen    uint64
	cancel context.CancelFunc
	keysOK bool
	// keysErr is ErrKeyExpired if the keys of the group expired.
	keysErr error

	seqs *groupSequences
	// nonces are the MessageNonces of the group, which those of the same
	// nonceSequenceKey share.
	nonces *nonceCounter
}

// nextNonce is the sequence number of the next secured message of the
// group under the token of its keys (Part 14 §7.2.4.4.3.2).
func (g *writerGroup) nextNonce(tokenID uint32) uint32 { return g.nonces.next(tokenID) }

func (g *writerGroup) config() *ua.WriterGroupDataType {
	out, _ := clone(g.cfg)
	out.Enabled = g.enabled
	for _, w := range g.writers {
		out.DataSetWriters = append(out.DataSetWriters, w.config())
	}
	return out
}

type dataSetWriter struct {
	base
	group    *writerGroup
	cfg      *ua.DataSetWriterDataType
	pds      *publishedDataSet
	uadpMask ua.UADPDataSetMessageContentMask
	jsonMask ua.JSONDataSetMessageContentMask
	brokerTS *ua.BrokerDataSetWriterTransportDataType
	// auth is that of the queues of the writer (queueAuth).
	auth brokerAuth
	// The ConfiguredSize, NetworkMessageNumber and DataSetOffset of a UADP
	// writer (Part 14 §6.3.1.3.3 to §6.3.1.3.5).
	size     uint16
	nmNumber uint16
	dsOffset uint16

	// Publishing state, guarded by PubSub.mu.
	running     bool
	seq         uint32 // SequenceNumber of the next DataSetMessage
	sinceKey    uint32
	needKey     bool
	last        []*ua.DataValue
	lastSent    time.Time
	metaPending bool
	metaSentAt  time.Time
	// changed is set until the writer runs, if it was added while the
	// runtime runs.
	changed  bool
	evGen    uint64
	evCancel func()
	// evTail is closed when the last EventSource call of the writer
	// (goWriterEvents) has returned; nil before the first. Under p.mu.
	evTail chan struct{}
	// events are the queued events of PublishedEvents (event_queue.go),
	// evOrdinary the number of them that are not audit events; evMarked
	// is set when the EventSource is an AuditEventSource, which alone
	// limits them to maxOrdinaryEvents.
	events     []writerEvent
	evOrdinary int
	evMarked   bool
}

// placed reports whether the DataSetMessages of the writer have a static
// position: "If the value of one of the two parameters is 0, the position is
// not guaranteed to be static" (Part 14 §6.3.1.3.1).
func (w *dataSetWriter) placed() bool { return w.nmNumber != 0 && w.dsOffset != 0 }

func (w *dataSetWriter) config() *ua.DataSetWriterDataType {
	out, _ := clone(w.cfg)
	out.Enabled = w.enabled
	return out
}

type readerGroup struct {
	base
	conn    *connection
	cfg     *ua.ReaderGroupDataType // without readers
	readers []*dataSetReader
}

func (g *readerGroup) config() *ua.ReaderGroupDataType {
	out, _ := clone(g.cfg)
	out.Enabled = g.enabled
	for _, r := range g.readers {
		out.DataSetReaders = append(out.DataSetReaders, r.config())
	}
	return out
}

type dataSetReader struct {
	base
	// lane delivers its DataSets to the DataSetHandlers, writes makes the
	// calls of the TargetWriter.
	lane     *deliveryLane
	writes   *writeLane
	group    *readerGroup
	cfg      *ua.DataSetReaderDataType
	pub      message.PublisherID
	hasPub   bool
	at       receiveAddress
	enc      encoding
	md       *ua.DataSetMetaDataType
	brokerTS *ua.BrokerDataSetReaderTransportDataType
	// auth is that of the queues of the reader (queueAuth).
	auth    brokerAuth
	targets []*ua.FieldTargetDataType
	mirror  *ua.SubscribedDataSetMirrorDataType
	timeout time.Duration
	mode    ua.MessageSecurityMode
	groupID string
	// The GroupVersion, NetworkMessageNumber and DataSetOffset of a UADP
	// reader (Part 14 §6.3.1.4.1 to §6.3.1.4.3), 0 if not set.
	groupVersion uint32
	nmNumber     uint16
	dsOffset     uint16
	// classID is the DataSetClassId filter of a UADP reader, nil for none.
	classID *ua.GUID
	// proc is the ProcessingOffset of a UADP reader, nil if a DataSet is
	// processed when it is received.
	proc *processing

	// Subscribing state, guarded by PubSub.mu.
	running bool
	// held: the change that added the reader holds it back (Change).
	held bool
	// keysExpired: the reader is in Error because its keys expired.
	keysExpired bool
	timer       *timerRef
	lastRecv    time.Time
	streams     map[streamKey]*stream
	// lastGood is the last usable value per target variable.
	lastGood []*ua.DataValue
	// Discovery (Part 14 §7.2.4.6.12): heard is set by a NetworkMessage
	// the header of which matches, needMeta by a DataSetMessage of
	// another MajorVersion; meta and conf are the probes for the
	// DataSetMetaData and the DataSetWriter configuration.
	heard    bool
	needMeta bool
	// wanted is the version of the last DataSetMessage that did not match
	// the DataSetMetaData, denied that for which the Publisher has no
	// DataSetMetaData, nil for none.
	wanted ua.ConfigurationVersionDataType
	denied *ua.ConfigurationVersionDataType
	meta   probing
	conf   probing
	// layout is the configuration of the layout from the network.
	layout readerLayout
	// names is the index of the field names of md, built for namesOf
	// (see fieldNames); guarded by PubSub.mu.
	names   map[string]int
	namesOf *ua.DataSetMetaDataType
}

// fieldNames returns the position of every field name of the reader's
// DataSetMetaData, the first field of a name where several have it. The
// index is built once per DataSetMetaData: r.md is replaced, never changed,
// so the index is current while it was built for r.md. p.mu is held.
func (r *dataSetReader) fieldNames() map[string]int {
	if r.md == nil {
		return nil
	}
	if r.names == nil || r.namesOf != r.md {
		r.names = make(map[string]int, len(r.md.Fields))
		for i, f := range r.md.Fields {
			if f == nil {
				continue
			}
			if _, ok := r.names[f.Name]; !ok {
				r.names[f.Name] = i
			}
		}
		r.namesOf = r.md
	}
	return r.names
}

func (r *dataSetReader) config() *ua.DataSetReaderDataType {
	out, _ := clone(r.cfg)
	out.Enabled = r.enabled
	if r.md != nil {
		out.DataSetMetaData, _ = clone(r.md)
	}
	return out
}

// chanMutex is a mutex whose Lock can be abandoned when a context ends.
type chanMutex struct{ ch chan struct{} }

func (m *chanMutex) init() { m.ch = make(chan struct{}, 1) }

func (m *chanMutex) lock(ctx context.Context) bool {
	select {
	case m.ch <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func (m *chanMutex) unlock() { <-m.ch }

// AddPublishedDataSet adds a PublishedDataSet. Without DataSetMetaData, or
// with one without fields, the metadata is derived from the published
// variables (through the [FieldMetaDataResolver] of the DataSource if it has
// one). A ConfigurationVersion of 0 is set to the current VersionTime.
func (p *PubSub) AddPublishedDataSet(cfg *ua.PublishedDataSetDataType) (ComponentID, error) {
	fields, uris := p.resolveFields(cfg), p.namespaceArray()
	p.lock()
	defer p.unlock()
	p.asked = asked{fields: fields, namespaces: uris}
	defer func() { p.asked = asked{} }()
	if p.closed {
		return 0, ErrClosed
	}
	return p.addPublishedDataSetLocked(cfg)
}

// asked are the answers of the options to a call of the runtime, asked before
// it took p.mu (application code): the DefaultSecurityKeyServices
// (defaultKeyServices), the fields of the PublishedDataSet it adds
// (resolveFields) and the NamespaceArray (namespaceArray).
type asked struct {
	keyDefaults []*ua.EndpointDescription
	fields      []*ua.FieldMetaData
	namespaces  []string
}

// resolveFields are the FieldMetaData of the FieldMetaDataResolver of the
// DataSource for the PublishedData of a PublishedDataSet without fields, by
// index, each asked with a copy of the variable (copyVariable); nil for
// another, and for a PublishedDataSet or variable the runtime refuses. A field
// whose resolver panicked is nil. It calls application code: p.mu is not
// held.
func (p *PubSub) resolveFields(in *ua.PublishedDataSetDataType) []*ua.FieldMetaData {
	res, _ := p.opts.dataSource.(FieldMetaDataResolver)
	if res == nil || in == nil || (in.DataSetMetaData != nil && len(in.DataSetMetaData.Fields) > 0) {
		return nil
	}
	src, ok := eoValue(in.DataSetSource).(*ua.PublishedDataItemsDataType)
	if !ok {
		return nil
	}
	if checkFieldCount("", len(src.PublishedData)) != nil {
		// Refused by the runtime.
		return nil
	}
	fields := make([]*ua.FieldMetaData, len(src.PublishedData))
	for i, v := range src.PublishedData {
		if v == nil || v.PublishedVariable == nil {
			// Refused by the runtime.
			continue
		}
		cp := copyVariable(v)
		p.protect("FieldMetaDataResolver", func() { fields[i] = res.FieldMetaData(cp) })
	}
	return fields
}

// copyVariable copies a published variable for the resolver, with its
// NodeId, substitute value and properties.
func copyVariable(v *ua.PublishedVariableDataType) *ua.PublishedVariableDataType {
	cp := *v
	n := *v.PublishedVariable
	cp.PublishedVariable = &n
	if v.SubstituteValue != nil {
		sv := *v.SubstituteValue
		cp.SubstituteValue = &sv
	}
	cp.MetaDataProperties = make([]*ua.QualifiedName, len(v.MetaDataProperties))
	for i, q := range v.MetaDataProperties {
		if q != nil {
			c := *q
			cp.MetaDataProperties[i] = &c
		}
	}
	return &cp
}

// addPublishedDataSetLocked adds a PublishedDataSet with the fields and, if the
// runtime runs, the Namespaces the call asked (p.asked). p.mu is held.
func (p *PubSub) addPublishedDataSetLocked(in *ua.PublishedDataSetDataType) (ComponentID, error) {
	path := "published data set"
	if in != nil {
		path = fmt.Sprintf("published data set %q", in.Name)
	}
	if err := validatePublishedDataSet(path, in); err != nil {
		return 0, err
	}
	for _, d := range p.pdss {
		if d.name == in.Name {
			return 0, fmt.Errorf("pubsub: %s: duplicate name: %w", path, ua.StatusBadBrowseNameDuplicated)
		}
	}
	cfg, err := clone(in)
	if err != nil {
		return 0, configErr(path, "%v", err)
	}
	d := &publishedDataSet{
		base: base{id: p.newID(), kind: KindPublishedDataSet, name: cfg.Name, parent: Root, enabled: true, state: ua.PubSubStateOperational},
		cfg:  cfg,
	}
	switch src := eoValue(cfg.DataSetSource).(type) {
	case *ua.PublishedDataItemsDataType:
		d.items = src.PublishedData
	case *ua.PublishedEventsDataType:
		d.events = src
	case *ua.PublishedActionDataType:
		d.action = src
	case *ua.PublishedActionMethodDataType:
		// ActionMethods[i] is the Method of ActionTargets[i]; the
		// targets call it with the ActionMethodCaller.
		d.action = &ua.PublishedActionDataType{RequestDataSetMetaData: src.RequestDataSetMetaData, ActionTargets: src.ActionTargets}
		d.methods = map[uint16]*ua.ActionMethodDataType{}
		for i, t := range src.ActionTargets {
			d.methods[t.ActionTargetID] = src.ActionMethods[i]
		}
	}
	d.md = p.completeMetaData(cfg, p.asked.fields)
	if d.action != nil {
		d.action.RequestDataSetMetaData = completeActionMetaData(d.action.RequestDataSetMetaData, cfg.Name+"Request", d.md.ConfigurationVersion)
		if src, ok := eoValue(cfg.DataSetSource).(*ua.PublishedActionMethodDataType); ok {
			src.RequestDataSetMetaData = d.action.RequestDataSetMetaData
		}
	}
	cfg.DataSetMetaData = d.md
	if p.running {
		p.fillNamespaces(d, p.asked.namespaces)
	}
	p.pdss = append(p.pdss, d)
	p.comps[d.id] = d
	p.emit(Event{Type: EventAdded, Component: d.info()})
	return d.id, nil
}

// FillNamespaces fills in the Namespaces of the DataSetMetaData of the
// PublishedDataSets that have none ([WithNamespaceArray]) as Start does, for an
// application that stores the configuration before it is published.
func (p *PubSub) FillNamespaces() {
	uris := p.namespaceArray()
	p.lock()
	defer p.unlock()
	p.fillAllNamespaces(uris)
}

// fillAllNamespaces fills in the Namespaces uris of namespaceArray. p.mu is
// held.
func (p *PubSub) fillAllNamespaces(uris []string) {
	for _, d := range p.pdss {
		p.fillNamespaces(d, uris)
	}
}

// fillNamespaces gives the DataSetMetaData of a PublishedDataSet that has no
// Namespaces those of the NamespaceArray uris, all of them, so that the
// NodeIds in it keep their indexes: they "shall be populated with the necessary
// information. This includes all namespaces and DataTypes that are potentially
// contained in the associated DataSetMessages" (Part 14 §6.2.3.2.2).
// "NamespaceIndex 0 is reserved for the OPC UA namespace and it is not included
// in this array" (Part 5 §12.31). "A Publisher should keep the namespaces array
// in the DataSetMetaData unchanged even if the order of namespaces is changed":
// it is done once, when the runtime starts or the PublishedDataSet is added to
// one that runs, before it is published, and the array is configuration from
// then on. The DataSetMetaData is replaced, as others may read it.
func (p *PubSub) fillNamespaces(d *publishedDataSet, uris []string) {
	if len(uris) < 2 {
		return
	}
	filled := func(md *ua.DataSetMetaDataType) *ua.DataSetMetaDataType {
		if len(md.Namespaces) > 0 {
			return md
		}
		cp := *md
		cp.Namespaces = slices.Clone(uris[1:])
		return &cp
	}
	d.md = filled(d.md)
	d.cfg.DataSetMetaData = d.md
	if d.action == nil {
		return
	}
	d.action.RequestDataSetMetaData = filled(d.action.RequestDataSetMetaData)
	if src, ok := eoValue(d.cfg.DataSetSource).(*ua.PublishedActionMethodDataType); ok {
		src.RequestDataSetMetaData = d.action.RequestDataSetMetaData
	}
}

// completeMetaData returns the DataSetMetaData of a PublishedDataSet with the
// fields, names and version filled in; fields are those of resolveFields.
func (p *PubSub) completeMetaData(cfg *ua.PublishedDataSetDataType, fields []*ua.FieldMetaData) *ua.DataSetMetaDataType {
	md := cfg.DataSetMetaData
	if md == nil {
		md = &ua.DataSetMetaDataType{}
	}
	if md.Name == "" {
		md.Name = cfg.Name
	}
	if md.Description == nil {
		md.Description = &ua.LocalizedText{}
	}
	if md.DataSetClassID == nil {
		md.DataSetClassID = &ua.GUID{}
	}
	if md.ConfigurationVersion == nil || (md.ConfigurationVersion.MajorVersion == 0 && md.ConfigurationVersion.MinorVersion == 0) {
		v := versionTime(time.Now())
		md.ConfigurationVersion = &ua.ConfigurationVersionDataType{MajorVersion: v, MinorVersion: v}
	}
	var n int
	switch src := eoValue(cfg.DataSetSource).(type) {
	case *ua.PublishedDataItemsDataType:
		n = len(src.PublishedData)
		if len(md.Fields) == 0 {
			for i := range src.PublishedData {
				var f *ua.FieldMetaData
				if i < len(fields) {
					f = fields[i]
				}
				if f == nil {
					f = &ua.FieldMetaData{BuiltInType: uint8(ua.TypeIDVariant), DataType: ua.NewNumericNodeID(0, 24), ValueRank: -1}
				}
				if f.Name == "" {
					f.Name = fmt.Sprintf("Field%d", i)
				}
				md.Fields = append(md.Fields, f)
			}
		}
	case *ua.PublishedActionDataType, *ua.PublishedActionMethodDataType:
		// The response DataSetMetaData of an Action.
		n = len(md.Fields)
	case *ua.PublishedEventsDataType:
		n = len(src.SelectedFields)
		if len(md.Fields) == 0 {
			for i, sf := range src.SelectedFields {
				name := fmt.Sprintf("Field%d", i)
				if sf != nil && len(sf.BrowsePath) > 0 && sf.BrowsePath[len(sf.BrowsePath)-1] != nil {
					name = sf.BrowsePath[len(sf.BrowsePath)-1].Name
				}
				md.Fields = append(md.Fields, &ua.FieldMetaData{Name: name, BuiltInType: uint8(ua.TypeIDVariant), DataType: ua.NewNumericNodeID(0, 24), ValueRank: -1})
			}
		}
	}
	for i, f := range md.Fields {
		if i >= n {
			break
		}
		if f.Name == "" {
			f.Name = fmt.Sprintf("Field%d", i)
		}
		if f.Description == nil {
			f.Description = &ua.LocalizedText{}
		}
		if f.DataType == nil {
			f.DataType = ua.NewNumericNodeID(0, 24)
		}
		if f.DataSetFieldID == nil || !hasFieldID(f.DataSetFieldID) {
			f.DataSetFieldID = newGUID()
		}
	}
	return md
}

// RemovePublishedDataSet removes a PublishedDataSet and the DataSetWriters
// that publish it.
func (p *PubSub) RemovePublishedDataSet(id ComponentID) error {
	p.lock()
	defer p.unlock()
	d, ok := p.comps[id].(*publishedDataSet)
	if !ok {
		return notFound(KindPublishedDataSet, id)
	}
	var layouts []layoutChange
	publishes := func(w *dataSetWriter) bool { return w.pds == d }
	for _, g := range p.writerGroups() {
		if !slices.ContainsFunc(g.writers, publishes) {
			continue
		}
		c, err := p.planLayout(g, slices.DeleteFunc(slices.Clone(g.writers), publishes))
		if err != nil {
			return err
		}
		layouts = append(layouts, c)
	}
	for _, l := range layouts {
		for _, w := range slices.Clone(l.g.writers) {
			if w.pds == d {
				p.removeWriterLocked(w)
			}
		}
		p.setLayout(l)
	}
	for i, x := range p.pdss {
		if x == d {
			p.pdss = append(p.pdss[:i], p.pdss[i+1:]...)
			break
		}
	}
	delete(p.comps, id)
	p.emit(Event{Type: EventRemoved, Component: d.info()})
	p.reconcileLocked()
	return nil
}

// PublishedDataSetConfig returns the configuration of a PublishedDataSet,
// with its completed DataSetMetaData.
func (p *PubSub) PublishedDataSetConfig(id ComponentID) (*ua.PublishedDataSetDataType, error) {
	p.lock()
	defer p.unlock()
	d, ok := p.comps[id].(*publishedDataSet)
	if !ok {
		return nil, notFound(KindPublishedDataSet, id)
	}
	return d.config(), nil
}

func (p *PubSub) pdsByName(name string) *publishedDataSet {
	for _, d := range p.pdss {
		if d.name == name {
			return d
		}
	}
	return nil
}

func (p *PubSub) pdsNames() dataSets {
	m := make(dataSets, len(p.pdss))
	for _, d := range p.pdss {
		m[d.name] = sourceKind(d.cfg.DataSetSource)
	}
	return m
}

// AddConnection adds a PubSubConnection with its groups, writers and
// readers. It returns the id of the connection. One with WriterGroups and no
// PublisherId has the default one (see [PubSub.DefaultPublisherID]).
func (p *PubSub) AddConnection(cfg *ua.PubSubConnectionDataType) (ComponentID, error) {
	ks := p.defaultKeyServices()
	p.lock()
	defer p.unlock()
	p.asked = asked{keyDefaults: ks}
	defer func() { p.asked = asked{} }()
	if p.closed {
		return 0, ErrClosed
	}
	id, err := p.addConnectionLocked(cfg)
	if err != nil {
		return 0, err
	}
	p.reconcileLocked()
	return id, nil
}

func (p *PubSub) addConnectionLocked(in *ua.PubSubConnectionDataType) (ComponentID, error) {
	path := "connection"
	if in != nil {
		path = fmt.Sprintf("connection %q", in.Name)
	}
	if err := validateConnection(path, in, p.pdsNames()); err != nil {
		return 0, err
	}
	for _, c := range p.conns {
		if c.name == in.Name {
			return 0, fmt.Errorf("pubsub: %s: duplicate name: %w", path, ua.StatusBadBrowseNameDuplicated)
		}
	}
	for _, a := range udpAddresses(in) {
		if other := p.receives(a, nil); other != "" {
			return 0, duplicateAddress(path+": Address", other)
		}
	}
	if err := newUsedIDs().add(in); err != nil {
		return 0, err
	}
	pub, hasPub := p.publisherOf(in)
	for _, g := range in.WriterGroups {
		if err := p.checkIDs(fmt.Sprintf("%s: writer group %q", path, g.Name), pub, g); err != nil {
			return 0, err
		}
	}
	if err := p.checkKeyServicesLocked(func(d []*ua.EndpointDescription) []keyservices.Use { return keyservices.Connection(in, d) }); err != nil {
		return 0, err
	}
	cfg, err := clone(in)
	if err != nil {
		return 0, configErr(path, "%v", err)
	}
	wgs, rgs := cfg.WriterGroups, cfg.ReaderGroups
	cfg.WriterGroups, cfg.ReaderGroups = nil, nil
	c := &connection{
		base:   base{id: p.newID(), kind: KindConnection, name: cfg.Name, parent: Root, enabled: cfg.Enabled, state: ua.PubSubStateDisabled},
		cfg:    cfg,
		pubID:  pub,
		hasPub: hasPub,
	}
	c.url, c.iface, _ = connectionURL(cfg)
	c.broker = isBroker(cfg.TransportProfileURI, c.url)
	c.disc, _ = datagramDiscoveryOf("", eoValue(cfg.TransportSettings))
	c.shared = !c.broker && sharedAddress(c.url)
	if c.disc.url == "" && hasDefaultDiscovery(c) {
		c.disc.url, c.disc.std = defaultDiscoveryURL, true
	}
	c.reasm = uadp.NewReassembler(p.opts.reassembly)
	c.rawTypes, c.indexes = uadp.NewRawDataTypes(), jsonmsg.NewMetaDataIndexes()
	c.nonces = newNonceTracker(p.ungatedSource)
	c.requests = p.requestRecords.take(c, p.conns, p.ungatedSource)
	c.limiter = newDiscoveryLimiter()
	c.gzip = jsonCompressed(cfg)
	c.annSeq = p.announcementSequence(c)
	p.conns = append(p.conns, c)
	p.comps[c.id] = c
	p.emit(Event{Type: EventAdded, Component: c.info()})
	for _, g := range wgs {
		if _, err := p.addWriterGroupLocked(c, g); err != nil {
			p.removeConnectionLocked(c)
			return 0, err
		}
	}
	for _, g := range rgs {
		if _, err := p.addReaderGroupLocked(c, g); err != nil {
			p.removeConnectionLocked(c)
			return 0, err
		}
	}
	return c.id, nil
}

// RemoveConnection removes a PubSubConnection with everything it contains.
func (p *PubSub) RemoveConnection(id ComponentID) error {
	p.lock()
	defer p.unlock()
	c, ok := p.comps[id].(*connection)
	if !ok {
		return notFound(KindConnection, id)
	}
	p.removeConnectionLocked(c)
	p.reconcileLocked()
	return nil
}

func (p *PubSub) removeConnectionLocked(c *connection) {
	for _, g := range append([]*writerGroup(nil), c.wgs...) {
		p.removeWriterGroupLocked(g)
	}
	for _, g := range append([]*readerGroup(nil), c.rgs...) {
		p.removeReaderGroupLocked(g)
	}
	p.stopConnection(c)
	for i, x := range p.conns {
		if x == c {
			p.conns = append(p.conns[:i], p.conns[i+1:]...)
			break
		}
	}
	p.removed.keep(c.limiter, time.Now(), &p.opts.discovery)
	p.requestRecords.keep(c)
	if c.annSeq != p.appSeq {
		p.seqs.keepAnnouncements(c, p.conns)
	}
	delete(p.comps, c.id)
	c.state = ua.PubSubStateDisabled
	p.emit(Event{Type: EventRemoved, Component: c.info()})
}

// ConnectionConfig returns the configuration of a connection with its
// groups.
func (p *PubSub) ConnectionConfig(id ComponentID) (*ua.PubSubConnectionDataType, error) {
	p.lock()
	defer p.unlock()
	c, ok := p.comps[id].(*connection)
	if !ok {
		return nil, notFound(KindConnection, id)
	}
	p.useVersions(c.wgs...)
	return c.config(), nil
}

// AddWriterGroup adds a WriterGroup (with its DataSetWriters) to a
// connection. One without a PublisherId then has the default one (see
// [PubSub.DefaultPublisherID]).
func (p *PubSub) AddWriterGroup(conn ComponentID, cfg *ua.WriterGroupDataType) (ComponentID, error) {
	ks := p.defaultKeyServices()
	p.lock()
	defer p.unlock()
	p.asked = asked{keyDefaults: ks}
	defer func() { p.asked = asked{} }()
	c, ok := p.comps[conn].(*connection)
	if !ok {
		return 0, notFound(KindConnection, conn)
	}
	id, err := p.addWriterGroupLocked(c, cfg)
	if err != nil {
		return 0, err
	}
	p.reconcileLocked()
	return id, nil
}

func (p *PubSub) addWriterGroupLocked(c *connection, in *ua.WriterGroupDataType) (ComponentID, error) {
	path := fmt.Sprintf("connection %q: writer group", c.name)
	if in != nil {
		path = fmt.Sprintf("connection %q: writer group %q", c.name, in.Name)
	}
	if err := validateWriterGroup(path, c.cfg.TransportProfileURI, c.broker, c.pubID.Variant(), in, p.pdsNames()); err != nil {
		return 0, err
	}
	if err := checkGroupAddress(path, c.url, in); err != nil {
		return 0, err
	}
	if err := checkQueueAuth(path, c.cfg.TransportSettings, in, in.DataSetWriters, p.pdsNames()); err != nil {
		return 0, err
	}
	for _, g := range c.wgs {
		if g.name == in.Name {
			return 0, fmt.Errorf("pubsub: %s: duplicate name: %w", path, ua.StatusBadBrowseNameDuplicated)
		}
	}
	if err := p.checkIDs(path, c.pubID, in); err != nil {
		return 0, err
	}
	if err := p.checkKeyServicesLocked(func(d []*ua.EndpointDescription) []keyservices.Use {
		return keyservices.WriterGroup(c.name, in, d)
	}); err != nil {
		return 0, err
	}
	cfg, err := clone(in)
	if err != nil {
		return 0, configErr(path, "%v", err)
	}
	writers := cfg.DataSetWriters
	cfg.DataSetWriters = nil
	g := &writerGroup{
		base:      base{id: p.newID(), kind: KindWriterGroup, name: cfg.Name, parent: c.id, enabled: cfg.Enabled, state: ua.PubSubStateDisabled},
		conn:      c,
		cfg:       cfg,
		enc:       groupEncoding(c.cfg.TransportProfileURI, cfg.MessageSettings),
		interval:  duration(cfg.PublishingInterval),
		keepAlive: duration(cfg.KeepAliveTime),
		mode:      securityMode(cfg.SecurityMode),
		auth:      queueAuth(c.cfg.TransportSettings, cfg.TransportSettings),
		building:  true,
	}
	g.seqs = p.seqs.takeGroup(g)
	g.nonces = p.seqs.takeNonces(g, p.conns)
	g.versions = p.versions.take(g.versionKeys())
	switch ms := eoValue(cfg.MessageSettings).(type) {
	case *ua.UADPWriterGroupMessageDataType:
		g.uadpMsg = ms
	case *ua.JSONWriterGroupMessageDataType:
		g.jsonMsg = ms
	}
	if g.enc == encUADP {
		if g.uadpMsg == nil {
			g.uadpMsg = &ua.UADPWriterGroupMessageDataType{NetworkMessageContentMask: DefaultUADPNetworkMessageContentMask}
			cfg.MessageSettings = ua.NewExtensionObject(g.uadpMsg)
		}
		g.schedule = newSchedule(g.interval, g.uadpMsg)
	} else if g.jsonMsg == nil {
		g.jsonMsg = &ua.JSONWriterGroupMessageDataType{NetworkMessageContentMask: DefaultJSONNetworkMessageContentMask}
		cfg.MessageSettings = ua.NewExtensionObject(g.jsonMsg)
	}
	switch ts := eoValue(cfg.TransportSettings).(type) {
	case *ua.BrokerWriterGroupTransportDataType:
		g.brokerTS = ts
	case *ua.DatagramWriterGroupTransportDataType:
		g.dgramTS = ts
	case *ua.DatagramWriterGroupTransport2DataType:
		g.dgramTS = &ua.DatagramWriterGroupTransportDataType{MessageRepeatCount: ts.MessageRepeatCount, MessageRepeatDelay: ts.MessageRepeatDelay}
		g.announce = time.Duration(ts.DiscoveryAnnounceRate) * time.Second
		g.url, _ = groupAddressOf("", ts)
	}
	c.wgs = append(c.wgs, g)
	p.comps[g.id] = g
	p.emit(Event{Type: EventAdded, Component: g.info()})
	for _, w := range writers {
		if _, err := p.addWriterLocked(g, w); err != nil {
			p.removeWriterGroupLocked(g)
			return 0, err
		}
	}
	if err := p.startVersion(g); err != nil {
		p.removeWriterGroupLocked(g)
		return 0, err
	}
	c.publishes()
	return g.id, nil
}

// RemoveWriterGroup removes a WriterGroup with its DataSetWriters.
func (p *PubSub) RemoveWriterGroup(id ComponentID) error {
	p.lock()
	defer p.unlock()
	g, ok := p.comps[id].(*writerGroup)
	if !ok {
		return notFound(KindWriterGroup, id)
	}
	p.removeWriterGroupLocked(g)
	p.reconcileLocked()
	return nil
}

func (p *PubSub) removeWriterGroupLocked(g *writerGroup) {
	for _, w := range append([]*dataSetWriter(nil), g.writers...) {
		p.removeWriterLocked(w)
	}
	p.stopWriterGroup(g)
	p.seqs.keepGroup(g)
	p.versions.keep(g.versionKeys(), g.versions)
	c := g.conn
	for i, x := range c.wgs {
		if x == g {
			c.wgs = append(c.wgs[:i], c.wgs[i+1:]...)
			break
		}
	}
	p.seqs.keepNonces(g, p.conns)
	delete(p.comps, g.id)
	g.state = ua.PubSubStateDisabled
	p.emit(Event{Type: EventRemoved, Component: g.info()})
}

// WriterGroupConfig returns the configuration of a WriterGroup with its
// writers.
func (p *PubSub) WriterGroupConfig(id ComponentID) (*ua.WriterGroupDataType, error) {
	p.lock()
	defer p.unlock()
	g, ok := p.comps[id].(*writerGroup)
	if !ok {
		return nil, notFound(KindWriterGroup, id)
	}
	p.useVersions(g)
	return g.config(), nil
}

// AddDataSetWriter adds a DataSetWriter to a WriterGroup. Its DataSetName
// must name an existing PublishedDataSet; an empty DataSetName makes a
// writer that sends only keep-alive messages.
func (p *PubSub) AddDataSetWriter(group ComponentID, cfg *ua.DataSetWriterDataType) (ComponentID, error) {
	p.lock()
	defer p.unlock()
	g, ok := p.comps[group].(*writerGroup)
	if !ok {
		return 0, notFound(KindWriterGroup, group)
	}
	id, err := p.addWriterLocked(g, cfg)
	if err != nil {
		return 0, err
	}
	p.reconcileLocked()
	return id, nil
}

func (p *PubSub) addWriterLocked(g *writerGroup, in *ua.DataSetWriterDataType) (ComponentID, error) {
	path := fmt.Sprintf("connection %q: writer group %q: writer", g.conn.name, g.name)
	if in != nil {
		path = fmt.Sprintf("connection %q: writer group %q: writer %q", g.conn.name, g.name, in.Name)
	}
	if err := validateWriter(path, g.enc, g.conn.broker, in, p.pdsNames()); err != nil {
		return 0, err
	}
	writers := []*ua.DataSetWriterDataType{in}
	for _, w := range g.writers {
		writers = append(writers, w.cfg)
	}
	if err := checkQueueAuth(fmt.Sprintf("connection %q: writer group %q", g.conn.name, g.name), g.conn.cfg.TransportSettings, g.cfg, writers, p.pdsNames()); err != nil {
		return 0, err
	}
	if err := validateWriterLayout(path, g.enc, g.cfg.HeaderLayoutURI, in, p.pdsNames()); err != nil {
		return 0, err
	}
	for _, w := range g.writers {
		if w.name == in.Name {
			return 0, fmt.Errorf("pubsub: %s: duplicate name: %w", path, ua.StatusBadBrowseNameDuplicated)
		}
	}
	if err := p.checkWriterID(path, g.conn.pubID, in); err != nil {
		return 0, err
	}
	action := in.DataSetName != "" && p.pdsNames()[in.DataSetName] == dataSetAction
	switch {
	case action && g.conn.broker && (g.brokerTS == nil || g.brokerTS.QueueName == ""):
		return 0, configErr(path, "an Action writer needs the QueueName of its group (the request queue)")
	case !action && g.interval <= 0:
		return 0, configErr(path, "a writer group with PublishingInterval 0 only takes Action writers")
	case g.conn.broker && (g.brokerTS == nil || g.brokerTS.QueueName == ""):
		if ts, _ := eoValue(in.TransportSettings).(*ua.BrokerDataSetWriterTransportDataType); ts == nil || ts.QueueName == "" {
			return 0, configErr(path, "neither the writer nor its group has a broker QueueName")
		}
	}
	cfg, err := clone(in)
	if err != nil {
		return 0, configErr(path, "%v", err)
	}
	w := &dataSetWriter{
		base:  base{id: p.newID(), kind: KindDataSetWriter, name: cfg.Name, parent: g.id, enabled: cfg.Enabled, state: ua.PubSubStateDisabled},
		group: g,
		cfg:   cfg,
		auth:  queueAuth(g.conn.cfg.TransportSettings, g.cfg.TransportSettings, cfg.TransportSettings),
	}
	if cfg.DataSetName != "" {
		w.pds = p.pdsByName(cfg.DataSetName)
	}
	switch ms := eoValue(cfg.MessageSettings).(type) {
	case *ua.UADPDataSetWriterMessageDataType:
		w.uadpMask = ms.DataSetMessageContentMask
		w.size, w.nmNumber, w.dsOffset = ms.ConfiguredSize, ms.NetworkMessageNumber, ms.DataSetOffset
	case *ua.JSONDataSetWriterMessageDataType:
		w.jsonMask = ms.DataSetMessageContentMask
	default:
		if g.enc == encJSON {
			w.jsonMask = DefaultJSONDataSetMessageContentMask
			cfg.MessageSettings = ua.NewExtensionObject(&ua.JSONDataSetWriterMessageDataType{DataSetMessageContentMask: w.jsonMask})
		} else {
			w.uadpMask = DefaultUADPDataSetMessageContentMask
			cfg.MessageSettings = ua.NewExtensionObject(&ua.UADPDataSetWriterMessageDataType{DataSetMessageContentMask: w.uadpMask})
		}
	}
	if ts, ok := eoValue(cfg.TransportSettings).(*ua.BrokerDataSetWriterTransportDataType); ok {
		w.brokerTS = ts
	}
	layout, err := p.planLayout(g, append(slices.Clone(g.writers), w))
	if err != nil {
		return 0, err
	}
	w.seq = p.seqs.take(w.sequenceKey()).seq
	w.changed = p.running
	p.writerChanged(g, cfg.DataSetWriterID)
	g.writers = append(g.writers, w)
	p.setLayout(layout)
	p.comps[w.id] = w
	p.emit(Event{Type: EventAdded, Component: w.info()})
	return w.id, nil
}

// RemoveDataSetWriter removes a DataSetWriter.
func (p *PubSub) RemoveDataSetWriter(id ComponentID) error {
	p.lock()
	defer p.unlock()
	w, ok := p.comps[id].(*dataSetWriter)
	if !ok {
		return notFound(KindDataSetWriter, id)
	}
	g := w.group
	layout, err := p.planLayout(g, slices.DeleteFunc(slices.Clone(g.writers), func(x *dataSetWriter) bool { return x == w }))
	if err != nil {
		return err
	}
	p.removeWriterLocked(w)
	p.setLayout(layout)
	p.reconcileLocked()
	return nil
}

func (p *PubSub) removeWriterLocked(w *dataSetWriter) {
	p.stopWriter(w)
	p.seqs.keepWriter(w)
	g := w.group
	if w.pds != nil && w.pds.action != nil {
		g.conn.forget(w.pds.action.RequestDataSetMetaData)
	}
	p.writerChanged(g, w.cfg.DataSetWriterID)
	for i, x := range g.writers {
		if x == w {
			g.writers = append(g.writers[:i], g.writers[i+1:]...)
			break
		}
	}
	delete(p.comps, w.id)
	w.state = ua.PubSubStateDisabled
	p.emit(Event{Type: EventRemoved, Component: w.info()})
}

// DataSetWriterConfig returns the configuration of a DataSetWriter.
func (p *PubSub) DataSetWriterConfig(id ComponentID) (*ua.DataSetWriterDataType, error) {
	p.lock()
	defer p.unlock()
	w, ok := p.comps[id].(*dataSetWriter)
	if !ok {
		return nil, notFound(KindDataSetWriter, id)
	}
	return w.config(), nil
}

// AddReaderGroup adds a ReaderGroup (with its DataSetReaders) to a
// connection.
func (p *PubSub) AddReaderGroup(conn ComponentID, cfg *ua.ReaderGroupDataType) (ComponentID, error) {
	ks := p.defaultKeyServices()
	p.lock()
	defer p.unlock()
	p.asked = asked{keyDefaults: ks}
	defer func() { p.asked = asked{} }()
	c, ok := p.comps[conn].(*connection)
	if !ok {
		return 0, notFound(KindConnection, conn)
	}
	id, err := p.addReaderGroupLocked(c, cfg)
	if err != nil {
		return 0, err
	}
	p.reconcileLocked()
	return id, nil
}

func (p *PubSub) addReaderGroupLocked(c *connection, in *ua.ReaderGroupDataType) (ComponentID, error) {
	path := fmt.Sprintf("connection %q: reader group", c.name)
	if in != nil {
		path = fmt.Sprintf("connection %q: reader group %q", c.name, in.Name)
	}
	if err := validateReaderGroup(path, c.cfg.TransportProfileURI, c.broker, in); err != nil {
		return 0, err
	}
	if err := checkNotDiscovery(path, c.url); err != nil {
		return 0, err
	}
	for _, g := range c.rgs {
		if g.name == in.Name {
			return 0, fmt.Errorf("pubsub: %s: duplicate name: %w", path, ua.StatusBadBrowseNameDuplicated)
		}
	}
	if err := p.checkKeyServicesLocked(func(d []*ua.EndpointDescription) []keyservices.Use {
		return keyservices.ReaderGroup(c.name, in, d)
	}); err != nil {
		return 0, err
	}
	cfg, err := clone(in)
	if err != nil {
		return 0, configErr(path, "%v", err)
	}
	readers := cfg.DataSetReaders
	cfg.DataSetReaders = nil
	g := &readerGroup{
		base: base{id: p.newID(), kind: KindReaderGroup, name: cfg.Name, parent: c.id, enabled: cfg.Enabled, state: ua.PubSubStateDisabled},
		conn: c,
		cfg:  cfg,
	}
	c.rgs = append(c.rgs, g)
	p.comps[g.id] = g
	p.emit(Event{Type: EventAdded, Component: g.info()})
	for _, r := range readers {
		if _, err := p.addReaderLocked(g, r); err != nil {
			p.removeReaderGroupLocked(g)
			return 0, err
		}
	}
	return g.id, nil
}

// RemoveReaderGroup removes a ReaderGroup with its DataSetReaders.
func (p *PubSub) RemoveReaderGroup(id ComponentID) error {
	p.lock()
	defer p.unlock()
	g, ok := p.comps[id].(*readerGroup)
	if !ok {
		return notFound(KindReaderGroup, id)
	}
	p.removeReaderGroupLocked(g)
	p.reconcileLocked()
	return nil
}

func (p *PubSub) removeReaderGroupLocked(g *readerGroup) {
	for _, r := range append([]*dataSetReader(nil), g.readers...) {
		p.removeReaderLocked(r)
	}
	c := g.conn
	for i, x := range c.rgs {
		if x == g {
			c.rgs = append(c.rgs[:i], c.rgs[i+1:]...)
			break
		}
	}
	delete(p.comps, g.id)
	g.state = ua.PubSubStateDisabled
	p.emit(Event{Type: EventRemoved, Component: g.info()})
}

// RemoveGroup removes a WriterGroup or a ReaderGroup (PubSubConnectionType
// RemoveGroup).
func (p *PubSub) RemoveGroup(id ComponentID) error {
	p.lock()
	defer p.unlock()
	switch g := p.comps[id].(type) {
	case *writerGroup:
		p.removeWriterGroupLocked(g)
	case *readerGroup:
		p.removeReaderGroupLocked(g)
	default:
		return fmt.Errorf("pubsub: no group with id %d: %w", id, ua.StatusBadNotFound)
	}
	p.reconcileLocked()
	return nil
}

// ReaderGroupConfig returns the configuration of a ReaderGroup with its
// readers.
func (p *PubSub) ReaderGroupConfig(id ComponentID) (*ua.ReaderGroupDataType, error) {
	p.lock()
	defer p.unlock()
	g, ok := p.comps[id].(*readerGroup)
	if !ok {
		return nil, notFound(KindReaderGroup, id)
	}
	return g.config(), nil
}

// AddDataSetReader adds a DataSetReader to a ReaderGroup.
func (p *PubSub) AddDataSetReader(group ComponentID, cfg *ua.DataSetReaderDataType) (ComponentID, error) {
	ks := p.defaultKeyServices()
	p.lock()
	defer p.unlock()
	p.asked = asked{keyDefaults: ks}
	defer func() { p.asked = asked{} }()
	g, ok := p.comps[group].(*readerGroup)
	if !ok {
		return 0, notFound(KindReaderGroup, group)
	}
	id, err := p.addReaderLocked(g, cfg)
	if err != nil {
		return 0, err
	}
	p.reconcileLocked()
	return id, nil
}

func (p *PubSub) addReaderLocked(g *readerGroup, in *ua.DataSetReaderDataType) (ComponentID, error) {
	path := fmt.Sprintf("connection %q: reader group %q: reader", g.conn.name, g.name)
	if in != nil {
		path = fmt.Sprintf("connection %q: reader group %q: reader %q", g.conn.name, g.name, in.Name)
	}
	if err := validateReader(path, g.conn.cfg.TransportProfileURI, g.conn.broker, in); err != nil {
		return 0, err
	}
	if err := checkReaderAddress(path, g.conn.url, g.conn.iface, in); err != nil {
		return 0, err
	}
	at := readerAddress(g.conn.url, g.conn.iface, in)
	if other := p.receives(udpAddressOf(at.url, at.iface), g.conn); other != "" {
		return 0, duplicateAddress(path+": TransportSettings.Address", other)
	}
	for _, r := range g.readers {
		if r.name == in.Name {
			return 0, fmt.Errorf("pubsub: %s: duplicate name: %w", path, ua.StatusBadBrowseNameDuplicated)
		}
	}
	if g.conn.broker {
		if ts, _ := eoValue(in.TransportSettings).(*ua.BrokerDataSetReaderTransportDataType); ts == nil || ts.QueueName == "" {
			return 0, configErr(path, "a reader on a broker connection needs a BrokerDataSetReaderTransportDataType with a QueueName")
		}
	}
	if err := p.checkKeyServicesLocked(func(d []*ua.EndpointDescription) []keyservices.Use {
		return keyservices.Reader(g.conn.name, g.cfg, in, d)
	}); err != nil {
		return 0, err
	}
	cfg, err := clone(in)
	if err != nil {
		return 0, configErr(path, "%v", err)
	}
	r := &dataSetReader{
		base:    base{id: p.newID(), kind: KindDataSetReader, name: cfg.Name, parent: g.id, enabled: cfg.Enabled, state: ua.PubSubStateDisabled},
		group:   g,
		cfg:     cfg,
		enc:     readerEncoding(g.conn.cfg.TransportProfileURI, cfg.MessageSettings),
		timeout: duration(cfg.MessageReceiveTimeout),
		md:      cfg.DataSetMetaData,
		at:      at,
		auth:    queueAuth(g.conn.cfg.TransportSettings, cfg.TransportSettings),
		streams: map[streamKey]*stream{},
		meta:    probing{info: message.InformationDataSetMetaData},
		conf:    probing{info: message.InformationDataSetWriterConfig},
		held:    p.changes > 0,
	}
	r.pub, r.hasPub, _ = publisherIDOf(cfg.PublisherID)
	if ms, ok := eoValue(cfg.MessageSettings).(*ua.UADPDataSetReaderMessageDataType); ok {
		r.groupVersion, r.nmNumber, r.dsOffset = ms.GroupVersion, ms.NetworkMessageNumber, ms.DataSetOffset
		r.layout.number, r.layout.offset = r.nmNumber != 0, r.dsOffset != 0
		if hasFieldID(ms.DataSetClassID) {
			r.classID = ms.DataSetClassID
		}
		r.proc = newProcessing(ms)
	}
	if ts, ok := eoValue(cfg.TransportSettings).(*ua.BrokerDataSetReaderTransportDataType); ok {
		r.brokerTS = ts
	}
	// A reader with a SecurityMode of its own overrides the security of its
	// group; a SecurityGroupId alone (with SecurityMode Invalid or None)
	// does not lower it.
	r.mode, r.groupID = securityMode(g.cfg.SecurityMode), g.cfg.SecurityGroupID
	if securityMode(cfg.SecurityMode) > ua.MessageSecurityModeNone {
		r.mode, r.groupID = securityMode(cfg.SecurityMode), cfg.SecurityGroupID
	}
	switch sds := eoValue(cfg.SubscribedDataSet).(type) {
	case *ua.TargetVariablesDataType:
		r.targets = sds.TargetVariables
		r.lastGood = make([]*ua.DataValue, len(r.targets))
	case *ua.SubscribedDataSetMirrorDataType:
		r.mirror = sds
	}
	g.readers = append(g.readers, r)
	p.comps[r.id] = r
	p.emit(Event{Type: EventAdded, Component: r.info()})
	return r.id, nil
}

// RemoveDataSetReader removes a DataSetReader.
func (p *PubSub) RemoveDataSetReader(id ComponentID) error {
	p.lock()
	defer p.unlock()
	r, ok := p.comps[id].(*dataSetReader)
	if !ok {
		return notFound(KindDataSetReader, id)
	}
	p.removeReaderLocked(r)
	p.reconcileLocked()
	return nil
}

// forget drops what is kept of a DataSetMetaData that is not used any more.
func (c *connection) forget(md *ua.DataSetMetaDataType) {
	c.rawTypes.Forget(md)
	c.indexes.Forget(md)
}

func (p *PubSub) removeReaderLocked(r *dataSetReader) {
	p.stopReader(r, false)
	g := r.group
	g.conn.forget(r.md)
	for i, x := range g.readers {
		if x == r {
			g.readers = append(g.readers[:i], g.readers[i+1:]...)
			break
		}
	}
	delete(p.comps, r.id)
	r.state = ua.PubSubStateDisabled
	p.emit(Event{Type: EventRemoved, Component: r.info()})
}

// DataSetReaderConfig returns the configuration of a DataSetReader, with the
// DataSetMetaData it currently uses.
func (p *PubSub) DataSetReaderConfig(id ComponentID) (*ua.DataSetReaderDataType, error) {
	p.lock()
	defer p.unlock()
	r, ok := p.comps[id].(*dataSetReader)
	if !ok {
		return nil, notFound(KindDataSetReader, id)
	}
	return r.config(), nil
}
