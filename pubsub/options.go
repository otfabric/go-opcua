// SPDX-License-Identifier: MIT

package pubsub

import (
	"context"
	"log/slog"
	"time"

	"github.com/otfabric/go-opcua/internal/appcall"
	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/pubsub/uadp"
	"github.com/otfabric/go-opcua/ua"
)

// DataSource reads the values of PublishedDataItems for the publisher.
//
// ReadPublishedData returns one DataValue per variable, in order. It honours
// the AttributeId and the IndexRange of the PublishedVariableDataType; the
// runtime applies the SubstituteValue to Bad values itself. A missing value
// is reported with a Bad status, not by leaving the slot nil.
//
// It is called on a goroutine of its own, before the publish cycle takes its
// lock, one read at a time per writer group; the reads of a cycle share a
// deadline ([WithDataSourceTimeout]); a cycle that finds a read still
// running waits for it first. A read that does not end in time yields Bad
// fields (BadNoData, or their SubstituteValues), counted in
// Counters.DataSourceTimeouts. One that
// panics or ends its goroutine yields Bad fields for its cycle. It returns
// when its context ends: Close does not wait for a read that does not.
type DataSource interface {
	ReadPublishedData(ctx context.Context, vars []*ua.PublishedVariableDataType) []*ua.DataValue
}

// DataSourceFunc adapts a function to a [DataSource].
type DataSourceFunc func(ctx context.Context, vars []*ua.PublishedVariableDataType) []*ua.DataValue

// ReadPublishedData calls f.
func (f DataSourceFunc) ReadPublishedData(ctx context.Context, vars []*ua.PublishedVariableDataType) []*ua.DataValue {
	return f(ctx, vars)
}

// FieldMetaDataResolver is implemented by a [DataSource] that can describe a
// published variable. The runtime uses it to complete the DataSetMetaData of
// PublishedDataItems that were configured without one, when the
// PublishedDataSet is added ([New], [PubSub.AddPublishedDataSet]), without the
// locks of the runtime and with a copy of the variable, also for a
// PublishedDataSet the runtime then refuses. The returned FieldMetaData needs
// no name; nil means unknown.
type FieldMetaDataResolver interface {
	FieldMetaData(v *ua.PublishedVariableDataType) *ua.FieldMetaData
}

// EventSource delivers the events of PublishedEvents to the publisher.
//
// SubscribeEvents starts delivering the events of the EventNotifier that pass
// the Filter: deliver is called with the values of the SelectedFields, in
// order, for every event. Cancel stops the delivery; the runtime calls it
// when the DataSetWriter stops.
type EventSource interface {
	SubscribeEvents(ctx context.Context, events *ua.PublishedEventsDataType, deliver func(fields []*ua.Variant)) (cancel func(), err error)
}

// TargetWrite is one write of a received field to a target variable.
type TargetWrite struct {
	// Reader is the id of the DataSetReader the write is for.
	Reader ComponentID
	// Target is the target variable: TargetNodeId, AttributeId and
	// WriteIndexRange. The ReceiverIndexRange is already applied to Value.
	Target *ua.FieldTargetDataType
	// Value is the value to write, with its status and timestamps.
	Value *ua.DataValue
}

// TargetWriter writes the fields of DataSetReaders configured with
// TargetVariables to their target variables. It returns one error (nil for
// success) per write.
//
// It is called on a goroutine of the reader (its write lane), outside the
// runtime's lock, in the order of the reader's DataSets, one call at a time
// per reader and concurrently for different readers. The context of a call
// ends after the timeout ([WithTargetWriteTimeout]); the writes a call
// reports failed after it are [ErrTargetWriteTimeout], and the next writes of
// its reader wait for it. When 64 calls of a reader wait, the next fail with
// [ErrTargetWritesBehind] (not the override values of a reader that stops);
// those that wait when the runtime closes fail with context.Canceled, and the
// call that runs then gets a context that ended. A call that does not return
// holds up the writes of its reader, and [PubSub.Close] up to its timeout.
// Failed writes are counted (Counters.TargetWriteErrors) and are the
// LastError of the reader.
type TargetWriter interface {
	WriteTargets(ctx context.Context, writes []TargetWrite) []error
}

// TargetWriterFunc adapts a function to a [TargetWriter].
type TargetWriterFunc func(ctx context.Context, writes []TargetWrite) []error

// WriteTargets calls f.
func (f TargetWriterFunc) WriteTargets(ctx context.Context, writes []TargetWrite) []error {
	return f(ctx, writes)
}

// MirrorWrite is a received DataSet for a DataSetReader configured with a
// SubscribedDataSetMirror.
type MirrorWrite struct {
	Reader     ComponentID
	ReaderName string
	Mirror     *ua.SubscribedDataSetMirrorDataType
	MetaData   *ua.DataSetMetaDataType
	Fields     []ReceivedField
	Changed    []int
}

// MirrorWriter is implemented by a [TargetWriter] that can mirror received
// DataSets in an address space (SubscribedDataSetMirror, Part 14 §6.2.10.3):
// it creates a variable per field below an object named ParentNodeName and
// writes the received values to it.
type MirrorWriter interface {
	WriteMirror(ctx context.Context, m *MirrorWrite) error
}

// DataSetHandler receives the DataSets of all DataSetReaders. It is called
// outside the runtime's lock, on a goroutine of the DataSetReader (its
// delivery lane), in the order its DataSets were received (at its
// ProcessingOffset, Part 14 §6.3.1.4.9, where it has one). The DataSets of
// different readers are delivered concurrently: a handler of several readers
// is safe for concurrent use.
//
// A slow handler holds up neither the reception of messages (decoding,
// security, sequence numbers, delta frames, targets) nor the other readers:
// the DataSets of a reader that wait for its handlers are bounded (256
// DataSets, an estimated 16 MiB). Beyond, the oldest waiting ones are dropped,
// counted in Counters.DataSetsDropped and reported by a warning in the log;
// the next DataSet delivered carries their number (ReceivedDataSet.Gap).
// The DataSets a reader received before it stopped are still delivered.
// [PubSub.Close] waits for a handler that runs, and drops the
// DataSets that wait, uncounted: a handler must not call Close (it may start
// it in a goroutine of its own).
type DataSetHandler func(ds *ReceivedDataSet)

// KeySourceLookup returns the keys of a SecurityGroup, nil if unknown.
type KeySourceLookup func(securityGroupID string) security.KeySource

// Option configures a runtime.
type Option func(*options)

type options struct {
	logger             *slog.Logger
	dataSource         DataSource
	eventSource        EventSource
	targetWriter       TargetWriter
	dataSetHandlers    []DataSetHandler
	eventHandlers      []func(Event)
	keySources         map[string]security.KeySource
	keyLookups         []KeySourceLookup
	defaultKeyServices func() []*ua.EndpointDescription
	transportConfig    []func(conn *ua.PubSubConnectionDataType, cfg *transport.Config)
	keyCredentials     []func(resourceURI string) []KeyCredential
	retryInterval      time.Duration
	targetWriteTimeout time.Duration
	dataSourceTimeout  time.Duration
	closeTimeout       time.Duration
	codecs             func(encoding) codec
	diagLevel          ua.DiagnosticsLevel
	reassembly         *uadp.ReassemblerOptions
	discovery          DiscoveryOptions
	defaultPublisherID uint64
	actions            ActionOptions
	actionHandlers     map[actionKey]ActionHandler
	methodCaller       ActionMethodCaller
	responseTopics     []string // besides the action-response topic
	inflateLimit       int
	nonceForToken      bool
	namespaces         func() []string
	encodings          ua.DataTypeEncodings
	securityObserver   SecurityObserver
	securityOptions    SecurityObserverOptions
}

// WithNonceSequencePerToken makes the receivers keep the last MessageNonce
// sequence number of a secured publisher (Part 14 §7.2.4.4.3.2) for as long
// as its SecurityTokenId is in the KeySource, instead of discarding it, as
// §7.2.3 does with sequence records, after two MessageReceiveTimeouts of the
// readers without a message. A copy of an earlier message is then ignored
// also after the publisher was silent; a publisher that restarts and secures
// its messages with the same token, counting from 1 again, is ignored until
// it uses the next token. The sequence numbers of ActionRequests and
// ActionResponses are always kept per token.
func WithNonceSequencePerToken(on bool) Option {
	return func(o *options) { o.nonceForToken = on }
}

// WithLogger sets the logger. The default discards log output.
func WithLogger(l *slog.Logger) Option {
	return func(o *options) { o.logger = l }
}

// WithNamespaceArray sets the NamespaceArray the NamespaceIndexes of the
// application are of: the NodeIds and QualifiedNames of other namespaces have
// their URIs in JSON messages (Part 6 §5.4.2.10, §5.4.2.14), and the indexes of
// the Namespaces of the DataSetMetaData, if it has any, in UADP messages (Part
// 14 §6.2.3.2.2). f is called for every message, as the array of a server
// grows, and must not call the runtime, which does not change the result.
// [PubSub.Start], [PubSub.FillNamespaces] and [PubSub.AddPublishedDataSet] call
// it before they take the locks of the runtime, also when the result is not
// used (the runtime does not run, or is closed): it may call the runtime there,
// and a NamespaceArray that grows meanwhile is used the next time.
// A DataSetMetaData of a PublishedDataSet without Namespaces gets those of the
// array, when the runtime starts or it is added to one that runs.
// Without it the indexes of the application are those of the Namespaces of the
// DataSetMetaData, if it has any.
func WithNamespaceArray(f func() []string) Option {
	return func(o *options) { o.namespaces = f }
}

// namespaceArray is the NamespaceArray of WithNamespaceArray, nil without one.
func (p *PubSub) namespaceArray() (uris []string) {
	if p.opts.namespaces != nil {
		p.protect("namespace array", func() { uris = p.opts.namespaces() })
	}
	return uris
}

// WithDataTypeEncodings sets the DataTypes of the encodings of the application and
// back, for the ExtensionObjects in JSON messages, whose UaTypeId is the DataType
// (Part 6 §5.4.2.16). The runtime knows those of Go types with a registered
// DataTypeID and of the StructureDescriptions of the DataSetMetaData. The NodeIds
// are those of the NamespaceArray ([WithNamespaceArray]), without which e is not
// used. e is called while messages are encoded and decoded, and must not call the
// runtime.
func WithDataTypeEncodings(e ua.DataTypeEncodings) Option {
	return func(o *options) { o.encodings = e }
}

// dataTypeEncodings are those of WithDataTypeEncodings, nil without any.
func (p *PubSub) dataTypeEncodings() ua.DataTypeEncodings {
	if p.opts.encodings == nil {
		return nil
	}
	return protectedEncodings{p}
}

// protectedEncodings recovers from a panic of the application, and runs
// it with a deadline on a goroutine of its own: the codecs run on the
// workers of the runtime and under its locks (callback isolation §5). A
// call that panics, ends its goroutine or does not return in time knows no
// type.
type protectedEncodings struct{ p *PubSub }

func (e protectedEncodings) DataTypeOf(encodingID *ua.NodeID) *ua.NodeID {
	return e.call(func(enc ua.DataTypeEncodings) *ua.NodeID { return enc.DataTypeOf(encodingID) })
}

func (e protectedEncodings) EncodingOf(dataTypeID *ua.NodeID, encodingMask byte) *ua.NodeID {
	return e.call(func(enc ua.DataTypeEncodings) *ua.NodeID { return enc.EncodingOf(dataTypeID, encodingMask) })
}

// call runs f with the DataTypeEncodings: inline when they are the
// library's (a server's), with the deadline otherwise.
func (e protectedEncodings) call(f func(ua.DataTypeEncodings) *ua.NodeID) *ua.NodeID {
	enc := e.p.opts.encodings
	run := func() (n *ua.NodeID, err error) {
		e.p.protect("data type encodings", func() { n = f(enc) })
		return n, nil
	}
	if appcall.Library(enc) {
		n, _ := run()
		return n
	}
	n, _ := appcall.Call(run)
	return n
}

// WithDataSource sets the source of the values of PublishedDataItems.
func WithDataSource(ds DataSource) Option {
	return func(o *options) { o.dataSource = ds }
}

// WithEventSource sets the source of the events of PublishedEvents.
func WithEventSource(es EventSource) Option {
	return func(o *options) { o.eventSource = es }
}

// WithTargetWriter sets the writer of TargetVariables (and, if it implements
// [MirrorWriter], of SubscribedDataSetMirrors).
func WithTargetWriter(tw TargetWriter) Option {
	return func(o *options) { o.targetWriter = tw }
}

// WithDataSetHandler adds a handler for the DataSets received by all
// DataSetReaders.
func WithDataSetHandler(h DataSetHandler) Option {
	return func(o *options) {
		if h != nil {
			o.dataSetHandlers = append(o.dataSetHandlers, h)
		}
	}
}

// WithEventHandler adds a handler for the events of the runtime: components
// added and removed, and state changes. Handlers run on the goroutine that
// made the change, which is a goroutine of the runtime for the state
// changes of a connection and its readers: they must not block for long,
// call [PubSub.Close] or wait for [PubSub.CallAction] (start those in a
// goroutine of their own).
//
// A handler, like the other callbacks of the runtime (DataSetHandler,
// TargetWriter, DataSource, KeySource, transport), that panics is recovered
// (Counters.Panics). One that ends its goroutine (runtime.Goexit) is counted
// (Counters.CallbackExits); the callbacks after it still run, and a
// connection or writer group whose goroutine it was starts again after the
// RetryInterval ([ErrCallbackExited]).
func WithEventHandler(h func(Event)) Option {
	return func(o *options) {
		if h != nil {
			o.eventHandlers = append(o.eventHandlers, h)
		}
	}
}

// WithKeySource sets the keys of a SecurityGroup: groups with the
// SecurityGroupId secure their messages with them. ks is typically a static
// key ring or a client of a Security Key Service.
func WithKeySource(securityGroupID string, ks security.KeySource) Option {
	return func(o *options) {
		if o.keySources == nil {
			o.keySources = map[string]security.KeySource{}
		}
		o.keySources[securityGroupID] = ks
	}
}

// WithDefaultSecurityKeyServices sets the DefaultSecurityKeyServices of the
// configuration (Part 14 §6.2.12.4), those of the groups and DataSetReaders that have
// none, for the check that one SecurityGroupId has one Security Key Service (see
// [Validate]). f is called without the locks of the runtime, once by [New] and
// by each Add of a connection, group or DataSetReader, before the runtime
// checks it: a change meanwhile is used by the next one. The server sets it to its own; an sks.Puller on a runtime without a server has
// PullerOptions.DefaultSecurityKeyServices, which should be the same.
func WithDefaultSecurityKeyServices(f func() []*ua.EndpointDescription) Option {
	return func(o *options) { o.defaultKeyServices = f }
}

// WithKeySourceLookup adds a lookup for the keys of SecurityGroups that were
// not set with [WithKeySource] or [PubSub.SetKeySource]. Lookups are asked in
// the order they were added.
func WithKeySourceLookup(l KeySourceLookup) Option {
	return func(o *options) {
		if l != nil {
			o.keyLookups = append(o.keyLookups, l)
		}
	}
}

// WithTransportConfig adds a hook that completes the transport configuration
// of a connection before it is opened: MQTT credentials, a TLS
// configuration, multicast settings. f is called without the locks of the
// runtime, with a copy of the configuration of the connection: a change of
// conn is not kept. f may call the methods of the runtime that read its
// state, but not Close, which waits for f; f is called for connections that
// open at the same time concurrently.
func WithTransportConfig(f func(conn *ua.PubSubConnectionDataType, cfg *transport.Config)) Option {
	return func(o *options) {
		if f != nil {
			o.transportConfig = append(o.transportConfig, f)
		}
	}
}

// WithKeyCredentials adds a lookup of the KeyCredentials with a ResourceUri,
// for a connection whose TransportSettings have one (Part 14 §6.4.2.2.1) and
// which the WithTransportConfig hooks and its properties give no credentials.
// The first credential that fits is used: its ResourceUri, its ProfileUri (the
// AuthenticationProfileUri, or any if that is empty: "the transport will choose
// one", §6.4.2.2.2), which must be one of the transport, [ProfileMQTTUserName]
// or [ProfileAMQPSASLPlain], and its EndpointUrls. Lookups are asked in the
// order they were added, each time the connection is opened, without the
// locks of the runtime, for connections that open at the same time
// concurrently. They must not block.
func WithKeyCredentials(lookup func(resourceURI string) []KeyCredential) Option {
	return func(o *options) {
		if lookup != nil {
			o.keyCredentials = append(o.keyCredentials, lookup)
		}
	}
}

// WithRetryInterval sets how long a connection whose transport failed to
// open (state Error) waits before it tries again. The default is 5 seconds.
func WithRetryInterval(d time.Duration) Option {
	return func(o *options) { o.retryInterval = d }
}

// WithTargetWriteTimeout sets how long a call of the TargetWriter (or its
// MirrorWriter) may take: its context ends then, and the writes the call
// reports failed after it are [ErrTargetWriteTimeout]. The next writes of the
// reader wait for the call, and Close, up to its timeout, for one that does
// not return; 0 is [DefaultTargetWriteTimeout].
func WithTargetWriteTimeout(d time.Duration) Option {
	return func(o *options) { o.targetWriteTimeout = d }
}

// WithDataSourceTimeout sets how long the reads of the DataSource of a
// publish cycle may take together: their context ends then, and the fields
// of a read that did not return are Bad (BadNoData) or have their
// SubstituteValues. The next cycles of its writer group wait for a late
// read, within their own deadline, before they read again. The cycle waits
// for the reads, also past the offsets of a group with a schedule; a
// timeout longer than the PublishingInterval delays the cycles of a slow
// source. 0 is [DefaultDataSourceTimeout].
func WithDataSourceTimeout(d time.Duration) Option {
	return func(o *options) { o.dataSourceTimeout = d }
}

// WithCloseTimeout sets how long [PubSub.Close] waits for the goroutines of
// the runtime and the SecurityObserver; those that application code holds up
// longer outlive it, and Close returns [ErrCloseTimeout]. 0 is
// [DefaultCloseTimeout].
func WithCloseTimeout(d time.Duration) Option {
	return func(o *options) { o.closeTimeout = d }
}

// WithJSONDecompressionLimit sets the largest JSON NetworkMessage a
// subscriber decompresses from a gzip compressed message (Part 14
// §7.3.4.9.1); larger ones are decode errors. The default is
// [DefaultJSONDecompressionLimit].
func WithJSONDecompressionLimit(n int) Option {
	return func(o *options) { o.inflateLimit = n }
}

// WithChunkReassembly sets the limits of the reassembly of chunked UADP
// NetworkMessages: the largest message, the memory of the incomplete
// messages of each connection, overall and per PublisherId, and how long an
// incomplete message waits for its chunks. Zero fields keep the defaults of
// [uadp.ReassemblerOptions].
func WithChunkReassembly(o uadp.ReassemblerOptions) Option {
	return func(opts *options) { opts.reassembly = &o }
}

// DiscoveryOptions control the UADP discovery of datagram connections
// (Part 14 §7.2.4.6): the probes a subscriber sends for DataSetMetaData it
// does not have, and the announcements a publisher sends in answer to
// probes, of changes and, with a DiscoveryAnnounceRate in the configuration,
// cyclically. Zero fields select the defaults.
type DiscoveryOptions struct {
	// Disabled turns discovery off: no probes are sent or answered and no
	// announcements are sent, cyclically or of a change.
	Disabled bool
	// MinInterval is the least time between two announcements of the same
	// kind and writer (default 500 ms, the minimum of Part 14
	// §7.2.4.6.12.2): probes for it in between are answered when it has
	// passed. The cyclic PubSubConnection announcements have it too.
	MinInterval time.Duration
	// Rate and Burst bound the announcements a connection sends in answer
	// to probes, all kinds and writers together (default 20 per second,
	// bursts of 20): probes cannot make a publisher flood the network.
	Rate  float64
	Burst int
	// MaxProbeInterval bounds the interval between the probes of a
	// subscriber, which doubles from 500 ms while the announcement is
	// missing (default 8 seconds).
	MaxProbeInterval time.Duration
	// Layout is the byte layout of the probes the subscriber sends: the
	// spec's (default) or that of the OPC Foundation .NET stack. Probes
	// are answered in the layout they came in.
	Layout message.DiscoveryLayout
	// Endpoints and Application are called one at a time while a probe is
	// answered, not under the lock of the runtime, on goroutines that
	// [PubSub.Close] waits for: they must not call Close.
	//
	// Endpoints returns the server endpoints of the publisher for
	// PublisherEndpoints probes; without it they are answered with
	// Bad_NotSupported.
	Endpoints func() []*ua.EndpointDescription
	// Application returns the ApplicationDescription of the publisher, and
	// Capabilities are its capabilities, for FindApplications probes;
	// without it they are answered with the state of the runtime.
	Application  func() *ua.ApplicationDescription
	Capabilities []string
}

// WithDefaultPublisherID sets the default PublisherId of the application (Part
// 14 §6.2.7.1): that of its ApplicationInformation, Publisher Endpoints and
// PubSubConnection announcements (§7.2.4.6.2), and of the PubSubConnections with
// WriterGroups that have no PublisherId, in whose configuration it then is. With 0
// the runtime creates one:
// the first 6 bytes are the MAC address of a network interface, the others are
// random, and all are without a globally unique MAC address. It lasts as long as
// the runtime.
func WithDefaultPublisherID(id uint64) Option {
	return func(opts *options) { opts.defaultPublisherID = id }
}

// WithDiscovery sets the options of the UADP discovery.
func WithDiscovery(o DiscoveryOptions) Option {
	return func(opts *options) { opts.discovery = o }
}
