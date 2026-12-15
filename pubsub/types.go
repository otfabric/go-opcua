// SPDX-License-Identifier: MIT

package pubsub

import (
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/ua"
)

// ComponentID identifies a component of a PubSub runtime: a connection, a
// group, a writer, a reader or a published data set. Ids are never reused
// within a runtime. [Root] is the runtime itself.
type ComponentID uint32

// Root is the id of the runtime itself (the PublishSubscribe object) for
// [PubSub.Enable], [PubSub.Disable], [PubSub.State] and [PubSub.Status].
const Root ComponentID = 0

// ComponentKind is the kind of a component.
type ComponentKind uint8

// Component kinds.
const (
	KindPubSub ComponentKind = iota
	KindConnection
	KindWriterGroup
	KindReaderGroup
	KindDataSetWriter
	KindDataSetReader
	KindPublishedDataSet
)

func (k ComponentKind) String() string {
	switch k {
	case KindPubSub:
		return "PubSub"
	case KindConnection:
		return "Connection"
	case KindWriterGroup:
		return "WriterGroup"
	case KindReaderGroup:
		return "ReaderGroup"
	case KindDataSetWriter:
		return "DataSetWriter"
	case KindDataSetReader:
		return "DataSetReader"
	case KindPublishedDataSet:
		return "PublishedDataSet"
	}
	return "ComponentKind(" + strconv.Itoa(int(k)) + ")"
}

// ComponentInfo describes a component.
type ComponentInfo struct {
	ID   ComponentID
	Kind ComponentKind
	Name string
	// Parent is the id of the containing component: Root for connections
	// and published data sets, the connection for groups, the group for
	// writers and readers.
	Parent  ComponentID
	Enabled bool
	// State is the state of the component. Published data sets have no
	// state machine and report Operational.
	State ua.PubSubState
}

// EventType is the type of an [Event].
type EventType uint8

// Event types.
const (
	// EventAdded reports a component that was added.
	EventAdded EventType = iota
	// EventRemoved reports a component that was removed.
	EventRemoved
	// EventStateChanged reports a state transition.
	EventStateChanged
	// EventGroupVersionChanged reports a WriterGroup that has another
	// GroupVersion: the layout of its NetworkMessages changed (Part 14
	// §6.3.1.1.2).
	EventGroupVersionChanged
)

func (t EventType) String() string {
	switch t {
	case EventAdded:
		return "Added"
	case EventRemoved:
		return "Removed"
	case EventStateChanged:
		return "StateChanged"
	case EventGroupVersionChanged:
		return "GroupVersionChanged"
	}
	return "EventType(" + strconv.Itoa(int(t)) + ")"
}

// Event reports a change of the runtime: a component that was added or
// removed, a state transition, or another GroupVersion. Events are delivered in order to the
// handlers given with [WithEventHandler], outside the runtime's lock.
type Event struct {
	Type      EventType
	Component ComponentInfo
	// OldState is the previous state of a state change.
	OldState ua.PubSubState
	// Err is the reason of a transition to Error, if known.
	Err error
}

// Counters are the diagnostic counters of a component. The counters of a
// group include those of its writers or readers, the counters of a
// connection those of its groups.
type Counters struct {
	// NetworkMessagesSent and NetworkMessagesReceived count NetworkMessages,
	// BytesSent and BytesReceived their encoded size.
	NetworkMessagesSent     uint64
	NetworkMessagesReceived uint64
	BytesSent               uint64
	BytesReceived           uint64
	// DataSetMessagesSent and DataSetMessagesReceived count DataSetMessages
	// with data (key frames, delta frames, events); keep-alive messages are
	// counted separately.
	DataSetMessagesSent     uint64
	DataSetMessagesReceived uint64
	KeepAlivesSent          uint64
	KeepAlivesReceived      uint64
	// MetaDataSent and MetaDataReceived count DataSetMetaData messages.
	MetaDataSent     uint64
	MetaDataReceived uint64
	// EncodeErrors, SendErrors and DecodeErrors count failures of the codecs
	// and the transport.
	EncodeErrors uint64
	SendErrors   uint64
	DecodeErrors uint64
	// SequenceDiscards counts DataSetMessages discarded as duplicates, as
	// older than the last one received or as invalid (a quarter or more of
	// the number space away, Part 14 §7.2.3); SequenceResyncs counts
	// writers the reader resynchronised to a lower sequence number after
	// their sequence record expired (no message for two
	// MessageReceiveTimeouts).
	SequenceDiscards uint64
	SequenceResyncs  uint64
	// VersionMismatches counts DataSetMessages discarded because their
	// MetaData version or the GroupVersion of their NetworkMessage does not
	// match the reader's.
	VersionMismatches uint64
	// Timeouts counts MessageReceiveTimeouts of readers.
	Timeouts uint64
	// TargetWriteErrors counts failed writes to target variables.
	TargetWriteErrors uint64
	// DataSetsDropped counts received DataSets not given to the
	// DataSetHandlers because those of their reader fell too far behind
	// (WithDataSetHandler).
	DataSetsDropped uint64
	// DataSourceTimeouts counts publish cycles with a read of the DataSource
	// that did not end within WithDataSourceTimeout, its own or one still
	// running that it waited for: its fields are Bad or have their
	// SubstituteValues.
	DataSourceTimeouts uint64
	// StateChanges counts state transitions.
	StateChanges uint64
	// Panics counts panics the runtime recovered from: in an application
	// callback (DataSetHandler, DataSource, TargetWriter, event handler,
	// WithTransportConfig hook, ...), its KeySource or its transport, or
	// while encoding or decoding a message. They are logged with their
	// stack. Those of the log handler are LogHandlerFailures.
	Panics uint64

	// ChunksSent and ChunksReceived count UADP chunk NetworkMessages
	// (Part 14 §7.2.4.4.4); they are NetworkMessages as well.
	// ChunkedMessagesReceived counts the messages reassembled from them.
	// ChunksDiscarded counts received chunks the reassembly rejected
	// (outside their message, duplicate or overlapping, beyond the memory
	// limits) or dropped with an incomplete message (timeout, eviction).
	ChunksSent              uint64
	ChunksReceived          uint64
	ChunkedMessagesReceived uint64
	ChunksDiscarded         uint64
	// NonceSequenceDiscards counts secured UADP NetworkMessages (chunks
	// included) ignored because the sequence number of their MessageNonce
	// is not newer than the last one processed for their sender and
	// SecurityTokenId (Part 14 §7.2.4.4.3.2, §7.2.3): repeated or late
	// copies.
	NonceSequenceDiscards uint64
	// DiscoveryRequestsSent and DiscoveryRequestsReceived count UADP
	// discovery probes (Part 14 §7.2.4.6.12); DiscoveryRequestsIgnored
	// counts received probes that were not answered at once: not for this
	// publisher, duplicates, or beyond the rate limit, which delays the
	// announcement.
	// DiscoveryResponsesSent counts the announcements sent in answer to
	// probes, cyclically or of a change, DiscoveryResponsesReceived the announcements
	// received.
	DiscoveryRequestsSent      uint64
	DiscoveryRequestsReceived  uint64
	DiscoveryRequestsIgnored   uint64
	DiscoveryResponsesSent     uint64
	DiscoveryResponsesReceived uint64

	// PubSub Actions (Part 14 §6.2.11.2 in 1.05). The Requestor counts
	// the ActionRequestsSent (every request message, resends and Idle
	// acknowledgements included), the ActionResponsesReceived for its
	// calls and the ActionTimeouts of calls that got no Done response in
	// time. The Responder counts the ActionRequestsReceived for its
	// Action writers, the ActionResponsesSent, and the
	// ActionRequestsRejected: requests for an unknown writer or Action
	// target, without the security the writer group requires, beyond the
	// rate or concurrency limits, or whose response could not be
	// addressed. Duplicates of a running or completed request are counted
	// as received but not executed again.
	ActionRequestsSent      uint64
	ActionRequestsReceived  uint64
	ActionRequestsRejected  uint64
	ActionResponsesSent     uint64
	ActionResponsesReceived uint64
	ActionTimeouts          uint64

	// CallbackExits counts the application code that ended a goroutine of
	// the runtime with runtime.Goexit, which recover does not see: the
	// callbacks counted by Panics. The runtime recovers the goroutine: a
	// connection or writer group whose goroutine ended goes to Error
	// ([ErrCallbackExited]) and starts again after the RetryInterval, an
	// ActionHandler is answered Bad_InternalError. Like Panics, only the
	// runtime has it.
	CallbackExits uint64

	// LogRecordsDropped counts the log records the lane of the logger
	// (WithLogger) had no room for; LogHandlerFailures the calls of its
	// handler that panicked, ended their goroutine or returned an error.
	// The runtime never waits for the handler: it runs on a goroutine of
	// its own, and its failures are counted, never logged. Only the runtime
	// has them.
	LogRecordsDropped  uint64
	LogHandlerFailures uint64
}

func (c *Counters) add(o *Counters) {
	c.NetworkMessagesSent += o.NetworkMessagesSent
	c.NetworkMessagesReceived += o.NetworkMessagesReceived
	c.BytesSent += o.BytesSent
	c.BytesReceived += o.BytesReceived
	c.DataSetsDropped += o.DataSetsDropped
	c.DataSourceTimeouts += o.DataSourceTimeouts
	c.DataSetMessagesSent += o.DataSetMessagesSent
	c.DataSetMessagesReceived += o.DataSetMessagesReceived
	c.KeepAlivesSent += o.KeepAlivesSent
	c.KeepAlivesReceived += o.KeepAlivesReceived
	c.MetaDataSent += o.MetaDataSent
	c.MetaDataReceived += o.MetaDataReceived
	c.EncodeErrors += o.EncodeErrors
	c.SendErrors += o.SendErrors
	c.DecodeErrors += o.DecodeErrors
	c.SequenceDiscards += o.SequenceDiscards
	c.SequenceResyncs += o.SequenceResyncs
	c.VersionMismatches += o.VersionMismatches
	c.Timeouts += o.Timeouts
	c.TargetWriteErrors += o.TargetWriteErrors
	c.StateChanges += o.StateChanges
	c.Panics += o.Panics
	c.CallbackExits += o.CallbackExits
	c.LogRecordsDropped += o.LogRecordsDropped
	c.LogHandlerFailures += o.LogHandlerFailures
	c.ChunksSent += o.ChunksSent
	c.ChunksReceived += o.ChunksReceived
	c.ChunkedMessagesReceived += o.ChunkedMessagesReceived
	c.ChunksDiscarded += o.ChunksDiscarded
	c.NonceSequenceDiscards += o.NonceSequenceDiscards
	c.DiscoveryRequestsSent += o.DiscoveryRequestsSent
	c.DiscoveryRequestsReceived += o.DiscoveryRequestsReceived
	c.DiscoveryRequestsIgnored += o.DiscoveryRequestsIgnored
	c.DiscoveryResponsesSent += o.DiscoveryResponsesSent
	c.DiscoveryResponsesReceived += o.DiscoveryResponsesReceived
	c.ActionRequestsSent += o.ActionRequestsSent
	c.ActionRequestsReceived += o.ActionRequestsReceived
	c.ActionRequestsRejected += o.ActionRequestsRejected
	c.ActionResponsesSent += o.ActionResponsesSent
	c.ActionResponsesReceived += o.ActionResponsesReceived
	c.ActionTimeouts += o.ActionTimeouts
}

// Status is the state and the diagnostics of a component.
type Status struct {
	ComponentInfo
	// LastError is the last error of the component (the reason of the
	// Error state, or the last send or decode failure), nil if none.
	LastError error
	// Counters of the component and, aggregated, of its children.
	Counters Counters
}

// ReceivedField is one field of a received DataSet.
type ReceivedField struct {
	// Index is the position of the field in the DataSetMetaData.
	Index int
	// Name is the field name from the DataSetMetaData (or the message).
	Name string
	// Value is the last value received for the field; nil if no value was
	// received yet (delta frames before the first key frame).
	Value *ua.DataValue
}

// ReceivedDataSet is a DataSet received by a DataSetReader, given to the
// [DataSetHandler].
type ReceivedDataSet struct {
	// Reader is the id of the DataSetReader, ReaderName its name.
	Reader     ComponentID
	ReaderName string

	PublisherID     message.PublisherID
	WriterGroupID   uint16
	DataSetWriterID uint16
	// SequenceNumber of the DataSetMessage, which starts at 0 (0 also if the
	// message had none).
	SequenceNumber uint32
	// Timestamp of the DataSetMessage, or of the NetworkMessage if the
	// DataSetMessage had none, or the reception time.
	Timestamp time.Time
	// Status of the DataSetMessage.
	Status ua.StatusCode
	// MessageType is KeyFrame, DeltaFrame or Event.
	MessageType message.DataSetMessageType
	// MetaDataVersion is the ConfigurationVersion of the DataSetMetaData
	// the message was decoded with.
	MetaDataVersion ua.ConfigurationVersionDataType

	// Fields are all fields of the DataSet in DataSetMetaData order. A
	// delta frame is merged onto the last key frame, so Fields always holds
	// the latest value of every field. Events carry their own fields.
	Fields []ReceivedField
	// Changed are the indexes of the fields this message carried.
	Changed []int
	// Gap is the number of DataSets of the reader dropped right before
	// this one because its DataSetHandlers fell behind
	// (Counters.DataSetsDropped): for events, the loss before this event.
	Gap uint64
	// Complete reports whether every field has a value: a key frame (or an
	// event) was received.
	Complete bool
}

// Field returns the value of the field with the given name, or nil.
func (d *ReceivedDataSet) Field(name string) *ua.DataValue {
	for i := range d.Fields {
		if d.Fields[i].Name == name {
			return d.Fields[i].Value
		}
	}
	return nil
}

// ErrClosed is returned by operations on a closed runtime.
var ErrClosed = errors.New("pubsub: runtime closed")

// ConfigError reports an invalid configuration. It wraps
// ua.StatusBadConfigurationError, so errors.Is(err,
// ua.StatusBadConfigurationError) holds for it.
type ConfigError struct {
	// Path locates the offending setting, for example
	// `connection "c1": writer group "wg1": PublishingInterval`.
	Path string
	Msg  string
}

func (e *ConfigError) Error() string {
	if e.Path == "" {
		return "pubsub: " + e.Msg
	}
	return "pubsub: " + e.Path + ": " + e.Msg
}

// Unwrap returns ua.StatusBadConfigurationError.
func (e *ConfigError) Unwrap() error { return ua.StatusBadConfigurationError }

func configErr(path, format string, args ...any) error {
	return &ConfigError{Path: path, Msg: fmt.Sprintf(format, args...)}
}

func notFound(kind ComponentKind, id ComponentID) error {
	return fmt.Errorf("pubsub: no %s with id %d: %w", kind, id, ua.StatusBadNotFound)
}

// StatusCodeOf maps an error of this package to the StatusCode a server
// returns for it: the wrapped ua.StatusCode, or Bad_InternalError.
func StatusCodeOf(err error) ua.StatusCode {
	if err == nil {
		return ua.StatusGood
	}
	var sc ua.StatusCode
	if errors.As(err, &sc) {
		return sc
	}
	if errors.Is(err, ErrClosed) {
		return ua.StatusBadInvalidState
	}
	return ua.StatusBadInternalError
}

// ErrNotRunning is returned by [PubSub.Ready] on a runtime that is not
// started, or that stopped while waiting.
var ErrNotRunning = errors.New("pubsub: runtime not running")
