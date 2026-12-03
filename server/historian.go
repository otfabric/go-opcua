// SPDX-License-Identifier: MIT

package server

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"

	"github.com/otfabric/go-opcua/server/aggregate"
	"github.com/otfabric/go-opcua/ua"
)

// Historian is the default in-memory HistoryProvider.
//
// Retention is bounded: each EnableNode call sets a per-node ring buffer
// (default 1000 samples), each EnableEvents call one of events per notifier
// (default 1000 events), and the values of each history have at most
// [DefaultHistoryMaxBytes] of memory ([Historian.SetMaxBytes]). Storage is not
// durable across process restarts.
// A continuation point stays until it is read on or released
// (ReleaseContinuation); the server limits those of a session and releases
// them with it.
type Historian struct {
	mu     sync.Mutex
	stores map[string]*nodeHistory // keyed by NodeID.String()

	// continuations stores active continuation points.
	continuations map[string]*historyContinuation

	// modifications records HistoryUpdate changes for ReadModified, as many
	// per node as its samples; modSeq orders them.
	modifications map[string]*modificationLog
	modSeq        uint64

	// events holds the event history per notifier (EnableEvents), keyed by
	// NodeID.String(); eventCPs the continuation points of event reads.
	events   map[string]*eventHistory
	eventCPs map[string]*eventContinuation
	// eventSeq orders the stored events of the same Time.
	eventSeq uint64

	// aggConfig is the Aggregate configuration of nodes
	// (SetAggregateConfig), keyed by NodeID.String().
	aggConfig map[string]aggregate.Config

	// annotations holds the Annotations of the enabled nodes (Part 11
	// §5.1.2), keyed by NodeID.String(), in the order of their
	// SourceTimestamp; created by the first insert.
	annotations map[string]*nodeHistory

	// maxBytes bounds the memory of one history (SetMaxBytes).
	maxBytes int

	// deleted are the nodes with a store whose Node was deleted.
	deleted map[string]bool
}

// Compile-time check that *Historian implements HistoryProvider.
var _ HistoryProvider = (*Historian)(nil)

// historyContinuation is the rest of a raw or modified read. The position
// is that of the last value returned, so that values stored or dropped
// meanwhile do not move it.
type historyContinuation struct {
	nodeKey string
	// annotations: the continuation point of a read of the Annotations of
	// the node (ReadRawAnnotations); modified: of a ReadModified.
	annotations, modified bool
	startTime             time.Time
	endTime               time.Time
	numValues             uint32
	bounds                bool
	// begun: a value was returned, lastTime is its SourceTimestamp and
	// lastSeq its modification. Not set when only the bounding value at the
	// start was.
	begun    bool
	lastTime time.Time
	lastSeq  uint64
}

const defaultHistoryMaxSamples = 1000

// NewHistorian creates a new in-memory historian.
func NewHistorian() *Historian {
	return &Historian{
		stores:        make(map[string]*nodeHistory),
		continuations: make(map[string]*historyContinuation),
		events:        make(map[string]*eventHistory),
		eventCPs:      make(map[string]*eventContinuation),
	}
}

// EnableNode registers a node for history recording with maxSamples capacity.
func (h *Historian) EnableNode(nodeID *ua.NodeID, maxSamples int) {
	if maxSamples <= 0 {
		maxSamples = defaultHistoryMaxSamples
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.stores[nodeID.String()] = &nodeHistory{
		samples: make([]*ua.DataValue, 0, maxSamples),
		maxSize: maxSamples,
	}
	delete(h.annotations, nodeID.String())
	delete(h.modifications, nodeID.String())
	delete(h.deleted, nodeID.String())
}

// nodeDeleted notes that the Node of a store was deleted: nobody has the rights
// to its history until the application adds the Node again, or calls EnableNode
// or EnableEvents.
func (h *Historian) nodeDeleted(nodeID *ua.NodeID) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.stores[nodeID.String()] == nil && h.events[nodeID.String()] == nil {
		return
	}
	if h.deleted == nil {
		h.deleted = make(map[string]bool)
	}
	h.deleted[nodeID.String()] = true
}

// nodeAdded notes that the application added the Node of a store.
func (h *Historian) nodeAdded(nodeID *ua.NodeID) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.deleted, nodeID.String())
}

// isDeleted reports whether the Node of a store was deleted.
func (h *Historian) isDeleted(nodeID *ua.NodeID) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.deleted[nodeID.String()]
}

// RecordValue stores a historical sample for a node, and drops the oldest ones
// of a full history. If the node is not enabled for history, or the value alone
// is larger than a history may be (SetMaxBytes), the call is a no-op.
func (h *Historian) RecordValue(nodeID *ua.NodeID, dv *ua.DataValue) {
	h.mu.Lock()
	defer h.mu.Unlock()
	nh, ok := h.stores[nodeID.String()]
	if !ok {
		return
	}
	if dv.SourceTimestamp.IsZero() {
		dv.SourceTimestamp = time.Now()
		dv.EncodingMask |= ua.DataValueSourceTimestamp
	}
	if dv.ServerTimestamp.IsZero() {
		dv.ServerTimestamp = time.Now()
		dv.EncodingMask |= ua.DataValueServerTimestamp
	}
	nh.record(dv, h.byteLimitLocked(nh.maxSize))
}

// IsEnabled reports whether the given node is enabled for history.
func (h *Historian) IsEnabled(nodeID *ua.NodeID) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	_, ok := h.stores[nodeID.String()]
	return ok
}

// ReleaseContinuation releases a continuation point without returning data.
func (h *Historian) ReleaseContinuation(continuationPoint []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	cpKey := hex.EncodeToString(continuationPoint)
	delete(h.continuations, cpKey)
	delete(h.eventCPs, cpKey)
}

func generateContinuationPoint() []byte {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return b
}

// SetHistorian attaches a HistoryProvider for HistoryRead support.
// Pass nil to disable historical access (HistoryRead returns
// BadHistoryOperationUnsupported). A provider that also implements
// [EventHistoryProvider] keeps the event history of the HistoricalEventNodes
// ([Server.EnableEventHistory]). The HistoryServerCapabilities report what
// the provider supports; their AggregateFunctions folder organizes the
// Aggregates of its processed reads (see [AggregateFunctionLister]).
func (s *Server) SetHistorian(h HistoryProvider) {
	// The Aggregates of h are asked for before anything changes: the
	// application's AggregateFunctions may panic or end the goroutine
	// (runtime.Goexit), which leaves the historian as it was.
	aggregates := historyAggregates(h)
	// histSetMu orders the calls of SetHistorian, and is released with
	// defer: the AggregateFunctions folder changes, and the events and
	// notifications of the change run application code. histMu, which every
	// HistoryRead takes, is held only while the provider is replaced.
	s.histSetMu.Lock()
	defer s.histSetMu.Unlock()
	s.replaceHistorian(h)
	s.syncAggregateFunctions(aggregates)
	s.notifyHistoryCapabilities()
}

// replaceHistorian makes h the history provider, with a new continuation
// point registry.
func (s *Server) replaceHistorian(h HistoryProvider) {
	s.histMu.Lock()
	defer s.histMu.Unlock()
	s.historian = h
	if h == nil {
		s.setHistoryCPs(nil)
	} else {
		s.setHistoryCPs(h.ReleaseContinuation)
	}
}

// setHistoryCPs gives the server a new continuation point registry of
// HistoryRead, whose points the provider is told about with onRelease. Caller
// holds histMu, or no other goroutine uses the server yet.
func (s *Server) setHistoryCPs(onRelease func([]byte)) {
	r := newHistoryCPRegistry(onRelease)
	r.cps.evicted = s.cpEvicted
	s.historyCPs = r
	s.historyCPsNow.Store(r)
}

// history returns the history provider of the server and its continuation
// point registry.
func (s *Server) history() (HistoryProvider, *historyCPRegistry) {
	s.histMu.RLock()
	defer s.histMu.RUnlock()
	return s.historian, s.historyCPs
}
