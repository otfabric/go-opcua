// SPDX-License-Identifier: MIT

package pubsub

import (
	"errors"
	"time"

	"github.com/otfabric/go-opcua/internal/secobs"
	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/pubsub/uadp"
	"github.com/otfabric/go-opcua/ua"
)

// SecurityEventKind names what a [SecurityEvent] reports.
type SecurityEventKind string

// The kinds of [SecurityEvent].
const (
	// SecurityMessagesDropped: received messages were dropped, Count of
	// them for the Reason and Keys since Since. The receive path only counts
	// them; one event per key reports the counts every FlushInterval.
	SecurityMessagesDropped SecurityEventKind = "messages_dropped"
	// SecurityActionRefused: ActionRequests were refused, Count of them for
	// the Reason and Keys since Since, reported like the dropped messages.
	SecurityActionRefused SecurityEventKind = "action_refused"
	// SecurityActionAdmitted: an ActionRequest was admitted: it is executed
	// by its ActionHandler or the ActionMethodCaller, or answered with what
	// its inputs or the missing handler give (Status). A repeated request
	// that is answered with the state of the first one is not admitted
	// again.
	SecurityActionAdmitted SecurityEventKind = "action_admitted"
	// SecurityKeysReceived: a GetSecurityKeys call of the runtime, for its
	// pubsub/sks Puller or a pubsub/sks KeySource that reports to it, got the
	// keys of SecurityGroupID: Count keys from FirstTokenID. The keys are
	// not in the event.
	SecurityKeysReceived SecurityEventKind = "keys_received"
	// SecurityKeysRefused: such a call failed: Reason is DropUnreachable
	// when no session with the SKS was opened, DropRefused when the call
	// failed (Status says why, where the SKS said it), DropDecode for a
	// malformed response.
	SecurityKeysRefused SecurityEventKind = "keys_refused"
	// SecurityApplication: an event the application reported with
	// [PubSub.ReportSecurityEvent].
	SecurityApplication SecurityEventKind = "application"
)

// DropReason tells why messages were dropped or ActionRequests refused.
type DropReason string

// The reasons of SecurityMessagesDropped and SecurityActionRefused.
const (
	// DropSecurity: the signature or the decryption failed.
	DropSecurity DropReason = "security"
	// DropUnknownKey: no key of the SecurityGroup for the SecurityTokenId of
	// the message.
	DropUnknownKey DropReason = "unknown_key"
	// DropSecurityMode: the message is less secured than the readers or the
	// Action writer require, or secured with the keys of another
	// SecurityGroup.
	DropSecurityMode DropReason = "security_mode"
	// DropReplay: the sequence number of the MessageNonce is not newer than
	// the last one of the sender and token (Part 14 §7.2.4.4.3.2).
	DropReplay DropReason = "replay"
	// DropSequence: a DataSetMessage is a duplicate of, or older than, the
	// last one of its writer (Part 14 §7.2.3).
	DropSequence DropReason = "sequence"
	// DropVersion: the MetaData version or GroupVersion is not the reader's.
	DropVersion DropReason = "version"
	// DropDecode: the message could not be decoded.
	DropDecode DropReason = "decode"
	// DropChunk: a chunk was discarded by the reassembly (Part 14
	// §7.2.4.4.4).
	DropChunk DropReason = "chunk"
	// DropUnknownTarget: an ActionRequest for an Action writer or target the
	// responder does not have.
	DropUnknownTarget DropReason = "unknown_target"
	// DropRate: an ActionRequest beyond ActionOptions.Rate and Burst.
	DropRate DropReason = "rate"
	// DropConcurrency: an ActionRequest beyond ActionOptions.MaxConcurrent;
	// it is answered Bad_TooManyOperations.
	DropConcurrency DropReason = "concurrency"
	// DropNoReply: an ActionRequest whose response cannot be addressed.
	DropNoReply DropReason = "no_reply"
	// DropUnreachable: no session with the SKS of a GetSecurityKeys call.
	DropUnreachable DropReason = "unreachable"
	// DropRefused: a GetSecurityKeys call failed: the SKS refused it, with
	// the Status of its result, or it got no answer (Bad).
	DropRefused DropReason = "refused"
	// DropUnkeyed: counted beyond SecurityObserverOptions.MaxKeys keys in one
	// interval, without its reason or keys.
	DropUnkeyed DropReason = "unkeyed"
)

// SecurityKeys correlate the [SecurityEvent]s of a runtime. What a message
// claims (PublisherID, WriterGroupID, DataSetWriterID, RequestorID) is what
// it says about itself, verified only when the message security was. A zero
// key is not known or does not apply.
type SecurityKeys struct {
	// Connection, Reader and Writer are the components of the runtime the
	// event is of: unique in the runtime while it exists, never reused.
	Connection ComponentID
	Reader     ComponentID
	Writer     ComponentID
	// PublisherID is the PublisherId the message claims, if HasPublisherID.
	PublisherID    message.PublisherID
	HasPublisherID bool
	// WriterGroupID and DataSetWriterID are the ids the message claims;
	// unique only per PublisherId, and 0 is none.
	WriterGroupID   uint16
	DataSetWriterID uint16
	// SecurityGroupID is the SecurityGroup whose keys verified the message
	// or, for a message they did not verify, of the reader or Action writer
	// that required them.
	SecurityGroupID string
	// RequestorID is the RequestorId of an ActionRequest, if HasRequestorID.
	// RequestID is its RequestId: unique per Requestor and Action writer
	// only while the request runs. ActionTargetID is its ActionTarget.
	RequestorID    message.PublisherID
	HasRequestorID bool
	RequestID      uint16
	ActionTargetID uint16
}

// SecurityEvent is a typed observation of the runtime that matters for
// security. It holds no key material and shares nothing with the runtime.
type SecurityEvent struct {
	Kind SecurityEventKind
	// Time is when the event was reported; Since, for the tallied kinds,
	// when its interval began.
	Time  time.Time
	Since time.Time
	Keys  SecurityKeys
	// Reason is why messages were dropped, requests refused or keys not
	// received; for SecurityApplication, what the application says.
	Reason DropReason
	// Count is the number of messages, requests or keys the event is of.
	Count uint64
	// Status is the result of an admitted Action as far as it is known when
	// it is admitted (StatusOK while it runs) and of a GetSecurityKeys call.
	Status ua.StatusCode
	// FirstTokenID is the first SecurityTokenId of SecurityKeysReceived.
	FirstTokenID uint32
	// SecurityPolicyURI is the policy of SecurityKeysReceived.
	SecurityPolicyURI string
}

// SecurityObserver receives the [SecurityEvent]s of a runtime.
//
// Events are delivered on one goroutine of their own, in the order they were
// reported, through a queue of SecurityObserverOptions.QueueSize events: the
// runtime never waits for the observer. An event that finds the queue full is
// dropped and counted ([PubSub.SecurityEventsDropped]). The observer cannot
// change an outcome: it is told after the fact, a panic is recovered and
// logged, and one that ends its goroutine (runtime.Goexit) is logged and
// another goroutine delivers the next events. [PubSub.Close] reports the
// counts of the last interval and delivers the events that are queued.
type SecurityObserver interface {
	ObserveSecurity(SecurityEvent)
}

// SecurityObserverFunc is a function that is a [SecurityObserver].
type SecurityObserverFunc func(SecurityEvent)

// ObserveSecurity calls f.
func (f SecurityObserverFunc) ObserveSecurity(e SecurityEvent) { f(e) }

// DefaultSecurityFlushInterval is how often the dropped messages and refused
// ActionRequests are reported when SecurityObserverOptions.FlushInterval is
// not set.
const DefaultSecurityFlushInterval = 10 * time.Second

// SecurityObserverOptions are the options of [WithSecurityObserver].
type SecurityObserverOptions struct {
	// QueueSize is the number of events that wait for the observer; 0 is
	// 1024.
	QueueSize int
	// FlushInterval is how often the counts of dropped messages and refused
	// ActionRequests are reported; 0 is DefaultSecurityFlushInterval.
	FlushInterval time.Duration
	// MaxKeys is the most keys counted apart in one interval; what is
	// counted beyond them is reported as DropUnkeyed. 0 is 1024.
	MaxKeys int
}

// WithSecurityObserver sets the observer of the security events of the
// runtime (nil: none, the default). Without one the runtime counts nothing
// for it and allocates nothing for it. With one, the runtime has a goroutine
// that reports the counts until [PubSub.Close].
func WithSecurityObserver(o SecurityObserver, opts SecurityObserverOptions) Option {
	return func(op *options) { op.securityObserver, op.securityOptions = o, opts }
}

// SecurityEventsDropped is the number of security events that were not
// delivered because the queue of the SecurityObserver was full or the
// runtime was closed: the security facts ([PubSub.SecurityFactsDropped])
// and the admitted actions together.
//
// An admitted action (SecurityActionAdmitted) is an ordinary observation: it
// is queued only while a quarter of the queue is free, which is kept for the
// other events, the security facts, so a flood of admitted actions never
// takes their room.
func (p *PubSub) SecurityEventsDropped() uint64 { return p.sec.Dropped() }

// SecurityFactsDropped is the number of the security facts among
// SecurityEventsDropped: every event but SecurityActionAdmitted.
func (p *PubSub) SecurityFactsDropped() uint64 { return p.sec.DroppedFacts() }

// ordinarySecurityEvent reports whether e is an ordinary observation, which
// does not take the reserve of the queue.
func ordinarySecurityEvent(e SecurityEvent) bool { return e.Kind == SecurityActionAdmitted }

// ReportSecurityEvent hands e to the SecurityObserver of the runtime, as a
// SecurityApplication event when its Kind is empty; pubsub/sks reports its
// GetSecurityKeys calls with it. It does nothing without an observer.
func (p *PubSub) ReportSecurityEvent(e SecurityEvent) {
	if p.sec == nil {
		return
	}
	if e.Kind == "" {
		e.Kind = SecurityApplication
	}
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	p.sec.Push(e)
}

// tallied is what the receive path counts for the observer: one per message
// or request, by kind, reason and keys.
type tallied struct {
	kind   SecurityEventKind
	reason DropReason
	keys   SecurityKeys
}

// The Puller of pubsub/sks reports its GetSecurityKeys calls to a runtime
// only when it has an observer (internal/secobs.PubSubHasObserver).
func init() {
	secobs.PubSubHasObserver = func(rt any) bool {
		p, _ := rt.(*PubSub)
		return p != nil && p.sec != nil
	}
}

// startSecurityObserver starts the queue and the reports of the observer, if
// any.
func (p *PubSub) startSecurityObserver() {
	o := p.opts.securityObserver
	if o == nil {
		return
	}
	so := p.opts.securityOptions
	if so.FlushInterval <= 0 {
		so.FlushInterval = DefaultSecurityFlushInterval
	}
	p.sec = secobs.NewReserved(so.QueueSize, o.ObserveSecurity, p.log, "pubsub: the SecurityObserver", ordinarySecurityEvent)
	p.tally = secobs.NewTally[tallied](so.MaxKeys)
	p.secStop, p.secDone = make(chan struct{}), make(chan struct{})
	go p.reportTallies(so.FlushInterval, time.Now())
}

// reportTallies reports the counts every interval until stopSecurityObserver.
// Its own code calls no application code: the observer runs on the
// goroutine of the queue.
func (p *PubSub) reportTallies(interval time.Duration, since time.Time) {
	defer close(p.secDone)
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-p.secStop:
			p.flushTallies(since)
			return
		case now := <-t.C:
			p.flushTallies(since)
			since = now
		}
	}
}

// flushTallies reports the counts since since.
func (p *PubSub) flushTallies(since time.Time) {
	counts, overflow := p.tally.Take()
	now := time.Now()
	for k, n := range counts {
		p.sec.Push(SecurityEvent{Kind: k.kind, Time: now, Since: since, Keys: k.keys, Reason: k.reason, Count: n})
	}
	if overflow > 0 {
		p.sec.Push(SecurityEvent{Kind: SecurityMessagesDropped, Time: now, Since: since, Reason: DropUnkeyed, Count: overflow})
	}
}

// stopSecurityObserver reports the last counts and delivers the events that
// are queued.
func (p *PubSub) stopSecurityObserver() {
	if p.sec == nil {
		return
	}
	close(p.secStop)
	<-p.secDone
	p.sec.Close()
}

// dropped counts a message of the connection c that was dropped for reason,
// with what nm claims (nil: nothing is known), the DataSetWriterId dswid and
// the SecurityGroup group. r is the reader that dropped it, nil for the
// connection; c is that of r when nil, and group that r requires when empty.
func (p *PubSub) dropped(reason DropReason, c *connection, r *dataSetReader, nm *message.NetworkMessage, dswid uint16, group string) {
	if p.tally == nil {
		return
	}
	k := tallied{kind: SecurityMessagesDropped, reason: reason}
	if r != nil {
		k.keys.Reader = r.id
		if c == nil {
			c = r.group.conn
		}
		if group == "" && r.mode > ua.MessageSecurityModeNone {
			group = r.groupID
		}
	}
	k.keys.SecurityGroupID, k.keys.DataSetWriterID = group, dswid
	if c != nil {
		k.keys.Connection = c.id
	}
	claimed(&k.keys, nm)
	p.tally.Add(k)
}

// claimed sets the ids nm claims in k.
func claimed(k *SecurityKeys, nm *message.NetworkMessage) {
	if nm == nil {
		return
	}
	k.PublisherID, k.HasPublisherID = pubOf(nm, nil)
	k.WriterGroupID, _ = wgOf(nm)
}

// refusedAction counts an ActionRequest DataSetMessage dsm of nm on c that
// was refused for reason; w is the Action writer, nil if there is none.
func (p *PubSub) refusedAction(reason DropReason, c *connection, w *dataSetWriter, nm *message.NetworkMessage, dsm *message.DataSetMessage, group string) {
	if p.tally == nil {
		return
	}
	k := tallied{kind: SecurityActionRefused, reason: reason}
	k.keys = actionKeys(c, w, nm, dsm, group)
	p.tally.Add(k)
}

// admittedAction reports an ActionRequest that was admitted with the
// status st.
func (p *PubSub) admittedAction(c *connection, w *dataSetWriter, nm *message.NetworkMessage, dsm *message.DataSetMessage, group string, st ua.StatusCode) {
	if p.sec == nil {
		return
	}
	p.sec.Push(SecurityEvent{Kind: SecurityActionAdmitted, Time: time.Now(), Keys: actionKeys(c, w, nm, dsm, group), Count: 1, Status: st})
}

// actionKeys are the keys of an ActionRequest.
func actionKeys(c *connection, w *dataSetWriter, nm *message.NetworkMessage, dsm *message.DataSetMessage, group string) SecurityKeys {
	k := SecurityKeys{SecurityGroupID: group}
	if c != nil {
		k.Connection = c.id
	}
	if w != nil {
		k.Writer = w.id
		if k.SecurityGroupID == "" {
			k.SecurityGroupID = w.group.cfg.SecurityGroupID
		}
	}
	claimed(&k, nm)
	if nm != nil && nm.Action != nil && nm.Action.RequestorID != nil {
		k.RequestorID, k.HasRequestorID = *nm.Action.RequestorID, true
	}
	if dsm != nil {
		k.DataSetWriterID, k.RequestID, k.ActionTargetID = dsm.DataSetWriterID, dsm.RequestID, dsm.ActionTargetID
	}
	return k
}

// dropReason is the reason of a message that failed to decode with err.
func dropReason(err error) DropReason {
	switch {
	case errors.Is(err, uadp.ErrSecurityMode):
		return DropSecurityMode
	case errors.Is(err, security.ErrNoKeys):
		return DropUnknownKey
	case isSecurityError(err):
		return DropSecurity
	}
	return DropDecode
}

// expectedGroup is the SecurityGroup of a message: keyGroup, whose keys
// verified it, or else that of the first secured reader of hdr.
func expectedGroup(keyGroup string, hdr []*readerSnap) string {
	if keyGroup != "" {
		return keyGroup
	}
	for _, s := range hdr {
		if s.mode > ua.MessageSecurityModeNone {
			return s.groupID
		}
	}
	return ""
}
