// SPDX-License-Identifier: MIT

package pubsub

import (
	"bytes"
	"cmp"
	"context"
	crand "crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/otfabric/go-opcua/pubsub/jsonmsg"
	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/pubsub/transport/udp"
	"github.com/otfabric/go-opcua/pubsub/uadp"
	"github.com/otfabric/go-opcua/ua"
)

// PubSub Actions (Part 14 §6.2.11.2 in 1.05): the request and response
// pattern over PubSub.
//
// The Responder is a DataSetWriter of a PublishedDataSet whose
// DataSetSource is a PublishedAction: its targets run the [ActionHandler]s
// registered for them. The requests for the writers of a writer group arrive
// on the address of the connection (datagram transports) or on the QueueName
// of the group (broker transports, Table 85); the responses go to the
// ResponseAddress of the request or, without one, to the sender (UDP unicast,
// §7.3.2.3), the connection address (other datagram transports) or the
// action-response topic that corresponds to the action-request topic the
// request came on (§7.3.4.7.10).
//
// The Requestor calls an Action target with [PubSub.CallAction] on one of its
// connections: it sends an ActionRequest with ActionState Executing, waits
// for the Done response (the RequestId and random CorrelationData identify
// it) and acknowledges it with an Idle request. On a datagram transport it
// resends the request while it hears nothing and the Idle acknowledgement
// until the Responder confirms it, at ActionTarget.ResendInterval (the
// PublishingInterval of the Responder, Tables 83 and 84).
//
// The Responder executes a request once for every combination of
// RequestorId, CorrelationData, RequestId and DataSetWriterId: a repeated
// request is answered with the current state (Executing or the stored Done
// response) and not executed again. It keeps a completed exchange until the
// Idle acknowledgement or the end of the TimeoutHint, sending Executing and
// repeating Done every PublishingInterval of a datagram group. New requests
// are bounded by a token bucket (ActionOptions.Rate, Burst) and by the
// number of exchanges of a connection (MaxConcurrent); requests beyond them
// are dropped without response or answered with Bad_TooManyOperations.
// Messages that cannot be decoded, are not addressed to a known writer and
// target, or lack the required security get no response (§6.2.11.2.2).

// ActionHandler executes an Action target. inputs are the fields of the
// request, in the order of the request DataSetMetaData of the
// PublishedAction (when it has fields, their number and built-in types are
// checked before the handler runs). It returns the output fields, in the
// order of the response DataSetMetaData (the DataSetMetaData of the
// PublishedDataSet), and the result: the outputs of a Bad result are not
// sent.
//
// ctx ends with the TimeoutHint of the request (at most
// ActionOptions.MaxTimeout), when the runtime or the writer stops; a
// handler must return then, since [PubSub.Close] waits for it (and so a
// handler must not call Close itself). [ActionInvocationFrom]
// tells which request it serves. A panic is recovered and answered with
// Bad_InternalError, and so is a handler that ends its goroutine
// (runtime.Goexit, Counters.CallbackExits): its exchange ends as that of a
// handler that returned.
type ActionHandler func(ctx context.Context, inputs []*ua.Variant) ([]*ua.Variant, ua.StatusCode)

// ActionMethodCaller calls the Method of a PublishedActionMethod target
// (Part 14 §6.2.3.10.4 in 1.05): methodID of objectID with the inputs of
// the request. It is called like an [ActionHandler]. A server's runtime
// (server.WithPubSub) calls the Methods of its address space.
type ActionMethodCaller func(ctx context.Context, objectID, methodID *ua.NodeID, inputs []*ua.Variant) ([]*ua.Variant, ua.StatusCode)

// WithActionMethodCaller sets how the targets of PublishedActionMethods
// call their Methods. A handler registered for a target with
// [WithActionHandler] takes precedence; a target with neither is answered
// with Bad_NotImplemented.
func WithActionMethodCaller(c ActionMethodCaller) Option {
	return func(o *options) { o.methodCaller = c }
}

// actionKey identifies the handler of an Action target.
type actionKey struct {
	dataSet string
	target  uint16
}

// ActionInvocation describes the request an [ActionHandler] serves.
type ActionInvocation struct {
	// Writer is the id of the Action DataSetWriter, DataSetWriterID its
	// DataSetWriterId, DataSet the name of its PublishedDataSet.
	Writer          ComponentID
	DataSetWriterID uint16
	DataSet         string
	ActionTargetID  uint16
	// RequestorID is the PublisherId of the Requestor, if the request
	// carried it.
	RequestorID *message.PublisherID
	RequestID   uint16
}

type invocationKey struct{}

// ActionInvocationFrom returns the request an [ActionHandler] serves from its
// context.
func ActionInvocationFrom(ctx context.Context) (ActionInvocation, bool) {
	inv, ok := ctx.Value(invocationKey{}).(ActionInvocation)
	return inv, ok
}

// ActionOptions bound the PubSub Actions of a runtime. Zero fields select
// the defaults.
type ActionOptions struct {
	// MaxConcurrent bounds the exchanges a connection keeps as Responder:
	// running and completed requests not yet acknowledged (default 64).
	MaxConcurrent int
	// Rate and Burst bound the new requests a connection accepts as
	// Responder, all writers and Requestors together (default 50 per
	// second, bursts of 50).
	Rate  float64
	Burst int
	// MaxTimeout caps the TimeoutHint of a request, and is the timeout of
	// a request without one (default 60 seconds).
	MaxTimeout time.Duration
	// DefaultTimeout is the timeout of [PubSub.CallAction] when neither
	// the ActionTarget nor the context sets one (default 10 seconds).
	DefaultTimeout time.Duration
}

// Defaults of ActionOptions and fixed limits.
const (
	defaultActionMaxConcurrent  = 64
	defaultActionRate           = 50
	defaultActionBurst          = 50
	defaultActionMaxTimeout     = time.Minute
	defaultActionDefaultTimeout = 10 * time.Second
	// actionDuplicateGuard is the least time between two answers to
	// repeated requests of an exchange.
	actionDuplicateGuard = 100 * time.Millisecond
	// actionLinger is how long a Responder remembers an ended exchange
	// (expired or acknowledged) for the late copies of its requests, and
	// maxActionTombstones how many it remembers per connection.
	actionLinger        = 5 * time.Second
	maxActionTombstones = 256
	// maxActionSenders bounds the transports a connection keeps open to
	// datagram ResponseAddresses and RequestAddresses.
	maxActionSenders = 8
	// actionSendTimeout bounds the sending of a response, which a broker
	// transport may hold until the broker acknowledges it.
	actionSendTimeout = 10 * time.Second
	// actionReplyBuffer is the number of responses a call buffers.
	actionReplyBuffer = 16
	// correlationLength is the length of the random CorrelationData of
	// the requests of CallAction.
	correlationLength = 16
)

func (o ActionOptions) normalized() ActionOptions {
	if o.MaxConcurrent <= 0 {
		o.MaxConcurrent = defaultActionMaxConcurrent
	}
	if o.Rate <= 0 {
		o.Rate = defaultActionRate
	}
	if o.Burst <= 0 {
		o.Burst = defaultActionBurst
	}
	if o.MaxTimeout <= 0 {
		o.MaxTimeout = defaultActionMaxTimeout
	}
	if o.DefaultTimeout <= 0 {
		o.DefaultTimeout = defaultActionDefaultTimeout
	}
	return o
}

// WithActionOptions sets the limits of the PubSub Actions.
func WithActionOptions(o ActionOptions) Option {
	return func(opts *options) { opts.actions = o }
}

// WithActionResponseTopics sets the topics of a message broker a Responder answers
// Action requests at besides the action-response topic of the request queue (Part
// 14 §7.3.4.7.10), which is always one: MQTT topic filters (+ and #, so "#" is
// any topic) or, on AMQP, addresses. A request with another ResponseAddress is
// ignored and counted as rejected, before its Action runs. Without the option, and
// without filters, the action-response topic is the only one. The topics the runtime
// itself publishes and takes requests at, and those that begin with $, are never
// one.
//
// This is a policy of the library, not of Part 14, whose Requestor may name any
// ResponseAddress (Table 204): a Responder publishes with its own rights at the
// broker, so it answers elsewhere only where it was configured to.
func WithActionResponseTopics(filters ...string) Option {
	return func(o *options) { o.responseTopics = append([]string{}, filters...) }
}

// WithActionHandler registers the handler of the Action target
// actionTargetID of the PublishedAction dataSetName (Responder). A target
// without handler is answered with Bad_NotImplemented.
func WithActionHandler(dataSetName string, actionTargetID uint16, h ActionHandler) Option {
	return func(o *options) {
		if o.actionHandlers == nil {
			o.actionHandlers = map[actionKey]ActionHandler{}
		}
		if h == nil {
			delete(o.actionHandlers, actionKey{dataSetName, actionTargetID})
			return
		}
		o.actionHandlers[actionKey{dataSetName, actionTargetID}] = h
	}
}

// SetActionHandler registers (or, with nil, removes) the handler of an
// Action target at run time, like [WithActionHandler]. Running requests keep
// the handler they started with.
func (p *PubSub) SetActionHandler(dataSetName string, actionTargetID uint16, h ActionHandler) {
	p.lock()
	defer p.unlock()
	WithActionHandler(dataSetName, actionTargetID, h)(&p.opts)
}

// actionHandler returns the handler of an Action target: the registered
// one or, for a PublishedActionMethod, the call of its Method. The caller
// holds the lock.
func (p *PubSub) actionHandler(d *publishedDataSet, target uint16) ActionHandler {
	if h := p.opts.actionHandlers[actionKey{d.name, target}]; h != nil {
		return h
	}
	m, call := d.methods[target], p.opts.methodCaller
	if m == nil || call == nil {
		return nil
	}
	return func(ctx context.Context, inputs []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		return call(ctx, m.ObjectID, m.MethodID, inputs)
	}
}

// isAction reports whether a writer is an Action writer: its
// PublishedDataSet is a PublishedAction.
func (w *dataSetWriter) isAction() bool { return w.pds != nil && w.pds.action != nil }

// completeActionMetaData completes the request DataSetMetaData of a
// PublishedAction like completeMetaData does the others: name, field names
// ("Field0", ...), DataTypes and the version, by default the version of
// the response (Part 14 Table 177: they are equal).
func completeActionMetaData(md *ua.DataSetMetaDataType, name string, version *ua.ConfigurationVersionDataType) *ua.DataSetMetaDataType {
	if md == nil {
		md = &ua.DataSetMetaDataType{}
	}
	if md.Name == "" {
		md.Name = name
	}
	if md.Description == nil {
		md.Description = &ua.LocalizedText{}
	}
	if md.DataSetClassID == nil {
		md.DataSetClassID = &ua.GUID{}
	}
	if md.ConfigurationVersion == nil || (md.ConfigurationVersion.MajorVersion == 0 && md.ConfigurationVersion.MinorVersion == 0) {
		if version != nil {
			v := *version
			md.ConfigurationVersion = &v
		} else {
			v := versionTime(time.Now())
			md.ConfigurationVersion = &ua.ConfigurationVersionDataType{MajorVersion: v, MinorVersion: v}
		}
	}
	for i, f := range md.Fields {
		if f.Name == "" {
			f.Name = fieldName(i)
		}
		if f.Description == nil {
			f.Description = &ua.LocalizedText{}
		}
		if f.DataType == nil {
			f.DataType = ua.NewNumericNodeID(0, 24)
		}
	}
	return md
}

func fieldName(i int) string { return fmt.Sprintf("Field%d", i) }

// ActionRequestTopic returns the default MQTT topic of the requests for the
// Action writers of a writer group of a Responder (Part 14 §7.3.4.7.9 in
// 1.05): <prefix>/<encoding>/action-request/<responder>/<writerGroup>. It is
// the QueueName of the writer group and the RequestAddress of the
// [ActionTarget].
func ActionRequestTopic(prefix string, mapping MessageMapping, responder, writerGroup string) string {
	return actionTopic(prefix, mapping, "action-request", responder, writerGroup)
}

// ActionResponseTopic returns the default MQTT topic of the responses of a
// Responder (Part 14 §7.3.4.7.10 in 1.05):
// <prefix>/<encoding>/action-response/<responder>/<writerGroup>.
func ActionResponseTopic(prefix string, mapping MessageMapping, responder, writerGroup string) string {
	return actionTopic(prefix, mapping, "action-response", responder, writerGroup)
}

func actionTopic(prefix string, mapping MessageMapping, level, responder, writerGroup string) string {
	enc := "uadp"
	if mapping == MappingJSON {
		enc = "json"
	}
	return prefix + "/" + enc + "/" + level + "/" + responder + "/" + writerGroup
}

// defaultResponseTopic returns the action-response topic that corresponds
// to an action-request topic, empty if topic has no action-request level.
func defaultResponseTopic(topic string) string {
	const req, resp = "/action-request/", "/action-response/"
	if i := strings.LastIndex(topic, req); i >= 0 {
		return topic[:i] + resp + topic[i+len(req):]
	}
	return ""
}

// ActionTarget addresses an Action target of a Responder for
// [PubSub.CallAction].
type ActionTarget struct {
	// Connection is the name of the connection of this runtime the
	// request is sent on. Its PublisherId, the default one if it has none
	// ([PubSub.DefaultPublisherID]), is the RequestorId.
	// Its transport profile selects the message mapping.
	Connection string
	// PublisherID (a byte, uint16, uint32, uint64, string or a
	// message.PublisherID), DataSetWriterID and ActionTargetID address the
	// Action target of the Responder.
	PublisherID     any
	DataSetWriterID uint16
	ActionTargetID  uint16
	// RequestAddress is where the request is sent: the QueueName of the
	// Responder's writer group on a broker (required, see
	// [ActionRequestTopic]); on a datagram transport an address such as
	// opc.udp://host:port, empty for the address of the connection.
	RequestAddress string
	// ResponseAddress is where the Responder sends its responses. Empty
	// selects on a broker the action-response topic corresponding to the
	// RequestAddress, on a datagram transport the address of the
	// connection (sent along when RequestAddress is another one), and for
	// the 'localhost' of UDP unicast (Part 14 §7.3.2.3) the IP address the
	// request is sent from with the port of the connection. The
	// connection subscribes to it for the call.
	ResponseAddress string
	// SecurityMode and SecurityGroupID secure the UADP messages of the
	// call; the Responder answers with the security of its writer group.
	SecurityMode    ua.MessageSecurityMode
	SecurityGroupID string
	// RequestMetaData names the input fields for the JSON mapping and
	// ResponseMetaData describes the outputs (field order of JSON
	// messages, RawData fields). Without them inputs are named "Field0",
	// "Field1", ... (the default names of the Responder's DataSetMetaData)
	// and outputs are taken in the order received.
	RequestMetaData  *ua.DataSetMetaDataType
	ResponseMetaData *ua.DataSetMetaDataType
	// Timeout is the TimeoutHint of the request and how long CallAction
	// waits for the Done response. Zero uses the deadline of the context
	// or ActionOptions.DefaultTimeout.
	Timeout time.Duration
	// MetaDataAddress is, on a broker, where the Responder announces the
	// ActionMetaData of the writer for [PubSub.DiscoverAction]: the
	// MetaDataQueueName of the writer (see [ActionMetaDataTopic]).
	MetaDataAddress string
	// ResendInterval, if positive, is the PublishingInterval of the
	// Responder on a non-reliable (datagram) transport: the request is
	// resent while no response arrives within it, and the Idle
	// acknowledgement until the Responder confirms it (Part 14 Table 83).
	ResendInterval time.Duration
	// MaxNetworkMessageSize bounds the request messages: a larger UADP
	// request is sent as chunks (Part 14 §7.2.4.4.4), a larger JSON request
	// fails. 0 takes the limit of the transport. The Responder chunks its
	// responses after the MaxNetworkMessageSize of its writer group.
	MaxNetworkMessageSize uint32
}

// ActionResult is the Done response to a call.
type ActionResult struct {
	// Status is the result of the Action; Outputs are empty for a Bad
	// Status.
	Status  ua.StatusCode
	Outputs []*ua.Variant
	// RequestID is the RequestId of the request.
	RequestID uint16
}

// ErrActionTimeout is wrapped by the error of a call that got no Done
// response within its timeout. It wraps ua.StatusBadTimeout.
var ErrActionTimeout = fmt.Errorf("pubsub: no response to the Action request: %w", ua.StatusBadTimeout)

// actionState is the state of the PubSub Actions of one run of a
// connection. It is guarded by PubSub.mu.
type actionState struct {
	// Responder: the exchanges and the token bucket of new requests.
	// The exchanges count toward MaxConcurrent: those executing (a
	// handler that is still running included, past its deadline) and
	// those Done but not acknowledged. tombs are the ended exchanges,
	// kept for actionLinger so that late copies of their requests are
	// answered and not executed again.
	exchanges map[exchangeKey]*exchange
	tombs     map[exchangeKey]*exchange
	bucket    tokenBucket
	// responses wait to be sent, by a goroutine while sending is set.
	responses []*actionSend
	sending   bool
	// Requestor: the pending calls and the response topics they listen
	// on ("" for the address of a datagram connection), counted.
	calls  map[callKey]*actionCall
	listen map[string]int
	// senders are open transports to datagram addresses other than the
	// connection's, in the order they were opened.
	senders map[string]transport.Connection
	order   []string
	// waiters are the DiscoverAction and DiscoverConnections calls; reasm
	// reassembles chunked announcements for them.
	waiters map[*discoveryWaiter]struct{}
	reasm   *uadp.Reassembler
}

func (s *actionState) init() {
	if s.exchanges == nil {
		s.exchanges = map[exchangeKey]*exchange{}
		s.tombs = map[exchangeKey]*exchange{}
		s.calls = map[callKey]*actionCall{}
		s.listen = map[string]int{}
		s.senders = map[string]transport.Connection{}
		s.waiters = map[*discoveryWaiter]struct{}{}
	}
}

// stopActions ends the Actions of a stopped connection: running handlers
// are cancelled, calls fail. p.mu is held.
func (p *PubSub) stopActions(c *connection) {
	for _, ex := range c.act.exchanges {
		ex.stop()
	}
	for _, ex := range c.act.tombs {
		ex.stop()
	}
	for _, call := range c.act.calls {
		close(call.gone)
	}
	for _, tc := range c.act.senders {
		p.closeTransportLocked(tc)
	}
	c.act = actionState{}
}

// actionTopics adds the subscriptions of the Actions of a connection to
// want: the request queues of its running Action writer groups with the
// credentials auth, and for its own the response topics of its calls. p.mu is held.
func (p *PubSub) actionTopics(c *connection, auth brokerAuth, want map[string]byte) {
	add := func(topic string, qos byte) {
		if !c.broker {
			topic, qos = "", 0
		}
		if q, ok := want[topic]; !ok || qos > q {
			want[topic] = qos
		}
	}
	for _, g := range c.wgs {
		if g.cancel == nil || g.auth != auth {
			continue
		}
		for _, w := range g.writers {
			if !w.isAction() {
				continue
			}
			if !c.broker {
				add("", 0)
			} else if g.brokerTS != nil && g.brokerTS.QueueName != "" {
				// Part 14 Table 85: AtLeastOnce or better.
				add(g.brokerTS.QueueName, max(qosOf(g.brokerTS.RequestedDeliveryGuarantee, 1), 1))
			}
			break
		}
	}
	if auth != (brokerAuth{}) {
		return
	}
	for topic := range c.act.listen {
		add(topic, 1)
	}
}

// tokenBucket bounds the rate of an event: Burst at once, Rate per second
// in the long run.
type tokenBucket struct {
	tokens float64
	at     time.Time
}

func (b *tokenBucket) allow(now time.Time, rate float64, burst int) bool {
	if b.at.IsZero() || now.Before(b.at) {
		b.tokens = float64(burst)
	} else {
		b.tokens = min(float64(burst), b.tokens+now.Sub(b.at).Seconds()*rate)
	}
	b.at = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// isActionMessage tells a received action message from the others: by its
// MQTT 5.0 message type, the ExtendedFlags2 of UADP, or the MessageType of
// a JSON message.
func isActionMessage(enc encoding, m *transport.Message) bool {
	if mt, ok := m.UserProperty(transport.UAMessageTypeProperty); ok {
		return mt == transport.MessageTypeActionRequest || mt == transport.MessageTypeActionResponse
	}
	if enc == encUADP {
		return uadp.PeekAction(m.Payload)
	}
	b := m.Payload
	if len(b) > 512 {
		b = b[:512]
	}
	if !bytes.Contains(b, []byte(`"ua-action-re`)) {
		return false
	}
	t, err := jsonmsg.MessageType(m.Payload)
	return err == nil && (t == jsonmsg.MessageTypeActionRequest || t == jsonmsg.MessageTypeActionResponse)
}

// actionSnap is what the decoding of an action message needs to know of a
// connection, copied for the decoder callbacks that run outside the lock.
type actionSnap struct {
	writers []actionWriterSnap
	calls   []actionCallSnap
}

type actionWriterSnap struct {
	dswid   uint16
	mode    ua.MessageSecurityMode
	groupID string
	md      *ua.DataSetMetaDataType
}

type actionCallSnap struct {
	pub     message.PublisherID
	dswid   uint16
	mode    ua.MessageSecurityMode
	groupID string
	md      *ua.DataSetMetaDataType
}

// actionWriter returns the running Action writer of an Operational group of
// a connection, with the credentials auth, with a DataSetWriterId: who may use
// another queue may not use that of the group. A group that a change holds back
// has none. p.mu is held.
func actionWriter(c *connection, auth brokerAuth, dswid uint16) *dataSetWriter {
	for _, g := range c.wgs {
		if g.state != ua.PubSubStateOperational || g.held || g.auth != auth {
			continue
		}
		for _, w := range g.writers {
			if w.running && w.isAction() && w.cfg.DataSetWriterID == dswid {
				return w
			}
		}
	}
	return nil
}

// snapshotActions is what there is for messages received with the credentials
// auth: the calls use those of the connection. p.mu is held.
func (p *PubSub) snapshotActions(c *connection, auth brokerAuth) actionSnap {
	var s actionSnap
	if c.hasPub {
		for _, g := range c.wgs {
			if g.state != ua.PubSubStateOperational || g.held || g.auth != auth {
				continue
			}
			for _, w := range g.writers {
				if w.running && w.isAction() {
					s.writers = append(s.writers, actionWriterSnap{dswid: w.cfg.DataSetWriterID, mode: g.mode, groupID: g.cfg.SecurityGroupID, md: w.pds.action.RequestDataSetMetaData})
				}
			}
		}
	}
	if auth != (brokerAuth{}) {
		return s
	}
	for _, call := range c.act.calls {
		s.calls = append(s.calls, actionCallSnap{pub: call.pub, dswid: call.dswid, mode: call.mode, groupID: call.groupID, md: call.md})
	}
	return s
}

// receiveAction handles an ActionRequest or ActionResponse received on a
// connection, or on rc, the transport of its queues with other credentials.
// counted tells whether receive counted the message already.
func (p *PubSub) receiveAction(c *connection, gen uint64, enc encoding, m *transport.Message, rc *addressReceiver, counted bool) {
	auth, reasm := brokerAuth{}, c.reasm
	if rc != nil {
		auth, reasm = rc.auth, rc.reasm
	}
	p.lock()
	if c.gen != gen {
		p.unlock()
		return
	}
	if !counted {
		c.ctr.NetworkMessagesReceived++
		c.ctr.BytesReceived += uint64(len(m.Payload))
	}
	snap := p.snapshotActions(c, auth)
	ownPub, hasPub := c.pubID, c.hasPub
	p.unlock()
	if !hasPub && len(snap.calls) == 0 {
		return
	}
	// The MessageType of a JSON message tells requests from responses
	// before the payload is decoded; a UADP message has it in its
	// (possibly encrypted) ActionHeader.
	var kind message.ActionMessageType
	if enc == encJSON {
		if t, _ := jsonmsg.MessageType(m.Payload); t == jsonmsg.MessageTypeActionRequest {
			kind = message.ActionRequest
		} else {
			kind = message.ActionResponse
		}
	}
	forUs := func(h *message.NetworkMessage, consider func(ua.MessageSecurityMode, string)) {
		var ids []uint16
		for _, dsm := range h.Messages {
			ids = append(ids, dsm.DataSetWriterID)
		}
		match := func(id uint16) bool {
			if len(ids) == 0 {
				return true
			}
			for _, x := range ids {
				if x == 0 || x == id {
					return true
				}
			}
			return false
		}
		if kind != message.ActionResponse && hasPub && samePublisher(h.PublisherID, ownPub, enc) {
			for _, w := range snap.writers {
				if match(w.dswid) {
					consider(w.mode, w.groupID)
				}
			}
		}
		if kind != message.ActionRequest {
			for _, call := range snap.calls {
				if samePublisher(h.PublisherID, call.pub, enc) && match(call.dswid) {
					consider(call.mode, call.groupID)
				}
			}
		}
	}
	// keyGroup, tried and used are as in receiveOn.
	var keyGroup string
	var tried []string
	var used *usedKeys
	// unknown is set for a request to this PublisherId for none of its
	// running Action writers: it is rejected (counted, not answered).
	unknown := false
	// head is the header of the message, for the SecurityObserver.
	var head *message.NetworkMessage
	opts := &decodeOptions{Indexes: c.indexes}
	opts.DecodeOptions = uadp.DecodeOptions{
		RawDataTypes: c.rawTypes,
		Accept: func(h *message.NetworkMessage) bool {
			head = h
			found := false
			forUs(h, func(ua.MessageSecurityMode, string) { found = true })
			unknown = !found && kind != message.ActionResponse && hasPub && samePublisher(h.PublisherID, ownPub, enc)
			return found
		},
		// The least security a writer or call the message may be for
		// requires, verified with the keys of the secured ones in turn;
		// each DataSetMessage is then checked against its own.
		Security: func(h *message.NetworkMessage) (ua.MessageSecurityMode, security.KeySource, error) {
			mode := ua.MessageSecurityModeInvalid
			var ks security.KeySource
			keyGroup, used = "", nil
			forUs(h, func(m ua.MessageSecurityMode, groupID string) {
				if mode == ua.MessageSecurityModeInvalid || m < mode {
					mode = m
				}
				if m > ua.MessageSecurityModeNone && used == nil && !slices.Contains(tried, groupID) {
					if used = p.keysFor(groupID); used != nil {
						ks, keyGroup = used, groupID
					}
				}
			})
			return max(mode, ua.MessageSecurityModeNone), ks, nil
		},
		MetaData: func(pub message.PublisherID, _ uint16, dswid uint16) *ua.DataSetMetaDataType {
			if kind != message.ActionResponse && hasPub && samePublisher(pub, ownPub, enc) {
				for _, w := range snap.writers {
					if w.dswid == dswid {
						return w.md
					}
				}
			}
			if kind != message.ActionRequest {
				for _, call := range snap.calls {
					if call.dswid == dswid && samePublisher(pub, call.pub, enc) {
						return call.md
					}
				}
			}
			return nil
		},
	}
	cd := p.codecs(enc)
	nm, err := cd.Decode(m.Payload, opts)
	for first := err; isSecurityError(err) && used != nil && used.asked; {
		tried = append(tried, keyGroup)
		if nm, err = cd.Decode(m.Payload, opts); isSecurityError(err) {
			err = first
		}
	}
	if err == nil && nm.Action != nil {
		if !p.freshNonce(c, gen, nm, used, 0, time.Now()) {
			return
		}
		p.requestKeys(nm, keyGroup)
	}
	if err == nil && nm.Chunk != nil {
		// A chunk of a request or response (§7.2.4.4.4), verified on its
		// own: the message is handled once its chunks are complete.
		if nm, err = p.reassemble(c, gen, reasm, cd, nm, keyGroup, opts, time.Now()); nm == nil && err == nil {
			return
		}
	}
	if err == nil && nm.Action == nil {
		err = fmt.Errorf("%w: not an action message", uadp.ErrMalformed)
	}
	if err != nil {
		if errors.Is(err, uadp.ErrFiltered) {
			if unknown {
				p.refusedAction(DropUnknownTarget, c, nil, head, nil, "")
				p.lock()
				if c.gen == gen {
					c.ctr.ActionRequestsRejected++
				}
				p.unlock()
			}
			return
		}
		p.dropped(dropReason(err), c, nil, head, 0, keyGroup)
		p.lock()
		if c.gen == gen {
			c.ctr.DecodeErrors++
			c.err = err
		}
		p.unlock()
		p.log.Debug("pubsub: action message decode failed", "connection", c.name, "error", err)
		return
	}
	got := securityOf(nm)
	if nm.Action.Type == message.ActionRequest {
		p.actionRequests(c, gen, enc, nm, m, auth, got, keyGroup)
	} else if auth == (brokerAuth{}) {
		p.actionResponses(c, gen, enc, nm, got, keyGroup)
	}
}

// secured tells whether a message secured with mode by the keys of
// keyGroup satisfies a required security.
func securedFor(want ua.MessageSecurityMode, groupID string, got ua.MessageSecurityMode, keyGroup string) bool {
	if want <= ua.MessageSecurityModeNone {
		return true
	}
	return got >= want && groupID == keyGroup
}

// exchangeKey identifies a request at the Responder (Part 14 §6.2.11.2.2:
// the RequestId is unique within a RequestorId and CorrelationData).
type exchangeKey struct {
	requestor  string
	requestorT message.PublisherIDType
	corr       string
	reqID      uint16
	dswid      uint16
}

// replyTo is where and how a Responder answers a request.
type replyTo struct {
	enc       encoding
	topic     string // broker
	dest      string // datagram: "" for the connection address
	corr      []byte
	requestor *message.PublisherID
}

// exchange is a request a Responder executes or executed.
type exchange struct {
	key      exchangeKey
	w        *dataSetWriter
	target   uint16
	reply    replyTo
	deadline time.Time
	state    ua.ActionState
	status   ua.StatusCode
	outputs  []*ua.Variant
	lastSent time.Time
	cancel   context.CancelFunc
	timer    *time.Timer
	// running tells that the handler has not returned yet.
	running bool
}

func (ex *exchange) stop() {
	if ex.cancel != nil {
		ex.cancel()
	}
	if ex.timer != nil {
		ex.timer.Stop()
	}
}

// actionSend is a response (or a request) ready to be encoded and sent.
type actionSend struct {
	// ctx bounds the sending: the call of a request, the run of the
	// runtime for a response (see sendAction).
	ctx context.Context
	c   *connection
	gen uint64
	nm  *message.NetworkMessage
	enc encoding
	// mode, groupID and g (for the nonces) secure a UADP message.
	mode    ua.MessageSecurityMode
	groupID string
	g       *writerGroup
	w       *dataSetWriter
	md      *ua.DataSetMetaDataType
	topic   string
	qos     byte
	dest    string
	msgType string
	// maxSize is the largest NetworkMessage: a larger UADP message is sent
	// as chunks (Part 14 §7.2.4.4.4), a larger JSON message not at all. 0
	// takes the limit of the transport.
	maxSize int
}

// actionRequests handles a received ActionRequest NetworkMessage.
func (p *PubSub) actionRequests(c *connection, gen uint64, enc encoding, nm *message.NetworkMessage, m *transport.Message, auth brokerAuth, got ua.MessageSecurityMode, keyGroup string) {
	now := time.Now()
	p.lock()
	defer p.unlock()
	if c.gen != gen || !c.hasPub || !samePublisher(nm.PublisherID, c.pubID, enc) {
		return
	}
	c.act.init()
	var requestor string
	var requestorT message.PublisherIDType
	if r := nm.Action.RequestorID; r != nil {
		requestor, requestorT = publisherKey(*r)
	}
	for _, dsm := range nm.Messages {
		if !dsm.Valid {
			continue
		}
		w := actionWriter(c, auth, dsm.DataSetWriterID)
		if w == nil || !securedFor(w.group.mode, w.group.cfg.SecurityGroupID, got, keyGroup) || !hasActionTarget(w.pds.action, dsm.ActionTargetID) {
			c.ctr.ActionRequestsRejected++
			switch {
			case w == nil:
				p.refusedAction(DropUnknownTarget, c, nil, nm, dsm, keyGroup)
			case !securedFor(w.group.mode, w.group.cfg.SecurityGroupID, got, keyGroup):
				p.refusedAction(DropSecurityMode, c, w, nm, dsm, keyGroup)
				p.count(&w.group.base, CounterDecryptionErrors, 1)
			default:
				p.refusedAction(DropUnknownTarget, c, w, nm, dsm, keyGroup)
			}
			continue
		}
		w.ctr.ActionRequestsReceived++
		key := exchangeKey{requestor: requestor, requestorT: requestorT, corr: string(nm.Action.CorrelationData), reqID: dsm.RequestID, dswid: dsm.DataSetWriterID}
		if s := p.actionRequestLocked(c, gen, enc, w, key, nm, dsm, m, now); s != nil {
			p.queueResponse(c, gen, s)
		}
	}
}

// maxActionResponses bounds the responses of a connection that wait to be sent: a
// response above it is dropped, and its request is answered when it is repeated. It
// is a limit of this library.
const maxActionResponses = 256

// queueResponse has a goroutine of the connection send s: the broker acknowledges
// it, and the goroutine that receives a request may be the one that reads the
// acknowledgement. p.mu is held.
func (p *PubSub) queueResponse(c *connection, gen uint64, s *actionSend) {
	if len(c.act.responses) >= maxActionResponses {
		p.actionSendFailed(s, errActionResponses)
		return
	}
	c.act.responses = append(c.act.responses, s)
	if c.act.sending {
		return
	}
	c.act.sending = true
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		returned := false
		defer p.guardConnection(&returned, c, gen)
		p.sendResponses(c, gen)
		returned = true
	}()
}

// sendResponses sends the queued Action responses of a connection (run gen)
// until there are none.
func (p *PubSub) sendResponses(c *connection, gen uint64) {
	for {
		p.lock()
		if c.gen != gen {
			p.unlock()
			return
		}
		if len(c.act.responses) == 0 {
			c.act.sending = false
			p.unlock()
			return
		}
		s := c.act.responses[0]
		c.act.responses[0] = nil
		c.act.responses = c.act.responses[1:]
		p.unlock()
		_ = p.sendAction(s)
	}
}

// errActionResponses is the error of a response that is not sent.
var errActionResponses = fmt.Errorf("pubsub: more than %d Action responses wait to be sent", maxActionResponses)

// actionSendFailed counts an action message that was not sent. p.mu is held.
func (p *PubSub) actionSendFailed(s *actionSend, err error) {
	p.log.Debug("pubsub: action message not sent", "connection", s.c.name, "type", s.msgType, "error", err)
	if s.msgType != transport.MessageTypeActionResponse {
		s.c.ctr.SendErrors++
		return
	}
	s.g.ctr.SendErrors++
	s.g.err = err
	p.count(&s.g.base, CounterFailedTransmissions, 1)
}

func hasActionTarget(a *ua.PublishedActionDataType, id uint16) bool {
	for _, t := range a.ActionTargets {
		if t != nil && t.ActionTargetID == id {
			return true
		}
	}
	return false
}

// actionRequestLocked handles one ActionRequest DataSetMessage (Part 14
// Table 84) and returns the response to send now, if any. p.mu is held.
func (p *PubSub) actionRequestLocked(c *connection, gen uint64, enc encoding, w *dataSetWriter, key exchangeKey, nm *message.NetworkMessage, dsm *message.DataSetMessage, m *transport.Message, now time.Time) *actionSend {
	o := &p.opts.actions
	ex := c.act.exchanges[key]
	if ex == nil {
		ex = c.act.tombs[key]
	}
	switch dsm.ActionState {
	case ua.ActionStateExecuting:
		if ex != nil {
			// A repeated request: answered with the current state, not
			// executed again.
			if now.Sub(ex.lastSent) < actionDuplicateGuard {
				return nil
			}
			return p.responseLocked(c, gen, ex, now)
		}
		if !c.act.bucket.allow(now, o.Rate, o.Burst) {
			c.ctr.ActionRequestsRejected++
			p.refusedAction(DropRate, c, w, nm, dsm, "")
			return nil
		}
		reply, ok := p.replyAddress(c, enc, nm, m)
		if !ok {
			c.ctr.ActionRequestsRejected++
			p.refusedAction(DropNoReply, c, w, nm, dsm, "")
			return nil
		}
		timeout := duration(nm.Action.TimeoutHint)
		if timeout <= 0 || timeout > o.MaxTimeout {
			timeout = o.MaxTimeout
		}
		ex = &exchange{key: key, w: w, target: dsm.ActionTargetID, reply: reply, deadline: now.Add(timeout), state: ua.ActionStateExecuting}
		if len(c.act.exchanges) >= o.MaxConcurrent {
			// Answered at once and not kept.
			c.ctr.ActionRequestsRejected++
			p.refusedAction(DropConcurrency, c, w, nm, dsm, "")
			ex.finish(ua.StatusBadTooManyOperations, nil, nil)
			return p.responseLocked(c, gen, ex, now)
		}
		c.act.exchanges[key] = ex
		inputs, st := actionInputs(w.pds.action.RequestDataSetMetaData, dsm)
		h := p.actionHandler(w.pds, dsm.ActionTargetID)
		switch {
		case !isGood(st):
			p.admittedAction(c, w, nm, dsm, "", st)
			ex.finish(st, nil, nil)
		case h == nil:
			p.admittedAction(c, w, nm, dsm, "", ua.StatusBadNotImplemented)
			ex.finish(ua.StatusBadNotImplemented, nil, nil)
		default:
			p.admittedAction(c, w, nm, dsm, "", ua.StatusOK)
			p.startAction(c, gen, ex, h, inputs, nm.Action.RequestorID)
		}
		p.armExchange(c, gen, ex, now)
		if ex.state == ua.ActionStateDone {
			return p.responseLocked(c, gen, ex, now)
		}
		return nil
	case ua.ActionStateIdle:
		// The acknowledgement of a Done response: confirmed with Idle,
		// and again for a repeated acknowledgement.
		if ex != nil {
			switch ex.state {
			case ua.ActionStateDone:
				ex.state, ex.status, ex.outputs = ua.ActionStateIdle, ua.StatusGood, nil
				p.buryExchange(c, gen, ex)
			case ua.ActionStateIdle:
				if now.Sub(ex.lastSent) < actionDuplicateGuard {
					return nil
				}
			default:
				return nil
			}
			return p.responseLocked(c, gen, ex, now)
		}
		if !c.act.bucket.allow(now, o.Rate, o.Burst) {
			return nil
		}
		reply, ok := p.replyAddress(c, enc, nm, m)
		if !ok {
			return nil
		}
		ex = &exchange{key: key, w: w, target: dsm.ActionTargetID, reply: reply, state: ua.ActionStateIdle}
		return p.responseLocked(c, gen, ex, now)
	default:
		// Done is no state of a request.
		return nil
	}
}

// finish completes an exchange with the result of the Action. The outputs
// of a Bad result are dropped, as are outputs that do not match the
// response DataSetMetaData md.
func (ex *exchange) finish(st ua.StatusCode, outputs []*ua.Variant, md *ua.DataSetMetaDataType) {
	ex.state, ex.status, ex.outputs = ua.ActionStateDone, st, nil
	if isBad(st) {
		return
	}
	if md != nil && len(md.Fields) > 0 && len(outputs) != len(md.Fields) {
		ex.status = ua.StatusBadInternalError
		return
	}
	ex.outputs = outputs
}

// actionInputs returns the inputs of a request in the order of the request
// DataSetMetaData, and Bad_ArgumentsMissing, Bad_TooManyArguments or
// Bad_TypeMismatch if they do not match it. Without fields in the metadata
// the inputs are taken as they are.
func actionInputs(md *ua.DataSetMetaDataType, dsm *message.DataSetMessage) ([]*ua.Variant, ua.StatusCode) {
	if md == nil || len(md.Fields) == 0 {
		in := make([]*ua.Variant, len(dsm.Fields))
		for i, f := range dsm.Fields {
			if f.Value != nil {
				in[i] = f.Value.Value
			}
		}
		return in, ua.StatusGood
	}
	n := len(md.Fields)
	if len(dsm.Fields) > n {
		return nil, ua.StatusBadTooManyArguments
	}
	in := make([]*ua.Variant, n)
	for _, f := range dsm.Fields {
		if int(f.Index) >= n {
			return nil, ua.StatusBadTooManyArguments
		}
		if f.Value != nil {
			in[f.Index] = f.Value.Value
		}
	}
	for i, fm := range md.Fields {
		v := in[i]
		if v == nil {
			return nil, ua.StatusBadArgumentsMissing
		}
		bt := ua.TypeID(fm.BuiltInType)
		if bt != 0 && bt != ua.TypeIDVariant && v.Value() != nil && v.Type() != bt {
			return nil, ua.StatusBadTypeMismatch
		}
	}
	return in, ua.StatusGood
}

// replyAddress returns where to answer a request: the ResponseAddress or
// the default of the transport (§7.3.4.7.10: the action-response topic of
// the action-request topic; §7.3.2.3: the sender). A datagram ResponseAddress must be the host
// the request came from or a multicast group, so that requests cannot direct
// responses at third parties, that of a broker a topic for responses
// ([WithActionResponseTopics]). p.mu is held.
func (p *PubSub) replyAddress(c *connection, enc encoding, nm *message.NetworkMessage, m *transport.Message) (replyTo, bool) {
	r := replyTo{enc: enc, corr: nm.Action.CorrelationData, requestor: nm.Action.RequestorID}
	addr := nm.Action.ResponseAddress
	if c.broker {
		def := defaultResponseTopic(m.Topic)
		r.topic = cmp.Or(addr, def)
		if r.topic == "" || strings.ContainsAny(r.topic, "+#") {
			p.log.Debug("pubsub: no address for the response to an Action request", "connection", c.name, "topic", m.Topic)
			return r, false
		}
		if strings.HasPrefix(r.topic, "$") || p.usesTopic(c, r.topic) || r.topic != def && !p.responseTopic(r.topic) {
			p.log.Debug("pubsub: Action ResponseAddress refused", "connection", c.name, "address", r.topic, "topic", m.Topic)
			return r, false
		}
		return r, true
	}
	if addr == "" {
		r.dest = senderAddress(c, m.Source)
		return r, true
	}
	// The 'localhost' of UDP unicast (§7.3.2.3) is not an address of the
	// Responder: in a ResponseAddress it is the host of the Requestor.
	if addr == c.url && !unicastLocalhost(c.url) {
		return r, true
	}
	if !replyAllowed(addr, m.Source) {
		p.log.Debug("pubsub: Action ResponseAddress refused", "connection", c.name, "address", addr, "source", m.Source)
		return r, false
	}
	r.dest = addr
	return r, true
}

// responseTopic tells whether the configuration of the runtime has topic for
// responses ([WithActionResponseTopics]).
func (p *PubSub) responseTopic(topic string) bool {
	return slices.ContainsFunc(p.opts.responseTopics, func(filter string) bool { return topicMatch(filter, topic) })
}

// usesTopic tells whether the runtime publishes its messages or takes Action
// requests at topic of the broker of c. p.mu is held.
func (p *PubSub) usesTopic(c *connection, topic string) bool {
	for _, x := range p.conns {
		if !x.broker || x.url != c.url {
			continue
		}
		for _, g := range x.wgs {
			if g.brokerTS != nil && (topic == g.brokerTS.QueueName || topic == responderTopic(g.brokerTS.QueueName)) {
				return true
			}
			for _, w := range g.writers {
				if w.brokerTS != nil && (topic == w.brokerTS.QueueName || topic == w.brokerTS.MetaDataQueueName) {
					return true
				}
			}
		}
	}
	return false
}

// senderAddress is where the responses to a request without ResponseAddress go
// on UDP unicast: "If the ResponseAddress is not provided, the sender IP address
// and port of the ActionRequest is used" (§7.3.2.3). It is empty, the address of
// the connection, for the others. p.mu is held.
func senderAddress(c *connection, src net.Addr) string {
	ua, ok := src.(*net.UDPAddr)
	if scheme, _ := transport.Scheme(c.url); scheme != udp.Scheme || !ok || !unicast(c) {
		return ""
	}
	return udp.Scheme + "://" + ua.String()
}

// replyAllowed tells whether a datagram response may go to addr for a
// request from src: an opc.udp address of the source host or a multicast
// group. Without a known source (transports that do not report it) any
// address of the scheme of the request is allowed.
//
// "The hostname of the ResponseAddress can be an IP address or a registered
// name" (§7.3.2.3). Names are refused, which is stricter: to compare one with the
// source it would have to be resolved, so that anyone who can send a request,
// before any handler has accepted it, has this host look up names of its choice,
// and what the name resolves to when the response is sent can be another host
// than the one compared.
func replyAllowed(addr string, src net.Addr) bool {
	scheme, err := transport.Scheme(addr)
	if err != nil {
		return false
	}
	if scheme != "opc.udp" {
		return src == nil
	}
	if src == nil || udp.Multicast(addr) {
		return true
	}
	host, _, err := udp.ParseURL(addr)
	if err != nil {
		return false
	}
	ua, ok := src.(*net.UDPAddr)
	if !ok {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return ua.IP.IsLoopback()
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	sa, ok := netip.AddrFromSlice(ua.IP)
	return ok && sa.Unmap() == a.Unmap()
}

// startAction runs the handler of an exchange. p.mu is held.
func (p *PubSub) startAction(c *connection, gen uint64, ex *exchange, h ActionHandler, inputs []*ua.Variant, requestor *message.PublisherID) {
	w := ex.w
	inv := ActionInvocation{Writer: w.id, DataSetWriterID: w.cfg.DataSetWriterID, DataSet: w.pds.name, ActionTargetID: ex.target, RequestorID: requestor, RequestID: ex.key.reqID}
	ctx, cancel := context.WithDeadline(p.ctx, ex.deadline)
	ctx = context.WithValue(ctx, invocationKey{}, inv)
	ex.cancel = cancel
	ex.running = true
	md := w.pds.md
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		defer cancel()
		var outputs []*ua.Variant
		st := ua.StatusBadInternalError
		returned := false
		defer func() {
			if !returned {
				// The handler ended its goroutine (runtime.Goexit):
				// answered like a panic, and the exchange ends.
				p.actionDone(c, gen, ex, md, nil, ua.StatusBadInternalError)
			}
		}()
		if p.protect("ActionHandler", func() { outputs, st = h(ctx, inputs) }) {
			outputs, st = nil, ua.StatusBadInternalError
		}
		returned = true
		p.actionDone(c, gen, ex, md, outputs, st)
	}()
}

// actionDone ends the execution of an exchange with the result of its
// handler and sends the response.
func (p *PubSub) actionDone(c *connection, gen uint64, ex *exchange, md *ua.DataSetMetaDataType, outputs []*ua.Variant, st ua.StatusCode) {
	w := ex.w
	p.lock()
	if c.gen != gen || c.act.exchanges[ex.key] != ex {
		p.unlock()
		return
	}
	ex.running = false
	if ex.state == ua.ActionStateDone {
		// Expired while the handler ran: answered with
		// Bad_Timeout, it ends now.
		p.buryExchange(c, gen, ex)
		p.unlock()
		return
	}
	ex.finish(st, outputs, md)
	if ex.status != st {
		p.log.Warn("pubsub: Action handler returned outputs that do not match the response DataSetMetaData",
			"data_set", w.pds.name, "target", ex.target, "outputs", len(outputs))
	}
	s := p.responseLocked(c, gen, ex, time.Now())
	p.unlock()
	_ = p.sendAction(s)
}

// armExchange schedules the next event of an exchange: its expiry at the
// end of the TimeoutHint and, for a group with a PublishingInterval (a
// datagram transport), the repetition of its state. p.mu is held.
func (p *PubSub) armExchange(c *connection, gen uint64, ex *exchange, now time.Time) {
	d := ex.deadline.Sub(now)
	if iv := ex.w.group.interval; iv > 0 && iv < d {
		d = iv
	}
	ex.timer = time.AfterFunc(max(d, 0), func() { p.exchangeTimer(c, gen, ex) })
}

func (p *PubSub) exchangeTimer(c *connection, gen uint64, ex *exchange) {
	p.lock()
	if c.gen != gen || c.act.exchanges[ex.key] != ex {
		p.unlock()
		return
	}
	now := time.Now()
	if !now.Before(ex.deadline) {
		if !ex.running {
			p.buryExchange(c, gen, ex)
			p.unlock()
			return
		}
		// The handler outlives the TimeoutHint: it is cancelled, the
		// request is Done with Bad_Timeout, and the exchange stays (and
		// counts toward MaxConcurrent) until the handler returns.
		ex.cancel()
		var s *actionSend
		if ex.state == ua.ActionStateExecuting {
			ex.finish(ua.StatusBadTimeout, nil, nil)
			s = p.responseLocked(c, gen, ex, now)
		}
		p.unlock()
		if s != nil {
			_ = p.sendAction(s)
		}
		return
	}
	var s *actionSend
	if ex.w.group.interval > 0 {
		s = p.responseLocked(c, gen, ex, now)
	}
	p.armExchange(c, gen, ex, now)
	p.unlock()
	if s != nil {
		_ = p.sendAction(s)
	}
}

// buryExchange ends an exchange: it moves to the tombstones of its
// connection for actionLinger. p.mu is held.
func (p *PubSub) buryExchange(c *connection, gen uint64, ex *exchange) {
	delete(c.act.exchanges, ex.key)
	ex.stop()
	if len(c.act.tombs) >= maxActionTombstones {
		var oldest *exchange
		for _, t := range c.act.tombs {
			if oldest == nil || t.deadline.Before(oldest.deadline) {
				oldest = t
			}
		}
		delete(c.act.tombs, oldest.key)
		oldest.stop()
	}
	// The deadline of a tombstone is when it is forgotten.
	ex.deadline = time.Now().Add(actionLinger)
	c.act.tombs[ex.key] = ex
	ex.timer = time.AfterFunc(actionLinger, func() {
		p.lock()
		defer p.unlock()
		if c.gen == gen && c.act.tombs[ex.key] == ex {
			delete(c.act.tombs, ex.key)
		}
	})
}

// responseLocked builds the response of an exchange in its current state:
// Executing (Status Good, no fields), Done (the result) or Idle (the
// confirmation of the acknowledgement). p.mu is held.
func (p *PubSub) responseLocked(c *connection, gen uint64, ex *exchange, now time.Time) *actionSend {
	w := ex.w
	g := w.group
	md := w.pds.md
	ex.lastSent = now
	dsm := &message.DataSetMessage{
		DataSetWriterID: w.cfg.DataSetWriterID,
		Type:            message.DataSetMessageActionResponse,
		Valid:           true,
		// Part 14 Table 85: the Status is always included.
		UADPMask: w.uadpMask&(ua.UADPDataSetMessageContentMaskTimestamp|ua.UADPDataSetMessageContentMaskMajorVersion|
			ua.UADPDataSetMessageContentMaskMinorVersion) | ua.UADPDataSetMessageContentMaskStatus,
		JSONMask: w.jsonMask & (ua.JSONDataSetMessageContentMaskDataSetWriterName | ua.JSONDataSetMessageContentMaskWriterGroupName |
			ua.JSONDataSetMessageContentMaskMetaDataVersion | ua.JSONDataSetMessageContentMaskMinorVersion |
			ua.JSONDataSetMessageContentMaskTimestamp | ua.JSONDataSetMessageContentMaskMessageType),
		Timestamp:         now,
		Status:            ua.StatusGood,
		DataSetWriterName: w.name,
		WriterGroupName:   g.name,
		ActionTargetID:    ex.target,
		RequestID:         ex.key.reqID,
		ActionState:       ex.state,
	}
	if md != nil && md.ConfigurationVersion != nil {
		dsm.MetaDataVersion = *md.ConfigurationVersion
	}
	if w.cfg.DataSetFieldContentMask&ua.DataSetFieldContentMaskRawData != 0 {
		dsm.FieldEncoding = message.FieldEncodingRawData
		dsm.FieldContentMask = ua.DataSetFieldContentMaskRawData
	}
	if ex.state == ua.ActionStateDone {
		dsm.Status = ex.status
		dsm.Fields = namedFields(ex.outputs, md)
	}
	nm := &message.NetworkMessage{
		Type:        message.NetworkMessageDataSet,
		PublisherID: c.pubID,
		Timestamp:   now,
		Messages:    []*message.DataSetMessage{dsm},
		Action:      &message.ActionHeader{Type: message.ActionResponse, CorrelationData: ex.reply.corr, RequestorID: ex.reply.requestor},
	}
	if ex.reply.enc == encUADP {
		nm.UADPMask = ua.UADPNetworkMessageContentMaskPublisherID | ua.UADPNetworkMessageContentMaskPayloadHeader |
			ua.UADPNetworkMessageContentMaskGroupHeader | ua.UADPNetworkMessageContentMaskWriterGroupID
		nm.GroupHeader.WriterGroupID = g.cfg.WriterGroupID
	} else {
		nm.MessageID = uuid.NewString()
	}
	s := &actionSend{ctx: p.ctx, c: c, gen: gen, nm: nm, enc: ex.reply.enc, mode: g.mode, groupID: g.cfg.SecurityGroupID, g: g, w: w, md: md,
		topic: ex.reply.topic, dest: ex.reply.dest, msgType: transport.MessageTypeActionResponse, qos: 1, maxSize: int(g.cfg.MaxNetworkMessageSize)}
	if g.brokerTS != nil {
		s.qos = max(qosOf(g.brokerTS.RequestedDeliveryGuarantee, 1), 1)
	}
	return s
}

// namedFields returns the fields of values, named after md (or "Field0",
// ...).
func namedFields(values []*ua.Variant, md *ua.DataSetMetaDataType) []*message.Field {
	var out []*message.Field
	for i, v := range values {
		if v == nil {
			v = ua.MustVariant(nil)
		}
		f := &message.Field{Index: uint16(i), Name: fieldName(i), Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: v}}
		if md != nil && i < len(md.Fields) && md.Fields[i] != nil && md.Fields[i].Name != "" {
			f.Name = md.Fields[i].Name
		}
		out = append(out, f)
	}
	return out
}

// actionTransport returns the transport to send an action message on: that of
// the queues with the credentials auth, the connection's without, or one to
// another datagram address. p.mu is not held.
func (p *PubSub) actionTransport(ctx context.Context, c *connection, gen uint64, auth brokerAuth, dest string) (transport.Connection, error) {
	var tc transport.Connection
	var cc *ua.PubSubConnectionDataType
	var iface string
	var err error
	p.withLock(func() {
		tc = c.linkTC(auth)
		if c.gen != gen || tc == nil {
			tc, err = nil, fmt.Errorf("pubsub: connection %q is not open: %w", c.name, ua.StatusBadNotConnected)
			return
		}
		if dest == "" {
			return
		}
		c.act.init()
		if x := c.act.senders[dest]; x != nil {
			tc = x
			return
		}
		tc, cc, iface = nil, c.hookConfig(), c.iface
	})
	if tc != nil || err != nil {
		return tc, err
	}
	// The hooks of the configuration are application code: without p.mu.
	cfg, err := p.transportConfig(cc, dest, iface)
	if err != nil {
		return nil, err
	}
	cfg.URL, cfg.ListenAddress = dest, ""
	tc, err = p.open(ctx, cfg)
	if err != nil {
		return nil, err
	}
	var evict []transport.Connection
	p.lock()
	defer func() {
		// On goroutines of their own: the caller is not held up.
		for _, x := range evict {
			p.closeTransportLocked(x)
		}
		p.unlock()
	}()
	if c.gen != gen {
		evict = append(evict, tc)
		return nil, fmt.Errorf("pubsub: connection %q stopped: %w", c.name, ua.StatusBadNotConnected)
	}
	if x := c.act.senders[dest]; x != nil {
		evict = append(evict, tc)
		return x, nil
	}
	for len(c.act.order) >= maxActionSenders {
		evict = append(evict, c.act.senders[c.act.order[0]])
		delete(c.act.senders, c.act.order[0])
		c.act.order = c.act.order[1:]
	}
	c.act.senders[dest] = tc
	c.act.order = append(c.act.order, dest)
	return tc, nil
}

// encodeAction encodes an action message, secured for UADP.
func (p *PubSub) encodeAction(s *actionSend, maxSize int) ([][]byte, error) {
	opts := &uadp.EncodeOptions{}
	if md := s.md; md != nil {
		opts.MetaData = func(message.PublisherID, uint16, uint16) *ua.DataSetMetaDataType { return md }
	}
	if s.enc == encUADP && s.mode > ua.MessageSecurityModeNone {
		ks := p.source(s.groupID)
		if ks == nil {
			return nil, fmt.Errorf("pubsub: no keys of SecurityGroup %q: %w", s.groupID, security.ErrNoKeys)
		}
		opts.SecurityMode, opts.Keys = s.mode, ks
		if s.g != nil {
			opts.NextNonceSequenceForToken = s.g.nextNonce
		} else {
			opts.NextNonceSequenceForToken = p.actNonces.of(s.groupID).next
		}
	}
	cd := p.codecs(s.enc)
	b, err := cd.Encode(s.nm, opts)
	if err != nil || maxSize <= 0 || len(b) <= maxSize {
		return [][]byte{b}, err
	}
	if s.enc != encUADP {
		return nil, fmt.Errorf("%w: %v of %d > %d bytes", errTooLarge, s.nm.Action.Type, len(b), maxSize)
	}
	// The MessageSequenceNumber of the chunks (§7.2.4.4.4): action
	// messages carry no DataSetMessage SequenceNumber of their own. It starts
	// at 0 (§7.2.3).
	nm := *s.nm
	dsm := *nm.Messages[0]
	dsm.SequenceNumber = uint32(uint16(p.actSeq.Add(1) - 1))
	nm.Messages = []*message.DataSetMessage{&dsm}
	return cd.EncodeChunks(&nm, opts, maxSize)
}

// actionMaxSize returns the largest action NetworkMessage s may be sent
// in over tc.
func actionMaxSize(s *actionSend, tc transport.Connection) int {
	if s.maxSize > 0 {
		return s.maxSize
	}
	return tc.MaxMessageSize()
}

// sendAction encodes and sends an action message and counts it. The
// sending ends with s.ctx and, for a response, after actionSendTimeout.
func (p *PubSub) sendAction(s *actionSend) error {
	ctx, cancel := context.WithTimeout(s.ctx, actionSendTimeout)
	defer cancel()
	var parts [][]byte
	var size int
	// The responses of a group go where its requests come from.
	var auth brokerAuth
	if s.g != nil {
		auth = s.g.auth
	}
	tc, err := p.actionTransport(ctx, s.c, s.gen, auth, s.dest)
	if err == nil && s.enc == encUADP && s.mode > ua.MessageSecurityModeNone {
		// The receivers ignore a secured message whose MessageNonce
		// sequence number is not newer than the last one they took
		// from this sender (Part 14 §7.2.4.4.3.2): the messages that
		// share a counter go out in the order of their numbers.
		mu := &p.actMu
		if s.g != nil {
			mu = &s.g.seqs.actMu
		}
		if !mu.lock(ctx) {
			err = ctx.Err()
		} else {
			defer mu.unlock()
		}
	}
	if err == nil {
		parts, err = p.encodeAction(s, actionMaxSize(s, tc))
	}
	for _, b := range parts {
		if err != nil {
			break
		}
		var ct string
		if b, ct, err = p.body(s.c, tc, s.enc, b); err == nil {
			err = tc.Send(ctx, b, transport.PublishOptions{Topic: s.topic, QoS: s.qos,
				ContentType: ct, MessageType: s.msgType})
			size += len(b)
		}
	}
	chunks := uint64(0)
	if len(parts) > 1 {
		chunks = uint64(len(parts))
	}
	p.lock()
	defer p.unlock()
	if s.c.gen != s.gen {
		return err
	}
	resp := s.msgType == transport.MessageTypeActionResponse
	if err != nil {
		p.actionSendFailed(s, err)
		return err
	}
	n := uint64(len(parts))
	if resp {
		s.w.ctr.ActionResponsesSent++
		s.g.ctr.NetworkMessagesSent += n
		s.g.ctr.BytesSent += uint64(size)
		s.g.ctr.ChunksSent += chunks
		p.count(&s.g.base, CounterSentNetworkMessages, n)
	} else {
		s.c.ctr.ActionRequestsSent++
		s.c.ctr.NetworkMessagesSent += n
		s.c.ctr.BytesSent += uint64(size)
		s.c.ctr.ChunksSent += chunks
	}
	return nil
}

// callKey identifies a call of the Requestor: its CorrelationData and
// RequestId.
type callKey struct {
	corr  string
	reqID uint16
}

// actionCall is a pending call of the Requestor.
type actionCall struct {
	key     callKey
	pub     message.PublisherID
	dswid   uint16
	target  uint16
	mode    ua.MessageSecurityMode
	groupID string
	md      *ua.DataSetMetaDataType
	// ch receives the responses; gone is closed when the connection
	// stops.
	ch   chan actionReply
	gone chan struct{}
}

// actionReply is a response received for a call.
type actionReply struct {
	state   ua.ActionState
	status  ua.StatusCode
	outputs []*ua.Variant
}

// actionResponses hands the received ActionResponses to their calls.
func (p *PubSub) actionResponses(c *connection, gen uint64, enc encoding, nm *message.NetworkMessage, got ua.MessageSecurityMode, keyGroup string) {
	p.lock()
	defer p.unlock()
	if c.gen != gen {
		return
	}
	if r := nm.Action.RequestorID; r != nil && !samePublisher(*r, c.pubID, enc) {
		return
	}
	corr := string(nm.Action.CorrelationData)
	for _, dsm := range nm.Messages {
		call := c.act.calls[callKey{corr: corr, reqID: dsm.RequestID}]
		if call == nil || !dsm.Valid || !samePublisher(nm.PublisherID, call.pub, enc) || dsm.ActionTargetID != call.target ||
			(dsm.DataSetWriterID != 0 && dsm.DataSetWriterID != call.dswid) || !securedFor(call.mode, call.groupID, got, keyGroup) {
			continue
		}
		c.ctr.ActionResponsesReceived++
		r := actionReply{state: dsm.ActionState, status: dsm.Status, outputs: actionOutputs(call.md, dsm)}
		select {
		case call.ch <- r:
		default:
		}
	}
}

// actionOutputs returns the output fields of a response: in the order of
// the response DataSetMetaData if known (JSON fields are placed by name),
// else as received.
func actionOutputs(md *ua.DataSetMetaDataType, dsm *message.DataSetMessage) []*ua.Variant {
	if len(dsm.Fields) == 0 {
		return nil
	}
	value := func(f *message.Field) *ua.Variant {
		if f.Value == nil {
			return nil
		}
		return f.Value.Value
	}
	if md != nil && len(md.Fields) > 0 {
		// Fields beyond the metadata are dropped.
		out := make([]*ua.Variant, len(md.Fields))
		for _, f := range dsm.Fields {
			if int(f.Index) < len(out) {
				out[f.Index] = value(f)
			}
		}
		return out
	}
	out := make([]*ua.Variant, len(dsm.Fields))
	for i, f := range dsm.Fields {
		out[i] = value(f)
	}
	return out
}

// unicastAddress returns the address at which a UDP unicast connection to
// opc.udp://localhost[:port] receives the responses of a peer at dest: the local
// IP address of the route to it, with the port of the connection.
func unicastAddress(ctx context.Context, url, dest string) (string, error) {
	_, port, _ := udp.ParseURL(url)
	host, dport, err := udp.ParseURL(dest)
	if err != nil {
		return "", err
	}
	// Connecting a UDP socket sends nothing.
	conn, err := (&net.Dialer{}).DialContext(ctx, "udp", net.JoinHostPort(host, strconv.Itoa(int(dport))))
	if err != nil {
		return "", fmt.Errorf("pubsub: no local address for the ResponseAddress: %w", err)
	}
	defer func() { _ = conn.Close() }()
	ip := conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap().WithZone("")
	return udp.Scheme + "://" + netip.AddrPortFrom(ip, port).String(), nil
}

// CallAction calls an Action target of a Responder (the Requestor of Part 14
// §6.2.11.2 in 1.05): it sends the request with the inputs on the connection
// t.Connection and waits for the Done response, which it acknowledges. It
// returns the result of the Action; an error is returned when the call
// could not be made or completed: an invalid target, a connection that is
// not running, ErrActionTimeout (Bad_Timeout) when no Done response came in
// time, the error of ctx, or Bad_NotConnected when the connection stopped
// meanwhile.
//
// The connection must be running: CallAction waits until its transport is
// open and subscribed to the response address, within the timeout.
func (p *PubSub) CallAction(ctx context.Context, t ActionTarget, inputs []*ua.Variant) (*ActionResult, error) {
	pv, err := PublisherIDVariant(t.PublisherID)
	if err != nil {
		return nil, fmt.Errorf("pubsub: ActionTarget: %w: %w", err, ua.StatusBadInvalidArgument)
	}
	responder, ok, _ := publisherIDOf(pv)
	if !ok {
		return nil, fmt.Errorf("pubsub: ActionTarget needs the PublisherId of the Responder: %w", ua.StatusBadInvalidArgument)
	}
	if t.DataSetWriterID == 0 {
		return nil, fmt.Errorf("pubsub: ActionTarget needs the DataSetWriterId of the Responder: %w", ua.StatusBadInvalidArgument)
	}
	mode := securityMode(t.SecurityMode)
	if mode > ua.MessageSecurityModeSignAndEncrypt || (mode > ua.MessageSecurityModeNone && t.SecurityGroupID == "") {
		return nil, fmt.Errorf("pubsub: ActionTarget: SecurityMode %v needs a SecurityGroupId: %w", t.SecurityMode, ua.StatusBadInvalidArgument)
	}
	timeout := t.Timeout
	if timeout <= 0 {
		timeout = p.opts.actions.DefaultTimeout
		if dl, ok := ctx.Deadline(); ok {
			timeout = time.Until(dl)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	corr := make([]byte, correlationLength)
	_, _ = crand.Read(corr)

	p.lock()
	if p.closed {
		p.unlock()
		return nil, ErrClosed
	}
	var c *connection
	for _, x := range p.conns {
		if x.name == t.Connection {
			c = x
		}
	}
	var setupErr error
	enc := encUADP
	switch {
	case c == nil:
		setupErr = fmt.Errorf("pubsub: no connection %q: %w", t.Connection, ua.StatusBadNotFound)
	case c.cancel == nil:
		setupErr = fmt.Errorf("pubsub: connection %q is not running: %w", c.name, ua.StatusBadInvalidState)
	case isJSONProfile(c.cfg.TransportProfileURI):
		enc = encJSON
		if mode > ua.MessageSecurityModeNone {
			setupErr = fmt.Errorf("pubsub: the JSON message mapping has no message security: %w", ua.StatusBadInvalidArgument)
		}
	}
	var listen, reqTopic, dest, respAddr, unicastURL string
	if setupErr == nil {
		respAddr = t.ResponseAddress
		if c.broker {
			reqTopic = t.RequestAddress
			if respAddr == "" {
				respAddr = defaultResponseTopic(reqTopic)
			}
			listen = respAddr
			switch {
			case reqTopic == "":
				setupErr = fmt.Errorf("pubsub: ActionTarget needs the RequestAddress (the request queue of the Responder): %w", ua.StatusBadInvalidArgument)
			case respAddr == "":
				setupErr = fmt.Errorf("pubsub: ActionTarget needs a ResponseAddress: %q has no action-request level: %w", reqTopic, ua.StatusBadInvalidArgument)
			}
		} else if t.RequestAddress != "" && t.RequestAddress != c.url {
			dest = t.RequestAddress
			if respAddr == "" {
				respAddr = c.url
			}
		}
		if t.ResponseAddress == "" && !c.broker && unicastLocalhost(c.url) {
			// 'localhost' (§7.3.2.3) tells the Responder nothing, and the
			// connection does not receive on the port it sends from: the
			// address is the IP address the request is sent from, and
			// the port of the connection.
			respAddr, unicastURL = "", c.url
		}
	}
	if setupErr != nil {
		p.unlock()
		return nil, setupErr
	}
	p.reqSeq++
	call := &actionCall{
		key: callKey{corr: string(corr), reqID: p.reqSeq}, pub: responder, dswid: t.DataSetWriterID, target: t.ActionTargetID,
		mode: mode, groupID: t.SecurityGroupID, md: ownMetaData(t.ResponseMetaData),
		ch: make(chan actionReply, actionReplyBuffer), gone: make(chan struct{}),
	}
	c.act.init()
	c.act.calls[call.key] = call
	c.act.listen[listen]++
	p.updateTopics(c)
	gen, requestor, seq := c.gen, c.pubID, c.topicsSeq
	p.unlock()

	released := false
	release := func() {
		if released {
			return
		}
		released = true
		c.forget(call.md)
		p.lock()
		defer p.unlock()
		if c.gen != gen {
			return
		}
		delete(c.act.calls, call.key)
		if c.act.listen[listen]--; c.act.listen[listen] <= 0 {
			delete(c.act.listen, listen)
		}
		p.updateTopics(c)
	}
	defer release()

	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	fail := func(err error) (*ActionResult, error) {
		select {
		case <-call.gone:
			if p.isClosed() {
				return nil, ErrClosed
			}
			return nil, fmt.Errorf("pubsub: connection %q stopped: %w", c.name, ua.StatusBadNotConnected)
		default:
		}
		if ctx.Err() != nil && !errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, ctx.Err()
		}
		if errors.Is(err, context.DeadlineExceeded) {
			p.lock()
			if c.gen == gen {
				c.ctr.ActionTimeouts++
			}
			p.unlock()
			return nil, fmt.Errorf("pubsub: Action target %d of writer %d of %v: %w", t.ActionTargetID, t.DataSetWriterID, responder, ErrActionTimeout)
		}
		return nil, err
	}
	if err := p.waitSubscribed(cctx, c, gen, seq, listen); err != nil {
		return fail(err)
	}
	if unicastURL != "" {
		if respAddr, err = unicastAddress(cctx, unicastURL, cmp.Or(dest, unicastURL)); err != nil {
			return fail(err)
		}
	}

	request := func(ctx context.Context, state ua.ActionState) *actionSend {
		now := time.Now()
		dsm := &message.DataSetMessage{
			DataSetWriterID: t.DataSetWriterID, Type: message.DataSetMessageActionRequest, Valid: true,
			JSONMask:  ua.JSONDataSetMessageContentMaskTimestamp | ua.JSONDataSetMessageContentMaskMessageType,
			Timestamp: now, ActionTargetID: t.ActionTargetID, RequestID: call.key.reqID, ActionState: state,
		}
		if state == ua.ActionStateExecuting {
			dsm.Fields = namedFields(inputs, t.RequestMetaData)
		}
		nm := &message.NetworkMessage{
			Type: message.NetworkMessageDataSet, PublisherID: responder, Timestamp: now,
			Messages: []*message.DataSetMessage{dsm},
			Action: &message.ActionHeader{Type: message.ActionRequest, ResponseAddress: respAddr, CorrelationData: corr,
				RequestorID: &requestor, TimeoutHint: millis(timeout)},
		}
		if enc == encUADP {
			nm.UADPMask = ua.UADPNetworkMessageContentMaskPublisherID | ua.UADPNetworkMessageContentMaskPayloadHeader
		} else {
			nm.JSONMask = ua.JSONNetworkMessageContentMaskNetworkMessageHeader | ua.JSONNetworkMessageContentMaskDataSetMessageHeader |
				ua.JSONNetworkMessageContentMaskPublisherID
			nm.MessageID = uuid.NewString()
		}
		return &actionSend{ctx: ctx, c: c, gen: gen, nm: nm, enc: enc, mode: mode, groupID: t.SecurityGroupID,
			topic: reqTopic, qos: 1, dest: dest, msgType: transport.MessageTypeActionRequest, maxSize: int(t.MaxNetworkMessageSize)}
	}
	if err := p.sendAction(request(cctx, ua.ActionStateExecuting)); err != nil {
		return fail(err)
	}
	var tick <-chan time.Time
	if t.ResendInterval > 0 {
		tk := time.NewTicker(t.ResendInterval)
		defer tk.Stop()
		tick = tk.C
	}
	heard := time.Now()
	var res *ActionResult
	for res == nil {
		select {
		case r := <-call.ch:
			heard = time.Now()
			if r.state == ua.ActionStateDone {
				res = &ActionResult{Status: r.status, Outputs: r.outputs, RequestID: call.key.reqID}
			}
		case <-tick:
			// Part 14 Table 83: resent while neither Executing nor Done
			// arrives.
			if time.Since(heard) >= t.ResendInterval {
				_ = p.sendAction(request(cctx, ua.ActionStateExecuting))
			}
		case <-call.gone:
			return fail(nil)
		case <-cctx.Done():
			return fail(cctx.Err())
		}
	}
	// Acknowledge the Done response; on a non-reliable transport until the
	// Responder confirms it.
	_ = p.sendAction(request(cctx, ua.ActionStateIdle))
	if t.ResendInterval > 0 {
		p.lock()
		if !p.closed && c.gen == gen {
			released = true // the acknowledgement releases the call
			p.wg.Add(1)
			go p.acknowledge(c, gen, call, listen, t.ResendInterval, time.Now().Add(timeout), func(ctx context.Context) *actionSend {
				return request(ctx, ua.ActionStateIdle)
			})
		}
		p.unlock()
	}
	return res, nil
}

// ownMetaData returns a DataSetMetaData with the content of md and an address of
// its own, by which the decoders know it.
func ownMetaData(md *ua.DataSetMetaDataType) *ua.DataSetMetaDataType {
	if md == nil {
		return nil
	}
	cp := *md
	return &cp
}

// acknowledge resends the Idle acknowledgement of a call every interval
// until the Responder confirms it or the deadline passes, then releases the
// call.
func (p *PubSub) acknowledge(c *connection, gen uint64, call *actionCall, listen string, interval time.Duration, deadline time.Time, idle func(context.Context) *actionSend) {
	defer p.wg.Done()
	defer func() {
		c.forget(call.md)
		p.lock()
		defer p.unlock()
		if c.gen != gen {
			return
		}
		delete(c.act.calls, call.key)
		if c.act.listen[listen]--; c.act.listen[listen] <= 0 {
			delete(c.act.listen, listen)
		}
		p.updateTopics(c)
	}()
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	tk := time.NewTicker(interval)
	defer tk.Stop()
	for {
		select {
		case r := <-call.ch:
			if r.state == ua.ActionStateIdle {
				return
			}
		case <-tk.C:
			_ = p.sendAction(idle(ctx))
		case <-call.gone:
			return
		case <-ctx.Done():
			return
		}
	}
}

func (p *PubSub) isClosed() bool {
	p.lock()
	defer p.unlock()
	return p.closed
}

// waitSubscribed waits until a running connection is subscribed to topic,
// by a subscription update that saw the topics of change seq or later.
func (p *PubSub) waitSubscribed(ctx context.Context, c *connection, gen, seq uint64, topic string) error {
	for {
		p.lock()
		if c.gen != gen || c.subsCh == nil {
			p.unlock()
			return fmt.Errorf("pubsub: connection %q stopped: %w", c.name, ua.StatusBadNotConnected)
		}
		if c.syncedSeq >= seq && c.subscribed[topic] {
			p.unlock()
			return nil
		}
		ch := c.subsCh
		p.unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}
