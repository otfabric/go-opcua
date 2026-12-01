// SPDX-License-Identifier: MIT

package server

import (
	"crypto/rand"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
	"github.com/otfabric/go-opcua/uasc"
)

type session struct {
	cfg sessionConfig

	ID          *ua.NodeID
	AuthTokenID *ua.NodeID
	serverNonce []byte
	// clientNonce is the nonce of the CreateSession request. The channel
	// bound signatures of ActivateSession cover it.
	clientNonce       []byte
	remoteCertificate []byte
	// signer has the application instance certificate and key of a session
	// on a virtual channel (SessionService.signer), nil for another one.
	signer *uasc.SecureChannel
	// clientTrusted: the server's ClientCertificateValidator or trust list
	// accepted remoteCertificate in CreateSession. False without one, as
	// nothing has been validated then.
	clientTrusted bool
	// recheckAt is when remoteCertificate is validated again, in nanoseconds
	// since monoEpoch; 0 for a session whose certificate is validated with
	// its SecureChannel, or not at all (Server.recheckApplications).
	recheckAt atomic.Int64
	// applicationURI is the ApplicationUri of the clientDescription of
	// CreateSession, which matches the client certificate unless the channel
	// has no security.
	applicationURI string
	// maxResponse is the MaxResponseMessageSize of CreateSession, 0 for no
	// limit (notification_limits.go).
	maxResponse uint32

	// ecdhKey is the ephemeral key handed to the client for the next user
	// identity token that is protected with an ECC security policy
	// (EccEncryptedSecret). It is good for one ActivateSession. ecdhPolicy
	// is the policy the client last asked a key for; ecdhKeyUsed records
	// that the current key was consumed, in which case the next
	// ActivateSession response brings a new one unasked (Part 6 §6.8.2).
	ecdhKey     *uapolicy.EphemeralKey
	ecdhPolicy  string
	ecdhKeyUsed bool

	// identityToken is the user identity provided during ActivateSession,
	// and issued the user of an issued token (issued_token_user.go). Guarded
	// by rolesMu; read them with identity.
	identityToken ua.IdentityToken
	issued        issuedUser
	// identityExpires is when the user identity token expires, the zero
	// time for one that does not (identity_expiry.go). Guarded by rolesMu.
	identityExpires time.Time

	// roles is the set of role NodeIDs granted to this session
	// (session_roles.go). Set during ActivateSession, when the user identity
	// expires, and again when the managed RoleSet changes (roleset.go); the
	// slice is replaced, not changed. rolesMu guards roles,
	// mappedRoles and roleFacts, and the identity they were granted to; read
	// them with sessionRoles or Roles.
	rolesMu sync.RWMutex
	roles   []*ua.NodeID
	// mappedRoles are the roles of the RoleMapper at the last activation,
	// and roleFacts what the mandatory roles and the rules of the managed
	// RoleSet are evaluated against; both nil before it.
	mappedRoles []*ua.NodeID
	roleFacts   *roleFacts

	// PublishRequests is the queue of the Publish requests of the session,
	// oldest first. The subscriptions of the session take requests from
	// it; Publish, Cancel and a subscription that puts a request back add
	// to it under publishMu only (Server.queuePublishRequest), so that a
	// Cancel that takes the queue apart and builds it again is not mixed
	// with a new request.
	PublishRequests chan PubReq
	publishMu       sync.Mutex

	// writes orders the Writes of the session that a ValueWriter takes.
	writes writeQueue

	// eventWeight is what the queued events of the subscriptions of the
	// session take of its budget (event_budget.go).
	eventWeight atomic.Int64

	// retransmission holds the NotificationMessages sent to the session
	// (retransmission.go).
	retransmission retransmissionQueue

	// statusChanges holds the StatusChangeNotifications of subscriptions that
	// ended while no Publish request was available to announce it. They are
	// delivered with the next Publish request of the session.
	statusMu      sync.Mutex
	statusChanges []pendingStatusChange

	// activated is set once ActivateSession succeeded. Until then the
	// session cannot be used for anything but activating or closing it.
	activated atomic.Bool
	// failedActivations counts the ActivateSession requests in a row whose
	// user was refused.
	failedActivations atomic.Int32

	// channel is the SecureChannel the session is associated with: the
	// channel of CreateSession, then the one of the last successful
	// ActivateSession. Requests of the session are only served on it
	// (Part 4 §5.7.3). It is nil for a session created without a channel.
	channel atomic.Pointer[uasc.SecureChannel]

	// lastActivity is when the session was last used, in nanoseconds since
	// monoEpoch (monotonic: a step of the wall clock neither expires a session
	// nor keeps one alive). timeout is the revised session timeout in
	// nanoseconds. Both are accessed by the channels' read loops, the request
	// handlers and the session reaper.
	lastActivity atomic.Int64
	timeout      atomic.Int64

	// channelID is the SecureChannelId of the session's last request, 0
	// before one or on a virtual channel (opc.https, UA JSON over opc.wss),
	// which does not close. A session whose channel closed is abandoned
	// until its client comes back; a full server reclaims the one abandoned
	// longest, or else the longest idle one on a virtual channel
	// (newSessionWithin).
	channelID atomic.Uint32

	// diag holds the diagnostics of the session (diagnostics.go).
	diag sessionDiag

	// obs is what the session observer is told about the session
	// (session_observer.go).
	obs sessionObs

	// pub is the Session handle of the session, handed to the
	// AccessController (session_handle.go).
	pub Session
}

// pendingStatusChange is a StatusChangeNotification waiting for a Publish
// request.
type pendingStatusChange struct {
	subID  uint32
	seq    uint32
	status ua.StatusCode
}

// maxPendingStatusChanges bounds the notifications kept for a session whose
// client does not send Publish requests any more.
const maxPendingStatusChanges = 1000

// addStatusChange queues a StatusChangeNotification for the session.
func (s *session) addStatusChange(c pendingStatusChange) {
	s.statusMu.Lock()
	if len(s.statusChanges) < maxPendingStatusChanges {
		s.statusChanges = append(s.statusChanges, c)
	}
	s.statusMu.Unlock()
}

// dropStatusChanges removes the queued StatusChangeNotifications of the
// subscription subID: it has come back to the session (a transfer back), so
// the news that it left is obsolete, and the client would take it for the
// loss of the subscription it has.
func (s *session) dropStatusChanges(subID uint32) {
	s.statusMu.Lock()
	defer s.statusMu.Unlock()
	kept := s.statusChanges[:0]
	for _, c := range s.statusChanges {
		if c.subID != subID {
			kept = append(kept, c)
		}
	}
	s.statusChanges = kept
}

// takeStatusChange returns the oldest queued StatusChangeNotification.
func (s *session) takeStatusChange() (pendingStatusChange, bool) {
	s.statusMu.Lock()
	defer s.statusMu.Unlock()
	if len(s.statusChanges) == 0 {
		return pendingStatusChange{}, false
	}
	c := s.statusChanges[0]
	s.statusChanges = s.statusChanges[1:]
	return c, true
}

// monoEpoch is the reference of session activity times. time.Since and
// Time.Sub of times that carry a monotonic reading use the monotonic clock.
var monoEpoch = time.Now()

// touch records activity on the session, restarting its timeout.
func (s *session) touch() {
	s.touchAt(time.Now())
}

// touchAt records activity at t. The activity time only moves forward: a
// request that read the clock before another one but records it after must
// not take the session's last activity back.
func (s *session) touchAt(t time.Time) {
	at := int64(t.Sub(monoEpoch))
	for {
		last := s.lastActivity.Load()
		if at <= last || s.lastActivity.CompareAndSwap(last, at) {
			return
		}
	}
}

// touchIfAlive restarts the timeout of a session that has not timed out at
// now and reports whether it had not. A request must not revive a session
// whose timeout elapsed before the reaper removed it.
func (s *session) touchIfAlive(now time.Time) bool {
	if s.expired(now) {
		return false
	}
	s.touchAt(now)
	return true
}

// idle returns how long the session has been unused at now.
func (s *session) idle(now time.Time) time.Duration {
	return now.Sub(monoEpoch) - time.Duration(s.lastActivity.Load())
}

// setTimeout sets the revised session timeout (Part 4 §5.7.2).
func (s *session) setTimeout(d time.Duration) {
	s.cfg.sessionTimeout = d
	s.timeout.Store(int64(d))
}

// expired reports whether the session has been idle for longer than its
// timeout.
func (s *session) expired(now time.Time) bool {
	timeout := time.Duration(s.timeout.Load())
	if timeout <= 0 {
		timeout = sessionTimeoutDefault
	}
	return s.idle(now) > timeout
}

type sessionConfig struct {
	sessionTimeout time.Duration
}

type sessionBroker struct {
	// mu protects concurrent modification of s
	mu sync.Mutex

	// s contains all sessions watched by the session broker
	s      map[string]*session
	logger *slog.Logger

	// closed is set while the server is shut down. A request that is still
	// being handled then (the dispatcher is not waited for) gets a session
	// that the broker does not keep: nothing would ever remove it.
	closed bool

	// idNamespace returns the namespace of new SessionIds (nil: 1), and
	// removed is told about every session the broker forgets, and why,
	// after it released its lock (see Server.sessionRemoved).
	idNamespace func() uint16
	removed     func(s *session, reason SessionCloseReason)

	// publishQueue is how many Publish requests a session queues (see
	// publishQueueSize); below minPublishQueue, minPublishQueue.
	publishQueue int
}

// minPublishQueue is the least number of Publish requests a session
// queues.
const minPublishQueue = 100

// publishQueueSize returns how many Publish requests a session of a server
// that allows subsPerSession subscriptions per session queues: "a Server
// shall accept more queued Publish requests than created Subscriptions"
// (Part 4 §5.14.5.1), so at least one more than the subscriptions a
// session can have, and at least minPublishQueue.
func publishQueueSize(subsPerSession int) int {
	return max(minPublishQueue, subsPerSession+1)
}

func newSessionBroker(l *slog.Logger) *sessionBroker {
	return &sessionBroker{
		s:      make(map[string]*session),
		logger: l,
	}
}

// newAuthenticationToken returns the secret a client presents with every
// request of a session (Part 4 §7.35: "a random ByteString value that is at
// least 32 bytes long", "kept secret"). It is an opaque NodeId with 256 random
// bits from the system's cryptographic generator; knowing tokens of other
// sessions gives no information about it.
func newAuthenticationToken() *ua.NodeID {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand does not fail on supported platforms; without
		// randomness no session can be given a safe token.
		panic("server: no cryptographic randomness for a session token: " + err.Error())
	}
	return ua.NewByteStringNodeID(0, b)
}

func (sb *sessionBroker) NewSession() *session {
	s, _ := sb.newSessionWithin(0, nil)
	return s
}

// newSessionWithin is NewSession for a server that keeps at most limit
// sessions (0: no limit). The check and the insertion are one step, so
// concurrent CreateSession requests cannot exceed the limit together.
//
// A full broker makes room by removing the session whose secure channel is
// no longer open (channelOpen reports false for its channelID) and that was
// used least recently, and returns it as reclaimed. A client that lost its
// connection leaves its session behind until the session times out (up to
// sessionTimeoutMax), so without this clients on an unreliable network
// would fill the limit with sessions nobody can use and lock everyone out.
// A session on an open channel is never reclaimed: that would let anyone
// who can create sessions close the sessions of others. A session on a
// virtual channel, which has no connection to close, is reclaimed once it
// has been unused for virtualIdleReclaim, after the sessions of closed
// channels. It returns a nil session when the broker is full of neither.
func (sb *sessionBroker) newSessionWithin(limit int, channelOpen func(id uint32) bool) (created, reclaimed *session) {
	ns := uint16(1)
	if sb.idNamespace != nil {
		ns = sb.idNamespace()
	}
	s := &session{
		ID:              ua.NewGUIDNodeID(ns, uuid.New().String()),
		AuthTokenID:     newAuthenticationToken(),
		PublishRequests: make(chan PubReq, max(sb.publishQueue, minPublishQueue)),
	}
	s.retransmission.publishRequests = cap(s.PublishRequests)
	s.pub.s = s
	s.diag.created = time.Now()
	s.obs.info.Created = s.diag.created
	s.touch()

	sb.mu.Lock()
	if sb.closed {
		sb.mu.Unlock()
		return s, nil
	}
	if limit > 0 && len(sb.s) >= limit {
		key := sb.abandonedLocked(channelOpen)
		if key == "" {
			sb.mu.Unlock()
			return nil, nil
		}
		reclaimed = sb.s[key]
		delete(sb.s, key)
	}
	sb.s[s.AuthTokenID.String()] = s
	sb.mu.Unlock()
	// Told outside the lock, like reapExpired.
	if reclaimed != nil && sb.removed != nil {
		sb.removed(reclaimed, SessionClosedByServer)
	}
	return s, reclaimed
}

// virtualIdleReclaim is how long a session on a virtual channel must have
// been unused before a full broker may reclaim it. A virtual channel
// (opc.https, opc.wss with UA JSON) has no connection that closes, so an
// abandoned session there looks like an idle one. A client that keeps its
// session uses it more often than this: with Publish requests, or with the
// reads it sends to keep a session without subscriptions alive.
const virtualIdleReclaim = 30 * time.Second

// abandonedLocked returns the key of the session to reclaim, "" for none:
// the least recently used one whose secure channel is closed, or else the
// least recently used one on a virtual channel (channelID 0) that has been
// idle for virtualIdleReclaim. sb.mu is held.
func (sb *sessionBroker) abandonedLocked(channelOpen func(id uint32) bool) string {
	if channelOpen == nil {
		return ""
	}
	now := time.Now()
	var closedKey, idleKey string
	var closedAt, idleAt int64
	for k, s := range sb.s {
		at := s.lastActivity.Load()
		id := s.channelID.Load()
		switch {
		case id != 0 && !channelOpen(id):
			if closedKey == "" || at < closedAt {
				closedKey, closedAt = k, at
			}
		case id == 0 && s.idle(now) >= virtualIdleReclaim:
			if idleKey == "" || at < idleAt {
				idleKey, idleAt = k, at
			}
		}
	}
	if closedKey != "" {
		return closedKey
	}
	return idleKey
}

func (sb *sessionBroker) Close(authToken *ua.NodeID) error {
	sb.mu.Lock()
	s := sb.s[authToken.String()]
	if s == nil {
		sb.logger.Warn("sessionBroker.Close: error looking up session", "auth_token", authToken)
	}
	delete(sb.s, authToken.String())
	sb.mu.Unlock()

	if s != nil && sb.removed != nil {
		sb.removed(s, SessionClosedByClient)
	}
	return nil
}

// closeID forgets the session with the given SessionId and returns it, nil if
// the broker keeps none. The caller reports it removed.
func (sb *sessionBroker) closeID(sessionID *ua.NodeID) *session {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	for k, s := range sb.s {
		if s.ID.Equal(sessionID) {
			delete(sb.s, k)
			return s
		}
	}
	return nil
}

// all returns the sessions the broker keeps.
func (sb *sessionBroker) all() []*session {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	out := make([]*session, 0, len(sb.s))
	for _, s := range sb.s {
		out = append(out, s)
	}
	return out
}

// count returns the number of sessions the broker keeps.
func (sb *sessionBroker) count() int {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	return len(sb.s)
}

// has reports whether the broker keeps the session.
func (sb *sessionBroker) has(s *session) bool {
	if s == nil || s.AuthTokenID == nil {
		return false
	}
	sb.mu.Lock()
	defer sb.mu.Unlock()
	return sb.s[s.AuthTokenID.String()] == s
}

// peek returns the session with the given token without restarting its
// timeout, or nil.
func (sb *sessionBroker) peek(authToken *ua.NodeID) *session {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	return sb.s[authToken.String()]
}

// closeAll forgets every session and keeps none from now on.
func (sb *sessionBroker) closeAll() {
	sb.mu.Lock()
	gone := make([]*session, 0, len(sb.s))
	for _, s := range sb.s {
		gone = append(gone, s)
	}
	clear(sb.s)
	sb.closed = true
	sb.mu.Unlock()
	if sb.removed != nil {
		for _, s := range gone {
			sb.removed(s, SessionClosedByServer)
		}
	}
}

// reopen makes the broker keep sessions again. It is called when the server
// starts.
func (sb *sessionBroker) reopen() {
	sb.mu.Lock()
	sb.closed = false
	sb.mu.Unlock()
}

func (sb *sessionBroker) Session(authToken *ua.NodeID) *session {
	sb.mu.Lock()
	defer sb.mu.Unlock()

	s := sb.s[authToken.String()]
	if s == nil {
		sb.logger.Warn("sessionBroker.Session: error looking up session", "auth_token", authToken)
		return nil
	}
	// Every service request looks its session up, so this is where the
	// session timeout is restarted. A session that has timed out stays
	// closed although the reaper has not removed it yet (Part 4 §5.7.2).
	if !s.touchIfAlive(time.Now()) {
		return nil
	}

	return s
}

// touchToken restarts the timeout of the session with the given
// authentication token, if there is one that a request on sc may use. The
// channels call it when a request arrives: Part 4 §5.7.2 counts the time since
// the server received a request, and a request may wait behind slow ones
// (those of its session, or of every session with WithParallelSessions(false)),
// so it must already keep its session alive. A request on another channel does
// not: only an ActivateSession that succeeds moves the session to it.
func (sb *sessionBroker) touchToken(authToken *ua.NodeID, sc *uasc.SecureChannel) {
	if authToken == nil {
		return
	}
	if s := sb.peek(authToken); s != nil && s.boundTo(sc) {
		s.touchIfAlive(time.Now())
	}
}

// alive returns the session with the given token without restarting its
// timeout, or nil if there is none or it has timed out.
func (sb *sessionBroker) alive(authToken *ua.NodeID) *session {
	if s := sb.peek(authToken); s != nil && !s.expired(time.Now()) {
		return s
	}
	return nil
}

// reapExpired removes and returns the sessions whose timeout has elapsed.
//
// Part 4 §5.7.2: a session that receives no request within its revised
// timeout is closed by the server. Without this a client that disappears
// without CloseSession (crash, network loss) leaks its session forever.
func (sb *sessionBroker) reapExpired(now time.Time) []*session {
	sb.mu.Lock()
	var expired []*session
	for k, s := range sb.s {
		if s.expired(now) {
			expired = append(expired, s)
			delete(sb.s, k)
		}
	}
	sb.mu.Unlock()

	if sb.removed != nil {
		for _, s := range expired {
			sb.removed(s, SessionTimedOut)
		}
	}
	return expired
}

// hasID reports whether the broker keeps the session with the given
// SessionId.
func (sb *sessionBroker) hasID(sessionID *ua.NodeID) bool { return sb.byID(sessionID) != nil }

// byID returns the session with the given SessionId, or nil.
func (sb *sessionBroker) byID(sessionID *ua.NodeID) *session {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	for _, s := range sb.s {
		if s.ID.Equal(sessionID) {
			return s
		}
	}
	return nil
}

// boundTo reports whether a request that arrived on sc may use the session:
// sc is the channel the session is associated with. A session that was
// created without a channel is not bound.
func (s *session) boundTo(sc *uasc.SecureChannel) bool {
	bound := s.channel.Load()
	return bound == nil || bound == sc
}
