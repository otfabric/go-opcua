// SPDX-License-Identifier: MIT

package server

import (
	"crypto/rand"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/google/uuid"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
	"github.com/otfabric/go-opcua/uasc"
)

type session struct {
	// source is the source of the client that created the session
	// (requestSource): the share of WithMaxSessionsPerSource it counts in.
	source string
	cfg    sessionConfig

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
	// accepted remoteCertificate in CreateSession. False with
	// WithInsecureAcceptUntrustedClientCertificates, as nothing has been
	// validated then.
	clientTrusted bool
	// recheckAt is when remoteCertificate is validated again, in nanoseconds
	// since monoEpoch; 0 for a session whose certificate is validated with
	// its SecureChannel, or not at all (Server.recheckApplications).
	recheckAt atomic.Int64
	// applicationURI is the ApplicationUri of the clientDescription of
	// CreateSession, which matches the client certificate unless the channel
	// has no security.
	applicationURI string
	// obsID identifies the session in the security events
	// (SecurityKeys.Session); it is no credential.
	obsID uint64
	// key is the key of the session in the broker, its AuthTokenID as a
	// string, set when the broker adds it; has looks the session up without
	// formatting the token again.
	key string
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
	// lifeGen counts the activations and the changes of the user identity
	// of the session, rolesGen the changes of its Roles: the decisions about
	// its operations are bound to them (decision_binding.go). Both change
	// with rolesMu held.
	lifeGen, rolesGen atomic.Uint64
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

	// activated is set once ActivateSession succeeded, under the lock of
	// the broker (sessionBroker.activate). Until then the session cannot be
	// used for anything but activating or closing it, and a new session may
	// take its place (newSessionWithin).
	activated atomic.Bool
	// created orders the sessions by creation: the broker numbers the
	// sessions it keeps from 1, under its lock.
	created uint64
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
	// until its client comes back; a full server without a session that is
	// not activated reclaims the one abandoned longest, or else the longest
	// idle one on a virtual channel (newSessionWithin).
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
	logger *callback.Logger
	// reaped are the sessions that timed out and were not reported yet
	// (reapExpired).
	reaped []*session

	// closed is set while the server is shut down. A request that is still
	// being handled then (the dispatcher is not waited for) gets a session
	// that the broker does not keep: nothing would ever remove it.
	closed bool

	// idNamespace returns the namespace of new SessionIds (nil: 1), and
	// removed is told about every session the broker forgets, and why,
	// after it released its lock (see Server.sessionRemoved).
	idNamespace func() uint16
	removed     func(s *session, reason SessionCloseReason)
	// limitHit counts a limit the broker reached (Server.limitHit), nil
	// for none. It is called without sb.mu.
	limitHit func(id limitID, transport string, n int)

	// publishQueue is how many Publish requests a session queues (see
	// publishQueueSize); below minPublishQueue, minPublishQueue.
	publishQueue int

	// created is the number of the session kept last (session.created).
	created uint64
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

func newSessionBroker(l *callback.Logger) *sessionBroker {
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
	s, _ := sb.newSessionWithin(sessionAdmission{})
	return s
}

// sessionAdmission is what newSessionWithin admits a new session by.
type sessionAdmission struct {
	// limit is the most sessions the broker keeps (WithMaxSessions), 0 for
	// no limit.
	limit int
	// unactivatedPerChannel is the most sessions that are not activated on
	// one SecureChannel (WithMaxUnactivatedSessionsPerChannel), 0 for no
	// limit.
	unactivatedPerChannel int
	// channelOpen reports whether the SecureChannel with the given id is
	// still open; nil: no session is abandoned.
	channelOpen func(id uint32) bool
	// sc is the channel of the CreateSession request, channelID its
	// SecureChannelId: 0 for a virtual channel (opc.https, UA JSON over
	// opc.wss), which the clients of a security policy share and which
	// unactivatedPerChannel does not apply to.
	sc        *uasc.SecureChannel
	channelID uint32
	// source is the source of the client (requestSource), share how many
	// sessions its clients may have together (WithMaxSessionsPerSource), 0
	// for no share.
	source string
	share  int
}

// reclaimRule is why the broker closed a session to admit a new one.
type reclaimRule int

const (
	// reclaimUnactivatedOfChannel: the channel of the new session had
	// unactivatedPerChannel sessions that are not activated; the oldest of
	// them went.
	reclaimUnactivatedOfChannel reclaimRule = iota + 1
	// reclaimOldestUnactivated: the broker was full; the oldest session that
	// is not activated went, of whichever channel (Part 4 §5.7.2).
	reclaimOldestUnactivated
	// reclaimAbandoned: the broker was full of activated sessions; one whose
	// channel is gone, or an idle one of a virtual channel, went.
	reclaimAbandoned
)

// errSessionSourceFull is the refusal of newSessionWithin of a CreateSession
// whose source had its share and could make no room.
var errSessionSourceFull = errors.New("server: the source has as many sessions as WithMaxSessionsPerSource allows")

// newSessionWithin creates a session and keeps it, if the limits of a allow.
// The checks and the insertion are one step, so concurrent CreateSession
// requests cannot exceed a limit together.
//
// A session that is not activated is one the client has not yet proven it
// may have (Part 4 §5.7.2: "The Session created with this Service shall not
// be used until the Client calls the ActivateSession Service"), so a new one
// may take its place:
//
//   - A SecureChannel keeps at most a.unactivatedPerChannel of them: at that
//     number the oldest one of the channel is closed for the new one.
//   - "To protect against misbehaving Clients and denial of service attacks,
//     the Server shall close the oldest Session that is not activated before
//     reaching the maximum number of supported Sessions" (Part 4 §5.7.2): at
//     a.limit the oldest one of any channel is closed for the new one.
//
// The oldest is the one created first: a request with the
// AuthenticationToken of a session keeps it from timing out, not from being
// the oldest. An activated session is never closed to admit a session.
//
// A broker full of activated sessions makes room by closing the session
// whose secure channel is no longer open (channelOpen reports false for its
// channelID) and that was used least recently. A client that lost its
// connection leaves its session behind until the session times out (up to
// sessionTimeoutMax), so without this clients on an unreliable network
// would fill the limit with sessions nobody can use and lock everyone out.
// An activated session on an open channel is never reclaimed: that would
// let anyone who can create sessions close the sessions of others. A
// session on a virtual channel, which has no connection to close, is
// reclaimed once it has been unused for virtualIdleReclaim, after the
// sessions of closed channels. It returns a nil session when the broker is
// full and none of these can go.
func (sb *sessionBroker) newSessionWithin(a sessionAdmission) (created, reclaimed *session) {
	created, reclaimed, _ = sb.newSessionOf(a)
	return created, reclaimed
}

// newSessionOf is newSessionWithin, and reports errSessionSourceFull when the
// share of the source of a refused the session.
func (sb *sessionBroker) newSessionOf(a sessionAdmission) (created, reclaimed *session, err error) {
	ns := uint16(1)
	if sb.idNamespace != nil {
		ns = sb.idNamespace()
	}
	s := &session{
		ID:              ua.NewGUIDNodeID(ns, uuid.New().String()),
		AuthTokenID:     newAuthenticationToken(),
		PublishRequests: make(chan PubReq, max(sb.publishQueue, minPublishQueue)),
		obsID:           sessionObsIDs.Add(1),
	}
	s.retransmission.publishRequests = cap(s.PublishRequests)
	s.pub.s = s
	s.diag.created = time.Now()
	s.obs.info.Created = s.diag.created
	s.touch()
	// Before the session is kept: the next CreateSession on the channel
	// counts it.
	if a.sc != nil {
		s.channel.Store(a.sc)
	}
	s.channelID.Store(a.channelID)
	s.source = a.source

	sb.mu.Lock()
	if sb.closed {
		sb.mu.Unlock()
		return s, nil, nil
	}
	var rule reclaimRule
	key := sb.unactivatedOfChannelLocked(a)
	switch {
	case key != "":
		// The channel's: of the same source.
		rule = reclaimUnactivatedOfChannel
	case a.share > 0 && (a.limit <= 0 || a.share < a.limit) && sb.ofSourceLocked(a.source) >= a.share:
		// A share as large as the limit (a limit of 1) is the limit.
		// The source makes room for itself, from its own sessions only.
		if key = sb.oldestUnactivatedLocked(a.source, s.diag.created, false); key != "" {
			rule = reclaimOldestUnactivated
		} else if key = sb.abandonedLocked(a.channelOpen, a.source); key != "" {
			rule = reclaimAbandoned
		} else {
			sb.mu.Unlock()
			return nil, nil, errSessionSourceFull
		}
	case a.limit > 0 && len(sb.s) >= a.limit:
		if key = sb.oldestUnactivatedLocked(a.source, s.diag.created, true); key != "" {
			rule = reclaimOldestUnactivated
		} else if key = sb.abandonedLocked(a.channelOpen, ""); key != "" {
			rule = reclaimAbandoned
		} else {
			sb.mu.Unlock()
			return nil, nil, nil
		}
	}
	if key != "" {
		reclaimed = sb.s[key]
		delete(sb.s, key)
	}
	sb.created++
	s.created = sb.created
	s.key = s.AuthTokenID.String()
	sb.s[s.key] = s
	sb.mu.Unlock()
	// Told outside the lock, like reapExpired.
	if reclaimed != nil {
		sb.reclaimed(reclaimed, rule, a)
	}
	return s, reclaimed, nil
}

// ofSourceLocked returns how many sessions the clients of source have.
// sb.mu is held.
func (sb *sessionBroker) ofSourceLocked(source string) int {
	n := 0
	for _, s := range sb.s {
		if s.source == source {
			n++
		}
	}
	return n
}

// unactivatedOfChannelLocked returns the key of the oldest session that is
// not activated on the channel of a, if the channel has
// a.unactivatedPerChannel of them, else "". A virtual channel (channelID 0)
// has none. sb.mu is held.
func (sb *sessionBroker) unactivatedOfChannelLocked(a sessionAdmission) string {
	if a.unactivatedPerChannel <= 0 || a.sc == nil || a.channelID == 0 {
		return ""
	}
	n := 0
	var oldestKey string
	var oldest uint64
	for k, s := range sb.s {
		if s.activated.Load() || s.channel.Load() != a.sc {
			continue
		}
		n++
		if oldestKey == "" || s.created < oldest {
			oldestKey, oldest = k, s.created
		}
	}
	if n < a.unactivatedPerChannel {
		return ""
	}
	return oldestKey
}

// oldestUnactivatedLocked returns the key of the session created first of
// those that are not activated and that a CreateSession from source at now
// may close, "" for none: those of source, and, with others, those of other
// sources that have waited for their ActivateSession for pendingReclaimAge,
// so that the clients of one source cannot close the sessions of others
// before they could be activated. sb.mu is held.
func (sb *sessionBroker) oldestUnactivatedLocked(source string, now time.Time, others bool) string {
	var oldestKey string
	var oldest uint64
	for k, s := range sb.s {
		if s.activated.Load() || (s.source != source && (!others || now.Sub(s.diag.created) < pendingReclaimAge)) {
			continue
		}
		if oldestKey == "" || s.created < oldest {
			oldestKey, oldest = k, s.created
		}
	}
	return oldestKey
}

// reclaimed reports a session that newSessionWithin closed to admit a new
// one by rule, after sb.mu was released: as closed by the server, the same
// as a session the server closes at shutdown.
func (sb *sessionBroker) reclaimed(s *session, rule reclaimRule, a sessionAdmission) {
	switch rule {
	case reclaimUnactivatedOfChannel, reclaimOldestUnactivated:
		sb.unactivatedReclaimed(s, rule, a)
	default:
		sb.logger.Info("session closed to make room: its secure channel is gone", "session_id", s.ID, "max_sessions", a.limit)
		sb.countLimit(limSessionReclaimed)
	}
	if sb.removed != nil {
		sb.removed(s, SessionClosedByServer)
	}
}

// unactivatedReclaimed is where the broker tells that it closed a session
// that was not activated to admit a new one; every such close passes here
// once.
func (sb *sessionBroker) unactivatedReclaimed(s *session, rule reclaimRule, a sessionAdmission) {
	sb.countLimit(limPendingSessionEvicted)
	if rule == reclaimUnactivatedOfChannel {
		sb.logger.Info("session that was not activated closed to make room: too many on its secure channel",
			"session_id", s.ID, "secure_channel_id", a.channelID, "max_unactivated_sessions_per_channel", a.unactivatedPerChannel)
		return
	}
	sb.logger.Info("session that was not activated closed to make room: too many sessions", "session_id", s.ID, "max_sessions", a.limit)
}

// countLimit counts that the broker reached the limit id.
func (sb *sessionBroker) countLimit(id limitID) {
	if sb.limitHit != nil {
		sb.limitHit(id, "", 1)
	}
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
// idle for virtualIdleReclaim; of source only, unless it is "". sb.mu is
// held.
func (sb *sessionBroker) abandonedLocked(channelOpen func(id uint32) bool, source string) string {
	if channelOpen == nil {
		return ""
	}
	now := time.Now()
	var closedKey, idleKey string
	var closedAt, idleAt int64
	for k, s := range sb.s {
		if source != "" && s.source != source {
			continue
		}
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

// activate marks s activated, unless the broker no longer keeps it: then
// it was closed while its ActivateSession was handled, and ok is false. It
// returns whether s was activated before. Under sb.mu, so that
// newSessionWithin never closes a session it sees as not activated after
// its activation.
func (sb *sessionBroker) activate(s *session) (reactivated, ok bool) {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	if sb.s[s.AuthTokenID.String()] != s {
		return false, false
	}
	return s.activated.Swap(true), true
}

func (sb *sessionBroker) Close(authToken *ua.NodeID) error {
	return sb.closeToken(authToken, nil, 0)
}

// closeToken forgets the session with the given authentication token, the one
// a CloseSession request with the RequestId reqID on sc names (sc nil: no
// request). A token that names no session is logged with sc and reqID as its
// correlation identifiers.
func (sb *sessionBroker) closeToken(authToken *ua.NodeID, sc *uasc.SecureChannel, reqID uint32) error {
	sb.mu.Lock()
	s := sb.s[authToken.String()]
	delete(sb.s, authToken.String())
	sb.mu.Unlock()
	if s == nil {
		// The logger is application code: it is not called with sb.mu held.
		sb.logger.Warn("sessionBroker.Close: error looking up session", requestAttrs(sc, reqID)...)
	}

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
	key := s.key
	if key == "" {
		key = s.AuthTokenID.String()
	}
	sb.mu.Lock()
	defer sb.mu.Unlock()
	return sb.s[key] == s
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
	return sb.lookup(authToken, nil, 0)
}

// lookup is Session for the request with the RequestId reqID on sc (sc nil: no
// request). A token that names no session is logged with sc and reqID as its
// correlation identifiers.
func (sb *sessionBroker) lookup(authToken *ua.NodeID, sc *uasc.SecureChannel, reqID uint32) *session {
	sb.mu.Lock()
	s := sb.s[authToken.String()]
	// Every service request looks its session up, so this is where the
	// session timeout is restarted, under sb.mu as the reaper reaps. A
	// session that has timed out stays closed although the reaper has not
	// removed it yet (Part 4 §5.7.2).
	alive := s != nil && s.touchIfAlive(time.Now())
	sb.mu.Unlock()
	if s == nil {
		// The logger is application code: it is not called with sb.mu held.
		sb.logger.Warn("sessionBroker.Session: error looking up session", requestAttrs(sc, reqID)...)
		return nil
	}
	if !alive {
		return nil
	}
	return s
}

// requestAttrs are the log attributes that correlate a request whose
// AuthenticationToken names no session: the SecureChannelId and the RequestId,
// none without a channel. The token itself is a secret (Part 4 §7.35) and is
// never logged, also when it names no session: the server cannot tell that a
// token it does not know is harmless.
func requestAttrs(sc *uasc.SecureChannel, reqID uint32) []any {
	if sc == nil {
		return nil
	}
	return []any{"secure_channel_id", sc.SecureChannelID(), "request_id", reqID}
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
//
// The sessions taken out wait in sb.reaped until they are reported, one at a
// time: when application code told about one ends the goroutine
// (runtime.Goexit), the next call reports the others.
func (sb *sessionBroker) reapExpired(now time.Time) []*session {
	sb.mu.Lock()
	for k, s := range sb.s {
		if s.expired(now) {
			sb.reaped = append(sb.reaped, s)
			delete(sb.s, k)
		}
	}
	sb.mu.Unlock()

	var expired []*session
	for {
		sb.mu.Lock()
		if len(sb.reaped) == 0 {
			sb.reaped = nil
			sb.mu.Unlock()
			return expired
		}
		s := sb.reaped[0]
		sb.reaped = sb.reaped[1:]
		sb.mu.Unlock()
		expired = append(expired, s)
		if sb.removed != nil {
			sb.removed(s, SessionTimedOut)
		}
	}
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
