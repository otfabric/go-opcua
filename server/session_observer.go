// SPDX-License-Identifier: MIT

package server

import (
	"net"
	"slices"
	"sync"
	"time"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// SessionObserver is told about client connections and sessions as they
// begin and end, for logging and auditing in the application. Set it with
// [WithSessionObserver].
//
// The methods are called after the event, one at a time and in the order of
// the events, on a goroutine of the server: not where the event happens, so a
// method that is slow holds up no connection, session or request. What they
// are told is what was so when the event happened. While a call does not
// return, the calls that follow wait: at most 64 calls of OnRejected and 64
// of the other methods, besides the one that runs. One that does not fit is
// not made and is counted ([LimitRejectionNotReported],
// [LimitSessionEventNotReported]). When the server closes, it waits at most
// 5 s for those that wait; the events after that are not reported. A panicking method
// is recovered and logged, and does not affect the connection or the session.
// Embed [BaseSessionObserver] to implement only some of the methods.
type SessionObserver interface {
	// OnConnectionOpened is called when a client connection completed the
	// transport handshake (Hello/Acknowledge, Part 6 §7.1.3), for opc.tcp,
	// reverse and opc.wss connections. opc.https has no connections.
	OnConnectionOpened(remote net.Addr)

	// OnConnectionClosed is called after that connection ended, by either
	// side, after it was open for duration.
	OnConnectionClosed(remote net.Addr, duration time.Duration)

	// OnSessionActivated is called after a successful ActivateSession
	// (Part 4 §5.7.3), the first one of a session and every later one
	// (info.Reactivated), e.g. when the client moves the session to a new
	// secure channel after a reconnect.
	OnSessionActivated(info SessionInfo)

	// OnSessionClosed is called after an activated session ended, and after
	// OnSessionActivated of its activations. A session that was created but
	// never activated is not reported, nor one that ended before its
	// activation was reported.
	OnSessionClosed(info SessionInfo, reason SessionCloseReason)

	// OnRejected is called when the server refused a client's
	// OpenSecureChannel (e.g. an untrusted application certificate),
	// CreateSession or ActivateSession (e.g. a wrong password or a token
	// type no endpoint offers). A request the server cannot decrypt or
	// verify is not reported.
	OnRejected(r Rejection)
}

// BaseSessionObserver implements [SessionObserver] with methods that do
// nothing. Embed it to implement only the methods of interest; it keeps an
// observer compiling when methods are added to the interface.
type BaseSessionObserver struct{}

func (BaseSessionObserver) OnConnectionOpened(net.Addr)                     {}
func (BaseSessionObserver) OnConnectionClosed(net.Addr, time.Duration)      {}
func (BaseSessionObserver) OnSessionActivated(SessionInfo)                  {}
func (BaseSessionObserver) OnSessionClosed(SessionInfo, SessionCloseReason) {}
func (BaseSessionObserver) OnRejected(Rejection)                            {}

// SessionInfo describes a session for a [SessionObserver]. Every call gets
// its own copy, which the observer may keep; ID is shared with the server and
// must not be modified.
type SessionInfo struct {
	// ID is the SessionId (CreateSession).
	ID *ua.NodeID
	// Name is the SessionName the client chose (CreateSession).
	Name string
	// Client describes the client application (CreateSession
	// ClientDescription): ApplicationName, ApplicationURI, ProductURI.
	Client *ua.ApplicationDescription
	// EndpointURL is the endpoint the client asked for (CreateSession).
	EndpointURL string
	// RemoteAddr is the address of the client on the secure channel of the
	// last activation; nil over opc.https.
	RemoteAddr net.Addr
	// SecurityPolicyURI and SecurityMode are those of that secure channel.
	SecurityPolicyURI string
	SecurityMode      ua.MessageSecurityMode
	// IdentityType is the kind of user identity token of the last
	// activation, and User the user it names: the user name, the subject of
	// an X.509 user certificate, or empty (anonymous, issued token).
	IdentityType ua.UserTokenType
	User         string
	// Created is when the session was created, Activated when it was last
	// activated.
	Created   time.Time
	Activated time.Time
	// Reactivated is set for an ActivateSession of a session that was
	// activated before.
	Reactivated bool
}

// SessionCloseReason tells why a session ended.
type SessionCloseReason int

const (
	// SessionClosedByClient: the client called CloseSession (Part 4 §5.7.4).
	SessionClosedByClient SessionCloseReason = iota + 1
	// SessionTimedOut: the client did not use the session within its
	// revised session timeout (Part 4 §5.7.2), e.g. because its connection
	// was lost and it did not come back.
	SessionTimedOut
	// SessionClosedByServer: the server shut down, or it was full and closed
	// the session to make room for a new one: the session's secure channel
	// had closed and its client had not come back (WithMaxSessions), or the
	// user identity token of the session expired and its endpoint does not
	// offer the Anonymous one (Part 4 §7.40.6). A session that was not
	// activated and is closed for a new one (WithMaxSessions,
	// WithMaxUnactivatedSessionsPerChannel) ends for this reason too, in the
	// diagnostics and the audit events; the SessionObserver is not told
	// about sessions that were never activated.
	SessionClosedByServer
)

func (r SessionCloseReason) String() string {
	switch r {
	case SessionClosedByClient:
		return "closed by client"
	case SessionTimedOut:
		return "timed out"
	case SessionClosedByServer:
		return "closed by server"
	}
	return "unknown"
}

// WithSessionObserver sets the observer of client connections and sessions
// (nil: none). See [SessionObserver].
func WithSessionObserver(o SessionObserver) Option {
	return func(s *serverConfig) error {
		s.sessionObserver = o
		return nil
	}
}

// sessionObs is what a session keeps for the session observer. It does not
// depend on the server diagnostics, which can be switched off.
type sessionObs struct {
	mu   sync.Mutex
	info SessionInfo
	// reported: an activation was reported to the session observer;
	// ended: the session ended. The reports are queued with mu held, so that
	// the one of the end follows those of the activations.
	reported, ended bool
}

// describe records the CreateSession description of the session.
func (o *sessionObs) describe(id *ua.NodeID, req *ua.CreateSessionRequest) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.info.ID = id
	o.info.Name = req.SessionName
	o.info.Client = req.ClientDescription
	o.info.EndpointURL = req.EndpointURL
}

// activate records an activation over sc with the identity tok, and queues
// its report with report, when not nil, unless the session ended already.
func (o *sessionObs) activate(sc *uasc.SecureChannel, tok ua.IdentityToken, reactivated bool, at time.Time, report func(SessionInfo)) SessionInfo {
	o.mu.Lock()
	defer o.mu.Unlock()
	if sc != nil {
		o.info.RemoteAddr = sc.RemoteAddr()
		o.info.SecurityPolicyURI = sc.SecurityPolicyURI()
		o.info.SecurityMode = sc.SecurityMode()
	}
	o.info.User, _ = userOf(tok)
	o.info.IdentityType = tokenTypeOf(tok)
	o.info.Activated = at
	o.info.Reactivated = reactivated
	if report != nil && !o.ended {
		o.reported = true
		report(o.info.clone())
	}
	return o.info.clone()
}

// end records the end of the session, and queues its report with report when
// an activation was reported.
func (o *sessionObs) end(report func(SessionInfo)) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.ended = true
	if o.reported {
		report(o.info.clone())
	}
}

// snapshot returns a copy of the info.
func (o *sessionObs) snapshot() SessionInfo {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.info.clone()
}

// clone returns a copy of i that shares no mutable data with i but the ID.
func (i SessionInfo) clone() SessionInfo {
	if i.Client != nil {
		c := *i.Client
		if c.ApplicationName != nil {
			name := *c.ApplicationName
			c.ApplicationName = &name
		}
		c.DiscoveryURLs = slices.Clone(c.DiscoveryURLs)
		i.Client = &c
	}
	return i
}

// The observe methods have the session observer, if there is one, called
// later and in order (observerCalls), with what was so when the event
// happened. A panic in it is recovered and logged, as is a call that ends the
// goroutine (runtime.Goexit); the next call is made by another goroutine. A
// call that does not fit is counted (LimitSessionEventNotReported).

func (s *Server) observeConnectionOpened(remote net.Addr) {
	if o := s.cfg.sessionObserver; o != nil {
		s.observe("OnConnectionOpened", func() { o.OnConnectionOpened(remote) })
	}
}

func (s *Server) observeConnectionClosed(remote net.Addr, opened time.Time) {
	if o := s.cfg.sessionObserver; o != nil {
		d := time.Since(opened)
		s.observe("OnConnectionClosed", func() { o.OnConnectionClosed(remote, d) })
	}
}

func (s *Server) observeSessionActivated(sc *uasc.SecureChannel, sess *session, reactivated bool) {
	tok, _ := sess.identity()
	var report func(SessionInfo)
	if o := s.cfg.sessionObserver; o != nil {
		report = func(info SessionInfo) { s.observe("OnSessionActivated", func() { o.OnSessionActivated(info) }) }
	}
	sess.obs.activate(sc, tok, reactivated, time.Now(), report)
}

// observeSessionClosed reports the end of a session whose activation was
// reported: a session that ended before is reported by neither.
func (s *Server) observeSessionClosed(sess *session, reason SessionCloseReason) {
	if o := s.cfg.sessionObserver; o != nil {
		sess.obs.end(func(info SessionInfo) { s.observe("OnSessionClosed", func() { o.OnSessionClosed(info, reason) }) })
	}
}

// observe queues the call of the SessionObserver method.
func (s *Server) observe(method string, call func()) {
	if !s.observerQ.add(observeSession, func() {
		returned := false
		defer s.observed(method, &returned)
		call()
		returned = true
	}) {
		s.limitHit(limSessionEventNotReported, "", 1)
	}
}

// observed recovers and logs a panic of the SessionObserver method, and logs
// a call of it that ended the goroutine (runtime.Goexit), whose consequences
// the caller takes care of. It is deferred by the call.
func (s *Server) observed(method string, returned *bool) {
	if r := recover(); r != nil {
		logPanic(s.cfg.logger, "calling SessionObserver."+method, r)
	} else if !*returned {
		s.cfg.logger.Error("SessionObserver." + method + " ended its goroutine (runtime.Goexit)")
	}
}
