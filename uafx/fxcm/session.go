// SPDX-License-Identifier: MIT

package fxcm

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
)

// ServerAddress is where a ConnectionManager reaches the server of an
// AutomationComponent (§9.2): the current values of the SelectionLists of a
// ServerAddressConf.
type ServerAddress struct {
	// Address is the DiscoveryUrl of the server.
	Address string
	// SecurityMode and SecurityPolicyURI select the endpoint; an empty
	// SecurityPolicyURI selects the best policy both support (§9.2).
	SecurityMode      ua.MessageSecurityMode
	SecurityPolicyURI string
	// ServerURI, when not empty, is the ApplicationUri the server must
	// have (§9.2).
	ServerURI string
}

func (c *Config) serverAddress(s *serverAddress) ServerAddress {
	return ServerAddress{
		Address:           s.conf.Address,
		SecurityMode:      s.conf.SecurityMode,
		SecurityPolicyURI: s.conf.SecurityPolicyURI,
		ServerURI:         s.conf.ServerURI,
	}
}

// Dialer opens a session to the server of a ServerAddress (§9.2, §13.2).
type Dialer interface {
	Dial(ctx context.Context, addr ServerAddress) (Session, error)
}

// Session is what the ConnectionManager needs of a session to a server
// (§13.1). Its methods are the OPC UA services of the same name; an error
// is a failure of the service, a StatusCode of a result is in the result.
// It must be safe for concurrent use.
type Session interface {
	NamespaceArray(ctx context.Context) ([]string, error)
	Read(ctx context.Context, req *ua.ReadRequest) (*ua.ReadResponse, error)
	Browse(ctx context.Context, req *ua.BrowseRequest) (*ua.BrowseResponse, error)
	TranslateBrowsePaths(ctx context.Context, req *ua.TranslateBrowsePathsToNodeIDsRequest) (*ua.TranslateBrowsePathsToNodeIDsResponse, error)
	Call(ctx context.Context, req *ua.CallMethodRequest) (*ua.CallMethodResult, error)
	Close(ctx context.Context) error
}

// ServerIdentity is the identity of the server a Session is connected to,
// the evidence of design §6.5 that a ConnectionManager with a Store keeps
// with its endpoint records and call intents.
type ServerIdentity struct {
	// ApplicationURI is the ApplicationUri of the server.
	ApplicationURI string
	// CertificateThumbprint is the SHA-1 thumbprint of the certificate of
	// the server (OPC 10000-6 §6.7.4) over a secured channel, nil over
	// SecurityMode None.
	CertificateThumbprint []byte
	// Authenticated reports that CertificateThumbprint is of the
	// certificate the secure channel was opened with, whose private key
	// the server proved it holds (OPC 10000-6 §6.7.4: the
	// OpenSecureChannel response is signed with it), and that
	// ApplicationURI is bound to it. Without it the identity is what the
	// server reported, which is evidence but not proof.
	Authenticated bool
}

// IdentifiedSession is a Session that knows the identity of its server.
// The sessions of ClientDialer are. Of another Session the Manager reads
// the ApplicationUri from Server.ServerArray (OPC 10000-5 §6.3.1): the
// identity the server reports, never authenticated, with no thumbprint.
// The records keep which of the two they have (design §6.5); certificate
// evidence that is unavailable is recorded as such, not left out.
type IdentifiedSession interface {
	Session
	ServerIdentity() ServerIdentity
}

// EncryptedSession is a Session that knows whether its channel is encrypted
// (opcua.Client.ChannelEncrypted). The sessions of ClientDialer are. The Manager sends
// a configuration with a credential, such as the password of a broker, over such a
// Session only, and only while it is: with another Session the connections fail with
// Bad_SecurityModeInsufficient before anything is sent.
type EncryptedSession interface {
	Session
	ChannelEncrypted() bool
}

// ClientDialer is the default Dialer: GetEndpoints on the Address, the
// endpoint opcua.SelectEndpoint selects for the SecurityMode and
// SecurityPolicyUri (§13.2.1), a check of the ServerUri against the
// ApplicationUri of the endpoint, and an opcua.Client with automatic
// reconnection and session recovery (CL-1). With a secured endpoint the
// client verifies that the server certificate is bound to that
// ApplicationUri.
//
// GetEndpoints is not secured. Without a ServerUri, which verifies the server
// (§9.2), the client therefore connects to the host of the Address, with the
// port and path of the EndpointUrl, and over a secured channel the certificate of
// the server has to be for that host (opcua.VerifyServerHostName),
// Bad_CertificateHostNameInvalid otherwise. With SecurityMode None, where nothing
// verifies the server, the host is that of the Address too.
type ClientDialer struct {
	// Options are the options of every client: the ApplicationURI of the
	// ConnectionManager (required for the ownership checks, §6.6.2), the
	// certificate and key, the user identity. The endpoint options are
	// added from the selected endpoint; its SecurityPolicy and SecurityMode
	// take precedence over those in Options.
	Options []opcua.Option
	// Certificate is the DER certificate given in Options, used to select
	// an endpoint whose policy can use it (opcua.SelectEndpoint).
	Certificate []byte
	// AuthType is the user token type of the identity in Options. Default
	// Anonymous.
	AuthType ua.UserTokenType
}

// Dial implements Dialer.
func (d *ClientDialer) Dial(ctx context.Context, addr ServerAddress) (Session, error) {
	eps, err := opcua.GetEndpoints(ctx, addr.Address, d.Options...)
	if err != nil {
		return nil, fmt.Errorf("fxcm: GetEndpoints %s: %w", addr.Address, err)
	}
	ep, err := opcua.SelectEndpoint(eps, addr.SecurityPolicyURI, addr.SecurityMode, d.Certificate)
	if err != nil {
		return nil, fmt.Errorf("fxcm: %s: no endpoint for %v %q: %w: %w", addr.Address, addr.SecurityMode, addr.SecurityPolicyURI, ua.StatusBadSecurityPolicyRejected, err)
	}
	if err := checkServerURI(addr, ep); err != nil {
		return nil, err
	}
	// The security of the endpoint is set last again: no option of the
	// application, such as opcua.InsecureNoSecurity for the servers of
	// SecurityMode None, makes it less.
	opts := slices.Concat([]opcua.Option{opcua.SecurityFromEndpoint(ep, d.AuthType)}, d.Options,
		[]opcua.Option{opcua.SecurityPolicy(ep.SecurityPolicyURI), opcua.SecurityMode(ep.SecurityMode)})
	if addr.ServerURI == "" {
		opts = append(opts, opcua.VerifyServerHostName())
	}
	c, err := opcua.NewClient(endpointURL(addr, ep), opts...)
	if err != nil {
		return nil, fmt.Errorf("fxcm: client for %s: %w", addr.Address, err)
	}
	if err := c.Connect(ctx); err != nil {
		_ = c.Close(context.WithoutCancel(ctx))
		return nil, fmt.Errorf("fxcm: connect %s: %w", addr.Address, err)
	}
	uri := ""
	if ep.Server != nil {
		uri = ep.Server.ApplicationURI
	}
	return &clientSession{c: c, peer: c, uri: uri}, nil
}

// endpointURL is the URL to connect to for the selected endpoint ep of addr. ep
// comes from GetEndpoints, which is not secured: the client goes to another host
// than that of the Address only when the ServerUri verifies the server it finds
// there, which takes a secured channel.
func endpointURL(addr ServerAddress, ep *ua.EndpointDescription) string {
	if addr.ServerURI != "" && ep.SecurityMode != ua.MessageSecurityModeNone {
		return ep.EndpointURL
	}
	u, err := url.Parse(ep.EndpointURL)
	a, aerr := url.Parse(addr.Address)
	if err != nil || aerr != nil || u.Host == "" {
		return addr.Address
	}
	if strings.EqualFold(u.Hostname(), a.Hostname()) {
		return ep.EndpointURL
	}
	host := strings.TrimSuffix(a.Host, ":"+a.Port())
	if p := u.Port(); p != "" {
		host += ":" + p
	}
	u.Host = host
	return u.String()
}

// peerSource is the part of an opcua.Client the identity is read from.
type peerSource interface {
	PeerCertificate() (opcua.PeerCertificate, bool)
}

// identityOf returns the ServerIdentity of the channel peer: authenticated
// only when the client opened its active channel with message security
// and validated the certificate of the server, bound to the ApplicationUri
// of the endpoint (OPC 10000-6 §6.2.2, §6.7.4). The endpoint the client
// selected is not that evidence: its Options may turn the validation off, and
// a reconnect opens another channel, possibly with a renewed certificate.
// Anything less is the identity the server reported (uri), with the
// thumbprint of the channel's certificate when it has one.
func identityOf(src peerSource, uri string) ServerIdentity {
	id := ServerIdentity{ApplicationURI: uri}
	pc, ok := src.PeerCertificate()
	if !ok || len(pc.Certificate) == 0 {
		return id
	}
	id.CertificateThumbprint = uapolicy.Thumbprint(pc.Certificate)
	if pc.Verified && pc.ApplicationURI != "" && pc.ApplicationURI == uri {
		id.Authenticated = true
	}
	return id
}

// checkServerURI checks the ServerUri of addr against the ApplicationUri of
// the selected endpoint (§9.2: a ServerUri that is not null verifies the
// server).
func checkServerURI(addr ServerAddress, ep *ua.EndpointDescription) error {
	if addr.ServerURI == "" {
		return nil
	}
	got := ""
	if ep.Server != nil {
		got = ep.Server.ApplicationURI
	}
	if got != addr.ServerURI {
		return fmt.Errorf("fxcm: %s is %q, not the ServerUri %q: %w", addr.Address, got, addr.ServerURI, ua.StatusBadServerURIInvalid)
	}
	return nil
}

// clientSession is a Session of an opcua.Client.
type clientSession struct {
	c    *opcua.Client
	peer peerSource
	uri  string // the ApplicationUri of the selected endpoint
}

// ServerIdentity implements IdentifiedSession: the identity of the peer of
// the client's active secure channel, read anew at every call
// (identityOf).
func (s *clientSession) ServerIdentity() ServerIdentity { return identityOf(s.peer, s.uri) }

func (s *clientSession) NamespaceArray(ctx context.Context) ([]string, error) {
	return s.c.NamespaceArray(ctx)
}

func (s *clientSession) Read(ctx context.Context, req *ua.ReadRequest) (*ua.ReadResponse, error) {
	return s.c.Read(ctx, req)
}

func (s *clientSession) Browse(ctx context.Context, req *ua.BrowseRequest) (*ua.BrowseResponse, error) {
	return s.c.Browse(ctx, req)
}

func (s *clientSession) TranslateBrowsePaths(ctx context.Context, req *ua.TranslateBrowsePathsToNodeIDsRequest) (*ua.TranslateBrowsePathsToNodeIDsResponse, error) {
	return s.c.TranslateBrowsePathsToNodeIDs(ctx, req)
}

func (s *clientSession) Call(ctx context.Context, req *ua.CallMethodRequest) (*ua.CallMethodResult, error) {
	return s.c.Call(ctx, req)
}

// ChannelEncrypted implements EncryptedSession.
func (s *clientSession) ChannelEncrypted() bool { return s.c.ChannelEncrypted() }

func (s *clientSession) Close(ctx context.Context) error { return s.c.Close(ctx) }

// pool holds one session per ServerAddress, shared by the runs and the
// monitor (design §5.1). A session that failed is dropped, so that the next
// use dials again.
type pool struct {
	dialer Dialer

	mu       sync.Mutex
	sessions map[ServerAddress]*pooled
	closed   bool
}

type pooled struct {
	ready chan struct{}
	s     Session
	err   error
	// ended says that the context of the caller that dialed ended: err is of
	// that caller alone.
	ended bool
}

func newPool(d Dialer) *pool {
	return &pool{dialer: d, sessions: map[ServerAddress]*pooled{}}
}

// get returns the session of addr, dialing it when there is none. Callers
// that ask while a dial is in progress wait for it, and dial themselves when it
// failed because the context of the caller that dialed ended.
func (p *pool) get(ctx context.Context, addr ServerAddress) (Session, error) {
	s, _, err := p.reuse(ctx, addr)
	return s, err
}

// reuse is get, and reports whether the session was dialed before this
// call: such a session may have gone with its server while it was idle.
func (p *pool) reuse(ctx context.Context, addr ServerAddress) (Session, bool, error) {
	for {
		s, dialed, again, err := p.use(ctx, addr)
		if !again {
			return s, dialed, err
		}
	}
}

// use is reuse, with again when the dial it waited for tells nothing about addr.
func (p *pool) use(ctx context.Context, addr ServerAddress) (s Session, dialed, again bool, err error) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, false, false, managerError(ua.StatusBadShutdown, "the ConnectionManager is closed")
	}
	e := p.sessions[addr]
	if e == nil {
		e = &pooled{ready: make(chan struct{})}
		p.sessions[addr] = e
		p.mu.Unlock()
		e.s, e.err = p.dialer.Dial(ctx, addr)
		e.ended = e.err != nil && ctx.Err() != nil
		p.mu.Lock()
		closed := p.closed
		if e.err != nil || closed {
			if p.sessions[addr] == e {
				delete(p.sessions, addr)
			}
		}
		p.mu.Unlock()
		close(e.ready)
		if closed && e.err == nil {
			_ = e.s.Close(context.WithoutCancel(ctx))
			return nil, false, false, managerError(ua.StatusBadShutdown, "the ConnectionManager is closed")
		}
		return e.s, false, false, e.err
	}
	p.mu.Unlock()
	select {
	case <-e.ready:
	case <-ctx.Done():
		return nil, false, false, ctx.Err()
	}
	return e.s, true, e.ended, e.err
}

// drop closes s and forgets it, if it is still the session of addr.
func (p *pool) drop(ctx context.Context, addr ServerAddress, s Session) {
	p.mu.Lock()
	e := p.sessions[addr]
	if e == nil || e.s != s {
		p.mu.Unlock()
		return
	}
	delete(p.sessions, addr)
	p.mu.Unlock()
	_ = s.Close(context.WithoutCancel(ctx))
}

// close closes all sessions; get fails afterwards.
func (p *pool) close(ctx context.Context) {
	p.mu.Lock()
	p.closed = true
	all := p.sessions
	p.sessions = map[ServerAddress]*pooled{}
	p.mu.Unlock()
	for _, e := range all {
		<-e.ready
		if e.err == nil {
			_ = e.s.Close(ctx)
		}
	}
}
