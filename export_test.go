// SPDX-License-Identifier: MIT

package opcua

import (
	"bytes"
	"context"
	"slices"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-opcua/internal/mdns"
	"github.com/otfabric/go-opcua/internal/receipt"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
	"github.com/otfabric/go-opcua/uasc"
)

// Testing helpers exported only to external tests (package opcua_test).

func (c *Client) TestingRecreateSubscription(ctx context.Context, id uint32) error {
	_, err := c.recreateSubscription(ctx, id)
	return err
}

// TestingRecreateDelete is recreateDelete, without the client's subMux as
// recreateSubscription calls it.
func (s *Subscription) TestingRecreateDelete(ctx context.Context) error {
	return s.recreateDelete(ctx)
}

// TestingRecreateCreate is recreateCreate, without the client's subMux as
// recreateSubscription calls it.
func (s *Subscription) TestingRecreateCreate(ctx context.Context) error {
	return s.recreateCreate(ctx)
}

func (c *Client) TestingRefetchEndpoints(ctx context.Context) error {
	_, err := c.refetchEndpoints(ctx)
	return err
}

// TestingConfiguredUserToken returns the user identity token of the client
// configuration, which every session of the client shares.
func (c *Client) TestingConfiguredUserToken() any {
	return c.cfg.session.UserIdentityToken
}

// TestingSessionConfig returns the session configuration of the client.
func (c *Client) TestingSessionConfig() *uasc.SessionConfig {
	return c.cfg.session
}

// TestingInjectChannelError hands err to the connection monitor as if the
// secure channel had reported it.
func (c *Client) TestingInjectChannelError(err error) {
	c.secureChannelErrors() <- err
}

// TestingHoldInstall is TestingInjectChannelError that keeps the next channel
// of opc.https, once its certificates are checked, from becoming that of the
// client until release is called. checked reports whether it waits for that,
// and changing whether a SetTrustList does.
func (c *Client) TestingHoldInstall(err error) (checked, changing func() bool, release func()) {
	old := c.peer.Load()
	// The monitor needs connMu to wait for the error: hold it once the monitor has
	// taken the error.
	for taken := false; !taken; {
		c.connMu.Lock()
		c.sechanErr <- err
		select {
		case err = <-c.sechanErr:
			c.connMu.Unlock()
			time.Sleep(time.Millisecond)
		default:
			taken = true
		}
	}
	checked = func() bool { p := c.peer.Load(); return p != old && bytes.Equal(p.pc.Certificate, old.pc.Certificate) }
	changing = func() bool {
		if c.trustMu.TryRLock() {
			c.trustMu.RUnlock()
			return false
		}
		return true
	}
	return checked, changing, c.connMu.Unlock
}

// TestingSessionAuthToken returns the authentication token of the active
// session, nil without one.
func (c *Client) TestingSessionAuthToken() *ua.NodeID {
	if s := c.Session(); s != nil {
		return s.resp.AuthenticationToken
	}
	return nil
}

// TestingSubscriptionGeneration returns the count of subscriptions
// registered so far.
func (c *Client) TestingSubscriptionGeneration() uint64 {
	c.subMux.RLock()
	defer c.subMux.RUnlock()
	return c.subGen
}

// TestingMarkSubscriptionsBrokenSince is markSubscriptionsBrokenSince.
func (c *Client) TestingMarkSubscriptionsBrokenSince(gen uint64) int {
	return c.markSubscriptionsBrokenSince(gen)
}

// TestingSetItemServerID makes the monitored item the caller knows by id
// known to the server by serverID, as a recreation does.
func (s *Subscription) TestingSetItemServerID(id, serverID uint32) {
	s.itemsMu.Lock()
	defer s.itemsMu.Unlock()
	s.items[id].serverID = serverID
}

// TestingRestoreTriggering is restoreTriggering.
func (s *Subscription) TestingRestoreTriggering(ctx context.Context) error {
	s.c.subMux.Lock()
	defer s.c.subMux.Unlock()
	return s.restoreTriggering(ctx)
}

// TestingTriggers returns the triggering links the subscription records:
// triggering item -> items to report, by the ids the caller knows them by.
func (s *Subscription) TestingTriggers() map[uint32][]uint32 {
	s.itemsMu.Lock()
	defer s.itemsMu.Unlock()
	out := map[uint32][]uint32{}
	for trigger, links := range s.triggers {
		for id := range links {
			out[trigger] = append(out[trigger], id)
		}
		slices.Sort(out[trigger])
	}
	return out
}

// TestingPublishHook makes fn send the Publish requests of c: send sends one
// with the acknowledgements given on the wire. The Publish requests of other
// clients go on the wire as usual. The returned func removes the hook.
func TestingPublishHook(c *Client, fn func(ctx context.Context, send func(acks []*ua.SubscriptionAcknowledgement) (*ua.PublishResponse, error), acks []*ua.SubscriptionAcknowledgement) (*ua.PublishResponse, error)) (restore func()) {
	hook := func(ctx context.Context, cl *Client, acks []*ua.SubscriptionAcknowledgement) (*ua.PublishResponse, error) {
		if cl != c {
			return cl.sendPublishRequestOnWire(ctx, acks)
		}
		// What send returns is received when fn returns it, not before.
		sendCtx := receipt.With(ctx, receipt.Options{})
		send := func(a []*ua.SubscriptionAcknowledgement) (*ua.PublishResponse, error) {
			return c.sendPublishRequestOnWire(sendCtx, a)
		}
		return fn(ctx, send, acks)
	}
	prev := publishRequestFn.Swap(&hook)
	return func() { publishRequestFn.Store(prev) }
}

// TestingForgetSubscription removes the subscription id from the client, as
// Cancel does once the server has deleted it, without a request.
func (c *Client) TestingForgetSubscription(id uint32) {
	c.subMux.Lock()
	defer c.subMux.Unlock()
	c.forgetSubscriptionNeedsSubMuxLock(context.Background(), id)
}

// TestingPublishReturnHook calls fn with every response to a Publish request
// of c that was received on the wire, before the goroutine that sent the
// request gets it. The returned func removes the hook.
func TestingPublishReturnHook(c *Client, fn func(ctx context.Context, res *ua.PublishResponse)) (restore func()) {
	hook := func(ctx context.Context, cl *Client, acks []*ua.SubscriptionAcknowledgement) (*ua.PublishResponse, error) {
		res, err := cl.sendPublishRequestOnWire(ctx, acks)
		if cl == c && err == nil {
			fn(ctx, res)
		}
		return res, err
	}
	prev := publishRequestFn.Swap(&hook)
	return func() { publishRequestFn.Store(prev) }
}

// deliverPublishResponse processes res as the response to a Publish request
// that was sent in the session of the client with the pending
// acknowledgements.
func (c *Client) deliverPublishResponse(ctx context.Context, res *ua.PublishResponse) (orphan uint32) {
	c.subMux.Lock()
	acks := c.pendingAcks
	c.pendingAcks = []*ua.SubscriptionAcknowledgement{}
	c.subMux.Unlock()
	return c.deliverPublishResponseOf(ctx, res, c.Session(), acks)
}

// deliverPublishResponseOf is deliverPublishResponse for a request sent in
// session sentIn with the acknowledgements acks.
func (c *Client) deliverPublishResponseOf(ctx context.Context, res *ua.PublishResponse, sentIn *Session, acks []*ua.SubscriptionAcknowledgement) (orphan uint32) {
	p := &receivedPublish{sentIn: new(atomic.Pointer[Session]), acks: acks}
	p.sentIn.Store(sentIn)
	c.receivePublish(p, res)
	c.noteActivity(res)
	return c.deliverReceived(ctx, p)
}

// TestingActivateSession is ActivateSession without having the subscriptions
// recreated in s.
func (c *Client) TestingActivateSession(ctx context.Context, s *Session) error {
	_, err := c.activateSession(ctx, s)
	return err
}

// TestingRecoverSubscription has the connection monitor recreate the
// subscription id, if the client has it.
func (c *Client) TestingRecoverSubscription(id uint32) {
	c.subMux.RLock()
	sub := c.subs[id]
	c.subMux.RUnlock()
	if sub != nil {
		c.recreateSubscriptionLater(sub)
	}
}

// TestingTrustListClock makes now the clock of the validation against the
// trust list.
func TestingTrustListClock(now func() time.Time) Option {
	return func(cfg *Config) error {
		cfg.certValidator.now = now
		return nil
	}
}

// TestingIsSecurityFailure is isSecurityFailure.
func TestingIsSecurityFailure(err error) bool { return isSecurityFailure(err) }

// TestingRefetchAfter is refetchAfter.
func (c *Client) TestingRefetchAfter(err error) bool { return c.refetchAfter(err) }

// TestingRefetchServerCertificate is refetchServerCertificate; it returns the
// certificate the next connection uses.
func (c *Client) TestingRefetchServerCertificate(ctx context.Context) []byte {
	c.refetchServerCertificate(ctx)
	return c.cfg.sechan.RemoteCertificate
}

// TestingUseRefetched is useRefetched; it returns the certificate the next
// connection uses.
func (c *Client) TestingUseRefetched(eps []*ua.EndpointDescription) []byte {
	c.useRefetched(eps)
	return c.cfg.sechan.RemoteCertificate
}

// TestingDropCandidate is dropCandidate; it returns the certificate the next
// connection uses.
func (c *Client) TestingDropCandidate() []byte {
	c.dropCandidate()
	return c.cfg.sechan.RemoteCertificate
}

// TestingUseRefetchedEndpoints makes eps the endpoints the next CreateSession
// is compared with.
func (c *Client) TestingUseRefetchedEndpoints(eps []*ua.EndpointDescription) {
	c.useRefetchedEndpoints(eps)
}

// TestingSetID gives the subscription another id, as a recreation does.
func (s *Subscription) TestingSetID(id uint32) { s.setID(id) }

// TestingDistrust makes the client trust no certificate, without closing the
// connection as SetTrustList does.
func (c *Client) TestingDistrust() {
	c.cfg.certValidator.trustedCerts, c.cfg.certValidator.trustedCertsList = nil, nil
}

// TestingHoldActivation holds the activation gate of the session as an
// activation in progress does, until release is called.
func (c *Client) TestingHoldActivation() (release func()) {
	s := c.Session()
	_ = s.activation.acquire(context.Background())
	return s.activation.release
}

// TestingBeforeRegister runs f when a recreated subscription is about to be
// registered.
func (c *Client) TestingBeforeRegister(f func()) {
	c.subMux.Lock()
	c.beforeRegister = f
	c.subMux.Unlock()
}

// TestingPublishingEnabled reports the publishing mode the subscription is
// recreated with.
func (s *Subscription) TestingPublishingEnabled() bool {
	s.paramsMu.Lock()
	defer s.paramsMu.Unlock()
	return !s.publishingDisabled
}

// TestingSetPublishingEnabled records the publishing mode as
// SetPublishingMode does.
func (s *Subscription) TestingSetPublishingEnabled(enabled bool) {
	s.setPublishingEnabled(s.id(), enabled)
}

// TestingOccupyID makes the client know a subscription by id, until free is
// called.
//
// The id is taken when a recreated subscription is about to be registered,
// so that the publish loop, which runs meanwhile, never sees the stand-in.
func (c *Client) TestingOccupyID(id uint32) (free func()) {
	other := &Subscription{c: c}
	c.subMux.Lock()
	c.beforeRegister = func() { c.subs[id] = other }
	c.subMux.Unlock()
	return func() {
		c.subMux.Lock()
		defer c.subMux.Unlock()
		c.beforeRegister = nil
		if c.subs[id] == other {
			delete(c.subs, id)
		}
	}
}

// TestingInSession reports whether the client has the subscription as one of
// the session in.
func (s *Subscription) TestingInSession(in *Session) bool { return s.session.Load() == in }

// TestingMaxRecoveryAttempts is maxRecoveryAttempts.
const TestingMaxRecoveryAttempts = maxRecoveryAttempts

// TestingRecoveryInterrupted is recoveryInterrupted.
func (c *Client) TestingRecoveryInterrupted(ctx context.Context, err error) bool {
	return c.recoveryInterrupted(ctx, err)
}

// TestingTokenDue makes it time to renew the issued token of the session.
func (c *Client) TestingTokenDue() {
	s := c.Session()
	s.renewal.Store(&tokenRenewal{token: s.renewal.Load().token, at: time.Now().Round(0)})
}

// TestingSessionToken returns the token of the IssuedTokenSource the session
// was activated with.
func (c *Client) TestingSessionToken() string {
	return string(c.Session().renewal.Load().token.data)
}

// TestingPolicyID returns the policy of the issued token of the configuration.
func (c *Client) TestingPolicyID() string {
	return c.cfg.session.UserIdentityToken.(*ua.IssuedIdentityToken).PolicyID
}

// TestingDropEphemeralKey forgets the ephemeral key of the server.
func (c *Client) TestingDropEphemeralKey() {
	s := c.Session()
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	s.serverEphemeralKey = nil
}

// TestingRenewToken renews the issued token of the session, which has an
// identity without a source.
func (c *Client) TestingRenewToken() bool {
	s := c.Session()
	return c.renewToken(context.Background(), s, s.renewal.Load())
}

// TestingNewNetworkBrowser is NewNetworkBrowser on a network of the test.
func TestingNewNetworkBrowser(conns []mdns.PacketConn, skipped []error, cfg NetworkBrowserConfig) (*NetworkBrowser, error) {
	return newNetworkBrowser(conns, skipped, cfg)
}

// TestingEvent hands the browser an event.
func (b *NetworkBrowser) TestingEvent(e mdns.Event) { b.onEvent(e) }

// TestingSetSessionCertificate sets the server certificate of the session.
func (c *Client) TestingSetSessionCertificate(der []byte) { c.Session().serverCertificate = der }

// TestingReverseListener returns the reverse connect listener of c, which it
// opens on first use.
func TestingReverseListener(ctx context.Context, c *Client) (*uacp.ReverseListener, error) {
	return c.reverseListener(ctx)
}
