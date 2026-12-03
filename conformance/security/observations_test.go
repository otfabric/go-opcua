// SPDX-License-Identifier: MIT

package security

import (
	"context"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/conformkit"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// observed collects the events an observer is given.
type observed[E any] struct {
	mu sync.Mutex
	ev []E
}

func (o *observed[E]) add(e E) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.ev = append(o.ev, e)
}

// find returns the first event that match accepts.
func (o *observed[E]) find(match func(E) bool) (E, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, e := range o.ev {
		if match(e) {
			return e, true
		}
	}
	var zero E
	return zero, false
}

// TestSecurity_Observations: an ActivateSession that the server refuses
// because the user identity token is rejected (Bad_UserAccessDenied, Part 4
// §5.7.3) is observed on both sides, by the server as a rejected identity of
// type UserName and by the client as a refused ActivateSession, and the two
// events correlate by the SecureChannelId and the RequestHandle of the
// request. A session the server accepts is observed as created and activated
// under one observation id. No event was dropped.
func TestSecurity_Observations(t *testing.T) {
	var srvEvents observed[server.SecurityEvent]
	srv, url := conformkit.NewServer(t, secureServerOpts(t,
		server.EnableAuthMode(ua.UserTokenTypeUserName),
		server.WithUsernameValidator(userValidator),
		server.WithSecurityObserver(server.SecurityObserverFunc(srvEvents.add), server.SecurityObserverOptions{}),
	)...)
	ep := endpointFor(t, url, ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt)

	var refusedEvents observed[opcua.ClientSecurityEvent]
	_, err := dialClient(t, url, append(secureClientOpts(t, ep, ua.UserTokenTypeUserName),
		opcua.AuthUsername("alice", "wrong"),
		opcua.WithSecurityObserver(opcua.ClientSecurityObserverFunc(refusedEvents.add), 0))...)
	require.ErrorIs(t, err, ua.StatusBadUserAccessDenied)

	var refused opcua.ClientSecurityEvent
	eventually(t, func() bool {
		var ok bool
		refused, ok = refusedEvents.find(func(e opcua.ClientSecurityEvent) bool {
			return e.Kind == opcua.SecurityEventActivateSessionRefused
		})
		return ok
	}, "the client observes the refused ActivateSession")
	require.Equal(t, ua.StatusBadUserAccessDenied, refused.Status)
	require.Equal(t, "ActivateSession", refused.Service)
	require.NotZero(t, refused.Keys.SecureChannelID)
	require.NotZero(t, refused.Keys.RequestHandle)

	var rejected server.SecurityEvent
	eventually(t, func() bool {
		var ok bool
		rejected, ok = srvEvents.find(func(e server.SecurityEvent) bool {
			return e.Kind == server.SecurityIdentityRejected &&
				e.Keys.SecureChannelID == refused.Keys.SecureChannelID &&
				e.Keys.RequestHandle == refused.Keys.RequestHandle
		})
		return ok
	}, "the server observes the rejected identity of the same request")
	require.Equal(t, ua.StatusBadUserAccessDenied, rejected.Status)
	require.Equal(t, ua.UserTokenTypeUserName, rejected.IdentityType)
	require.Equal(t, ua.SecurityPolicyURIBasic256Sha256, rejected.SecurityPolicyURI)
	require.Equal(t, ua.MessageSecurityModeSignAndEncrypt, rejected.SecurityMode)

	var acceptedEvents observed[opcua.ClientSecurityEvent]
	c := newClient(t, url, append(secureClientOpts(t, ep, ua.UserTokenTypeUserName),
		opcua.AuthUsername("alice", "wonderland"),
		opcua.WithSecurityObserver(opcua.ClientSecurityObserverFunc(acceptedEvents.add), 0))...)
	_, err = c.ReadValue(context.Background(), ua.NewNumericNodeID(0, id.ServerServerStatusState))
	require.NoError(t, err)
	eventually(t, func() bool {
		activated, ok := srvEvents.find(func(e server.SecurityEvent) bool { return e.Kind == server.SecuritySessionActivated })
		if !ok || activated.Keys.Session == 0 {
			return false
		}
		_, ok = srvEvents.find(func(e server.SecurityEvent) bool {
			return e.Kind == server.SecuritySessionCreated && e.Keys.Session == activated.Keys.Session
		})
		return ok
	}, "the server observes the accepted session as created and activated under one observation id")

	require.Zero(t, c.SecurityEventsDropped())
	require.Zero(t, srv.SecurityEventsDropped())
}
