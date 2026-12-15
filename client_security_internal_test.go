// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
)

// collected returns a client of the options with an observer, and what the
// observer got once the client is closed.
func observedClient(t *testing.T, opts ...Option) (*Client, func() []ClientSecurityEvent) {
	t.Helper()
	var got []ClientSecurityEvent
	c, err := NewClient("opc.tcp://example.com:4840", append([]Option{
		InsecureNoSecurity(),
		WithSecurityObserver(ClientSecurityObserverFunc(func(e ClientSecurityEvent) { got = append(got, e) }), 0),
	}, opts...)...)
	require.NoError(t, err)
	return c, func() []ClientSecurityEvent {
		require.NoError(t, c.Close(context.Background()))
		return got
	}
}

// TestClientSecurityRecoveryGap: the notification messages a reconnect finds
// missing from the retransmission queue of the server are reported as lost.
func TestClientSecurityRecoveryGap(t *testing.T) {
	t.Parallel()
	c, events := observedClient(t)
	sub := withQueue(&Subscription{SubscriptionID: 99, nextSeq: 5})
	rr, _ := c.sendRepublishRequests(context.Background(), sub, []uint32{3, 8, 7})
	require.True(t, rr.gapDetected)
	got := events()
	require.Len(t, got, 1)
	e := got[0]
	require.Equal(t, SecurityEventNotificationsLost, e.Kind)
	require.Equal(t, uint32(99), e.Keys.SubscriptionID)
	require.Equal(t, uint32(5), e.FirstSequenceNumber)
	require.Equal(t, uint32(6), e.LastSequenceNumber)
	require.Equal(t, "opc.tcp://example.com:4840", e.EndpointURL)
}

// TestFirstAvailableAfter: the first sequence number after the next one, in
// serial number order.
func TestFirstAvailableAfter(t *testing.T) {
	t.Parallel()
	require.Equal(t, uint32(7), firstAvailableAfter([]uint32{3, 8, 7}, 5))
	require.Equal(t, uint32(1), firstAvailableAfter([]uint32{0xfffffffe, 1}, 0xffffffff))
	require.Equal(t, uint32(6), firstAvailableAfter([]uint32{1, 2}, 5), "none after: the next one")
}

// TestClientSecurityReverseFilter: a ReverseHello the listener of the client
// refuses is reported; one it admits is not.
func TestClientSecurityReverseFilter(t *testing.T) {
	t.Parallel()
	c, events := observedClient(t, ReverseConnect("127.0.0.1:0", ReverseServerURI("urn:expected")))
	require.NoError(t, c.filterReverseHello(&uacp.ReverseHello{ServerURI: "urn:expected"}))
	require.ErrorIs(t, c.filterReverseHello(&uacp.ReverseHello{ServerURI: "urn:unexpected"}), ua.StatusBadServerURIInvalid)
	got := events()
	require.Len(t, got, 1)
	require.Equal(t, SecurityEventReverseConnectRefused, got[0].Kind)
	require.Equal(t, ua.StatusBadServerURIInvalid, got[0].Status)
	require.Equal(t, "urn:unexpected", got[0].ServerURI)
}

// TestClientSecurityNothingConfigured: without an observer nothing is built
// and nothing is allocated.
func TestClientSecurityNothingConfigured(t *testing.T) {
	c, err := NewClient("opc.tcp://example.com:4840", InsecureNoSecurity())
	require.NoError(t, err)
	require.Nil(t, c.secq)
	require.Zero(t, c.SecurityEventsDropped())
	hdr := &ua.ResponseHeader{ServiceResult: ua.StatusBadUserAccessDenied}
	require.Zero(t, testing.AllocsPerRun(100, func() {
		c.observeCertificate(nil, false, nil)
		c.observeChannelRefused(nil, nil)
		c.observeRefused(SecurityEventServiceRefused, "Read", nil, nil, hdr)
		c.observeLost(1, 2, 2, "")
		c.observeReverseRefused(nil, nil, nil)
	}))
	require.NoError(t, c.Close(context.Background()))
}

// TestRefusalStatus: the status of an error, Bad_SecurityChecksFailed for
// one without; certificateThumbprint of nothing is empty.
func TestRefusalStatus(t *testing.T) {
	t.Parallel()
	require.Equal(t, ua.StatusBadCertificateUntrusted, refusalStatus(ua.StatusBadCertificateUntrusted))
	require.Equal(t, ua.StatusBadSecurityChecksFailed, refusalStatus(context.Canceled))
	require.Empty(t, certificateThumbprint(nil))
	require.True(t, securityRefusal(ua.StatusBadUserAccessDenied))
	require.False(t, securityRefusal(ua.StatusBadInternalError))
}
