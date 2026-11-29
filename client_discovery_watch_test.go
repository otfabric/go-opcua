// SPDX-License-Identifier: MIT

package opcua_test

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// script answers the first request with the first of answers and so on, and
// every further one with the last. A nil answer is a ServiceFault.
func script(calls *atomic.Int32, answers ...func(r ua.Request) ua.Response) server.Handler {
	return func(_ context.Context, _ *uasc.SecureChannel, r ua.Request, _ uint32) (ua.Response, error) {
		n := int(calls.Add(1)) - 1
		if a := answers[min(n, len(answers)-1)]; a != nil {
			return a(r), nil
		}
		return nil, ua.StatusBadServerTooBusy
	}
}

func uris(servers []*ua.ApplicationDescription) []string {
	out := []string{}
	for _, s := range servers {
		out = append(out, s.ApplicationURI)
	}
	return out
}

// TestWatchServers: the ConformanceUnit Discovery Client Find Servers Dynamic
// of OPC 10000-7, "Detect new Servers after an initial FindServers Service
// call". The discovery server is asked again and its new servers are
// reported, once; a response without one is not.
func TestWatchServers(t *testing.T) {
	t.Parallel()
	answer := func(uris ...string) func(r ua.Request) ua.Response {
		return func(r ua.Request) ua.Response {
			res := &ua.FindServersResponse{ResponseHeader: okHeader(r)}
			for i, u := range uris {
				res.Servers = append(res.Servers, &ua.ApplicationDescription{
					ApplicationURI:  u,
					ApplicationName: ua.NewLocalizedText(u),
					DiscoveryURLs:   []string{fmt.Sprintf("opc.tcp://host:%d", i)},
				})
			}
			return res
		}
	}
	var calls atomic.Int32
	_, url := newScriptedServer(t, map[uint16]server.Handler{
		id.FindServersRequestEncodingDefaultBinary: script(&calls,
			nil,                          // 1: an error before the initial call succeeds
			answer("urn:lds", "urn:a"),   // 2: initial
			answer("urn:a", "urn:lds"),   // 3: another order
			nil,                          // 4: an error
			answer("urn:lds"),            // 5: urn:a is gone
			answer("urn:lds", "urn:lds"), // 6: a second record
			answer("urn:b", "urn:b", "urn:a", "urn:lds"), // 7
			answer("urn:b", "urn:lds", "urn:c"),          // 8
		),
	})
	ctx, cancel := watchCtx(t)
	var errs []error
	var got []opcua.ServersChange
	var at []int32
	for c, err := range opcua.WatchServers(ctx, url, time.Millisecond) {
		if err != nil {
			errs = append(errs, err)
			continue
		}
		got, at = append(got, c), append(at, calls.Load())
		if len(got) == 3 {
			cancel()
		}
	}
	require.Equal(t, []int32{2, 7, 8}, at, "the calls that brought a new server")
	require.Equal(t, []string{"urn:lds", "urn:a"}, uris(got[0].Servers))
	require.Empty(t, got[0].New)
	require.Equal(t, []string{"urn:b", "urn:b", "urn:a", "urn:lds"}, uris(got[1].Servers))
	require.Equal(t, []string{"urn:b", "urn:a"}, uris(got[1].New))
	require.Equal(t, []string{"urn:c"}, uris(got[2].New))
	require.Equal(t, int32(8), calls.Load(), "no call after ctx is done")
	require.Len(t, errs, 3)
	require.ErrorIs(t, errs[0], ua.StatusBadServerTooBusy)
	require.ErrorIs(t, errs[1], ua.StatusBadServerTooBusy)
	require.ErrorIs(t, errs[2], context.Canceled)
}

// TestWatchEndpoints: the ConformanceUnit Discovery Client Get Endpoints
// Dynamic of OPC 10000-7, "Detect changes to the Endpoints after an initial
// GetEndpoints Service call", with the responses of two servers: the one
// behind the DiscoveryEndpoint is replaced by one with another configuration.
func TestWatchEndpoints(t *testing.T) {
	t.Parallel()
	proxy := testutil.NewChaosProxy(t, "", 1)
	first := newProxiedServer(t, proxy, nil)
	p, err := testpki.Get()
	require.NoError(t, err)
	second := startScriptedServer(t, nil,
		server.EndPoint("localhost", proxy.Port()), server.ListenOn("localhost:0"),
		server.Certificate(p.ServerCert),
		server.PrivateKey(p.ServerKey),
		server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSign))
	proxy.SetBackend(first)

	ctx, _ := watchCtx(t)
	var got []opcua.EndpointsChange
	for c, err := range opcua.WatchEndpoints(ctx, proxy.EndpointURL(), time.Millisecond) {
		require.NoError(t, err)
		got = append(got, c)
		if len(got) == 2 {
			break
		}
		proxy.SetBackend(fmt.Sprintf("localhost:%d", second.Port()))
	}
	require.Len(t, got, 2)
	require.Len(t, got[0].Endpoints, 1)
	require.Empty(t, got[0].Added)
	require.Empty(t, got[0].Removed)
	require.Len(t, got[1].Endpoints, 2)
	require.Equal(t, got[1].Endpoints, got[1].Added, "the endpoints as they are now: both with the certificate")
	require.Equal(t, got[0].Endpoints, got[1].Removed, "and as they were")
	require.ElementsMatch(t,
		[]ua.MessageSecurityMode{ua.MessageSecurityModeNone, ua.MessageSecurityModeSign},
		[]ua.MessageSecurityMode{got[1].Added[0].SecurityMode, got[1].Added[1].SecurityMode})
}

// TestWatchEndpointsUnchanged: the same endpoints in another order, an error
// and an endpoint that is added and removed.
func TestWatchEndpointsUnchanged(t *testing.T) {
	t.Parallel()
	answer := func(urls ...string) func(r ua.Request) ua.Response {
		return func(r ua.Request) ua.Response {
			res := &ua.GetEndpointsResponse{ResponseHeader: okHeader(r)}
			for _, u := range urls {
				res.Endpoints = append(res.Endpoints, &ua.EndpointDescription{EndpointURL: u, Server: &ua.ApplicationDescription{}})
			}
			return res
		}
	}
	var calls atomic.Int32
	_, url := newScriptedServer(t, map[uint16]server.Handler{
		id.GetEndpointsRequestEncodingDefaultBinary: script(&calls,
			answer("a", "b"), answer("b", "a"), nil, answer("a", "b", "a"), answer("a", "b", "c"), answer("b"), answer()),
	})
	ctx, _ := watchCtx(t)
	urls := func(eps []*ua.EndpointDescription) string {
		s := ""
		for _, ep := range eps {
			s += ep.EndpointURL
		}
		return s
	}
	var got []string
	for c, err := range opcua.WatchEndpoints(ctx, url, time.Millisecond) {
		if err != nil {
			require.ErrorIs(t, err, ua.StatusBadServerTooBusy)
			got = append(got, "error")
			continue
		}
		got = append(got, fmt.Sprintf("%d: %s +%s -%s", calls.Load(), urls(c.Endpoints), urls(c.Added), urls(c.Removed)))
		if len(c.Endpoints) == 0 {
			break
		}
	}
	require.Equal(t, []string{"1: ab + -", "error", "5: abc +c -", "6: b + -ac", "7:  + -b"}, got)
}

// TestWatchDiscoveryError: the consumer stops at an error; an endpoint that
// cannot be used gives one, too.
func TestWatchDiscoveryError(t *testing.T) {
	t.Parallel()
	ctx, _ := watchCtx(t)
	n := 0
	for _, err := range opcua.WatchServers(ctx, "http://localhost", 0) {
		require.Error(t, err)
		n++
		break
	}
	for _, err := range opcua.WatchEndpoints(ctx, "http://localhost", 0) {
		require.Error(t, err)
		n++
		break
	}
	require.Equal(t, 2, n)
	require.NoError(t, ctx.Err())
}
