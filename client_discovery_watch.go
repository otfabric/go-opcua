// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	"fmt"
	"iter"
	"slices"
	"strings"
	"time"

	"github.com/otfabric/go-opcua/ua"
)

// DefaultDiscoveryWatchInterval is the time [WatchServers] and
// [WatchEndpoints] wait between two calls when they are given no interval.
const DefaultDiscoveryWatchInterval = time.Minute

// minDiscoveryWatchInterval is the shortest interval between two calls:
// FindServers and GetEndpoints "can be used without security" and are
// "therefore vulnerable to Denial of Service (DOS) attacks" (Part 4
// §5.5.2.1, §5.5.4.1).
const minDiscoveryWatchInterval = 100 * time.Millisecond

// ServersChange is what [WatchServers] reports.
type ServersChange struct {
	// Servers are all the servers of the FindServers response.
	Servers []*ua.ApplicationDescription
	// New are those of Servers that the FindServers response before did not
	// contain. It is empty in the first value, which has the servers of the
	// initial call.
	New []*ua.ApplicationDescription
}

// EndpointsChange is what [WatchEndpoints] reports.
type EndpointsChange struct {
	// Endpoints are all the endpoints of the GetEndpoints response.
	Endpoints []*ua.EndpointDescription
	// Added are those of Endpoints that the GetEndpoints response before did
	// not contain, and Removed those of the response before that Endpoints
	// does not contain. An endpoint that changed is in both, as it is now
	// and as it was. Both are empty in the first value, which has the
	// endpoints of the initial call.
	Added, Removed []*ua.EndpointDescription
}

// WatchServers calls FindServers at endpoint, a DiscoveryEndpoint, and then
// again and again, interval after the call before has ended, and yields the
// servers that are new: the ConformanceUnit Discovery Client Find Servers
// Dynamic of OPC 10000-7, "Detect new Servers after an initial FindServers
// Service call".
//
// The first value has the servers of the initial call; after that, a value is
// yielded only when a server is new. A server is its applicationUri, the
// ServerUri that is globally unique (Part 4 §5.5.2.1): a record of the same
// server with another discovery URL is not a new server, and one that was
// gone from a response and is back is.
//
// A call that fails yields its error, and the watch goes on with the next
// call; break out of the loop to end it. A done ctx ends the watch with
// ctx.Err(). The calls are made by the loop that ranges over the result, in
// its goroutine: nothing runs in the background, and no call is made while
// the body of the loop runs. Each call opens a connection of its own with
// opts, as [FindServers] does, within the [DialTimeout] and the
// [RequestTimeout], and closes it.
//
// An interval of 0 or less is [DefaultDiscoveryWatchInterval]; the shortest
// is 100 ms. The response comes over a channel without security: a new
// server is a hint, not a server to trust.
func WatchServers(ctx context.Context, endpoint string, interval time.Duration, opts ...Option) iter.Seq2[ServersChange, error] {
	opts = slices.Clip(opts)
	return watchDiscovery(ctx, interval,
		func(ctx context.Context) ([]*ua.ApplicationDescription, error) {
			return FindServers(ctx, endpoint, opts...)
		},
		serverKey,
		func(servers, added, _ []*ua.ApplicationDescription) (ServersChange, bool) {
			return ServersChange{Servers: servers, New: added}, len(added) > 0
		})
}

// WatchEndpoints calls GetEndpoints at endpoint, a DiscoveryEndpoint, and
// then again and again, interval after the call before has ended, and yields
// the changes: the ConformanceUnit Discovery Client Get Endpoints Dynamic of
// OPC 10000-7, "Detect changes to the Endpoints after an initial GetEndpoints
// Service call".
//
// The first value has the endpoints of the initial call; after that, a value
// is yielded only when the endpoints changed. Compared are the fields Part 4
// §5.5.1 compares, ApplicationUri, EndpointUrl, SecurityMode,
// SecurityPolicyUri, UserIdentityTokens (in any order), TransportProfileUri
// and SecurityLevel, and the server certificate, a part of the security
// configuration of an endpoint (§5.5.4.1). The order of the endpoints, and
// how often one occurs, does not matter.
//
// A call that fails yields its error, and the watch goes on with the next
// call; break out of the loop to end it. A done ctx ends the watch with
// ctx.Err(). The calls are made by the loop that ranges over the result, in
// its goroutine: nothing runs in the background, and no call is made while
// the body of the loop runs. Each call opens a connection of its own with
// opts, as [GetEndpoints] does, within the [DialTimeout] and the
// [RequestTimeout], and closes it.
//
// An interval of 0 or less is [DefaultDiscoveryWatchInterval]; the shortest
// is 100 ms. The response comes over a channel without security. A change is
// a reason to select an endpoint again; a client that connects with one of
// Endpoints and [SecurityFromEndpoint] verifies the list as one that
// [GetEndpoints] returned. A connected [Client] is not changed.
func WatchEndpoints(ctx context.Context, endpoint string, interval time.Duration, opts ...Option) iter.Seq2[EndpointsChange, error] {
	opts = slices.Clip(opts)
	return watchDiscovery(ctx, interval,
		func(ctx context.Context) ([]*ua.EndpointDescription, error) {
			return GetEndpoints(ctx, endpoint, opts...)
		},
		newEndpointKey,
		func(eps, added, removed []*ua.EndpointDescription) (EndpointsChange, bool) {
			return EndpointsChange{Endpoints: eps, Added: added, Removed: removed}, len(added)+len(removed) > 0
		})
}

// watchDiscovery returns an iterator over the changes of the lists call
// returns. It calls call, and again interval after call has returned. Two
// elements are the same when key returns the same for them. change makes the
// value to yield from the list, the elements the list before did not have
// and those only the list before had, and reports whether there is a change.
// The first list is yielded as it is.
func watchDiscovery[E any, K comparable, C any](ctx context.Context, interval time.Duration,
	call func(context.Context) ([]*E, error),
	key func(*E) K,
	change func(list, added, removed []*E) (C, bool),
) iter.Seq2[C, error] {
	if interval <= 0 {
		interval = DefaultDiscoveryWatchInterval
	}
	interval = max(interval, minDiscoveryWatchInterval)
	return func(yield func(C, error) bool) {
		var none C
		// The list before, with the keys it had: the consumer may change what
		// it was given.
		var last []keyed[E, K]
		for initial := true; ; {
			list, err := call(ctx)
			switch {
			case ctx.Err() != nil:
				// pause ends the watch.
			case err != nil:
				if !yield(none, err) {
					return
				}
			default:
				list = slices.DeleteFunc(list, func(e *E) bool { return e == nil })
				now := make([]keyed[E, K], len(list))
				for i, e := range list {
					now[i] = keyed[E, K]{e, key(e)}
				}
				var added, removed []*E
				if !initial {
					added, removed = notIn(now, last), notIn(last, now)
				}
				last = now
				c, changed := change(list, added, removed)
				if (initial || changed) && !yield(c, nil) {
					return
				}
				initial = false
			}
			if err := pause(ctx, interval); err != nil {
				yield(none, err)
				return
			}
		}
	}
}

// keyed is an element of a discovery response and its key.
type keyed[E any, K comparable] struct {
	e   *E
	key K
}

// notIn returns the elements of a that are not in b, each once.
func notIn[E any, K comparable](a, b []keyed[E, K]) []*E {
	seen := make(map[K]bool, len(b))
	for _, k := range b {
		seen[k.key] = true
	}
	var out []*E
	for _, k := range a {
		if !seen[k.key] {
			seen[k.key] = true
			out = append(out, k.e)
		}
	}
	return out
}

// pause waits for d. It returns ctx.Err() as soon as ctx is done.
func pause(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// serverKey identifies a server: its applicationUri, or the discovery URLs of
// a record that has none.
func serverKey(s *ua.ApplicationDescription) string {
	if s.ApplicationURI != "" {
		return s.ApplicationURI
	}
	return fmt.Sprintf("%q", s.DiscoveryURLs)
}

// endpointKey are the fields of an EndpointDescription that WatchEndpoints
// compares.
type endpointKey struct {
	url, applicationURI, policy, transport, certificate, tokens string
	mode                                                        ua.MessageSecurityMode
	level                                                       uint8
}

func newEndpointKey(ep *ua.EndpointDescription) endpointKey {
	k := endpointKey{
		url:         ep.EndpointURL,
		policy:      ep.SecurityPolicyURI,
		transport:   ep.TransportProfileURI,
		certificate: string(ep.ServerCertificate),
		mode:        ep.SecurityMode,
		level:       ep.SecurityLevel,
	}
	if ep.Server != nil {
		k.applicationURI = ep.Server.ApplicationURI
	}
	var tokens []string
	for _, t := range ep.UserIdentityTokens {
		if t != nil {
			tokens = append(tokens, fmt.Sprintf("%q", []string{
				t.PolicyID, t.TokenType.String(), t.IssuedTokenType, t.IssuerEndpointURL, t.SecurityPolicyURI,
			}))
		}
	}
	slices.Sort(tokens)
	k.tokens = strings.Join(tokens, " ")
	return k
}
