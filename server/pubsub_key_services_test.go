// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/skscases"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/pubsub/remote"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

func keyGroup(id uint16, services []*ua.EndpointDescription) *ua.WriterGroupDataType {
	g := pubsub.Secure(pubsub.WriterGroup(fmt.Sprintf("wg%d", id), id, time.Hour), signAndEncrypt, "g")
	g.SecurityKeyServices = services
	return g
}

func keyReaders(rmode ua.MessageSecurityMode, services []*ua.EndpointDescription) *ua.ReaderGroupDataType {
	r := pubsub.DataSetReader("r", uint16(1), 1, 1, nil)
	g := pubsub.ReaderGroup("rg", r)
	if rmode == ua.MessageSecurityModeInvalid {
		g = pubsub.Secure(g, signAndEncrypt, "g")
		g.SecurityKeyServices = services
		return g
	}
	r.SecurityMode, r.SecurityGroupID, r.SecurityKeyServices = rmode, "g", services
	return g
}

// TestPubSubKeyServicesEntryPoints: objects that name the same Security Key Service
// share a SecurityGroup, and a SecurityGroupId under two of them is Bad_ConfigurationError,
// with nothing changed, through every way into the configuration of a server. Part 14
// §6.2.5.4 does not forbid it: it is a safeguard of this implementation.
func TestPubSubKeyServicesEntryPoints(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, tc := range skscases.Cases() {
		if tc.WithoutApplication && len(tc.Defaults) > 0 {
			continue // refused as an option
		}
		t.Run(tc.Name, func(t *testing.T) {
			t.Parallel()
			newConns := func() (a, b *ua.PubSubConnectionDataType) {
				a = pubsub.AttachWriterGroups(pubsub.UDPConnection("a", pubsubUDPURL(t), uint16(1)), keyGroup(1, tc.A))
				return a, pubsub.UDPConnection("b", pubsubUDPURL(t), uint16(2))
			}
			check := func(what string, err error) {
				t.Helper()
				if tc.Shared {
					require.NoError(t, err, what)
				} else {
					require.ErrorIs(t, err, ua.StatusBadConfigurationError, what)
				}
			}
			conn, other := newConns()
			all := []server.Option{server.EndPoint("localhost", 0), server.InsecureNoSecurity(), server.WithPubSubDefaultSecurityKeyServices(tc.Defaults...)}
			_, err := server.New(append(all, server.WithPubSub(pubsub.NewConfiguration(nil, conn, pubsub.AttachWriterGroups(other, keyGroup(1, tc.B)))))...)
			check("server.New", err)

			// A configuration that an earlier version stored.
			stored := &ua.PubSubConfiguration2DataType{Enabled: true, DefaultSecurityKeyServices: tc.Defaults,
				Connections: []*ua.PubSubConnectionDataType{conn, pubsub.AttachWriterGroups(pubsub.UDPConnection("b", pubsubUDPURL(t), uint16(2)), keyGroup(1, tc.B))}}
			st := &gvStore{keeps: true, cfg: stored}
			srv, err := server.New(server.EndPoint("localhost", 0), server.InsecureNoSecurity(), server.WithPubSub(nil), server.WithPubSubStore(st))
			require.NoError(t, err)
			err = srv.Start(ctx)
			check("a store", err)
			if tc.Shared {
				require.Equal(t, len(tc.Defaults), len(srv.PubSubDefaultSecurityKeyServices()))
			} else {
				require.ErrorContains(t, err, "the stored configuration")
				require.ErrorContains(t, err, `the SecurityGroup "g"`)
				require.ErrorContains(t, err, "another SecurityGroupId")
				require.Empty(t, srv.PubSub().Configuration().Connections)
				require.Same(t, stored, st.cfg)
			}
			_ = srv.Close()

			b := newBridgeServer(t, testutil.Encrypted(), server.WithPubSub(pubsub.NewConfiguration(nil, conn)), server.WithPubSubDefaultSecurityKeyServices(tc.Defaults...))
			rt := b.srv.PubSub()
			before := rt.Configuration()
			c := testutil.NewEncryptedClient(t, b.url)
			r := remote.New(c)
			// run makes a change and takes it back.
			run := func(what string, do func() error) {
				t.Helper()
				before := rt.Configuration()
				check(what, do())
				if !tc.Shared {
					require.Equal(t, before, rt.Configuration(), what)
				}
				require.NoError(t, b.srv.ChangePubSubConfiguration(func(rt *pubsub.PubSub) error {
					for _, info := range rt.Components() {
						if info.Kind == pubsub.KindConnection && info.Name == "b" {
							return rt.RemoveConnection(info.ID)
						}
					}
					return nil
				}))
			}
			addB := func() *ua.NodeID {
				_, plain := newConns()
				n, err := r.AddConnection(ctx, plain)
				require.NoError(t, err)
				return n
			}
			run("AddConnection", func() error {
				_, x := newConns()
				x.ReaderGroups = []*ua.ReaderGroupDataType{keyReaders(ua.MessageSecurityModeInvalid, tc.B)}
				_, err := r.AddConnection(ctx, x)
				return err
			})
			for what, add := range map[string]func(b *ua.NodeID) error{
				"AddWriterGroup": func(b *ua.NodeID) error {
					_, err := r.AddWriterGroup(ctx, b, keyGroup(1, tc.B))
					return err
				},
				"AddReaderGroup": func(b *ua.NodeID) error {
					_, err := r.AddReaderGroup(ctx, b, keyReaders(ua.MessageSecurityModeInvalid, tc.B))
					return err
				},
				"AddReaderGroup with a reader": func(b *ua.NodeID) error {
					_, err := r.AddReaderGroup(ctx, b, keyReaders(signAndEncrypt, tc.B))
					return err
				},
				"AddDataSetReader": func(b *ua.NodeID) error {
					rg, err := r.AddReaderGroup(ctx, b, pubsub.ReaderGroup("rg"))
					require.NoError(t, err)
					_, err = r.AddDataSetReader(ctx, rg, keyReaders(signAndEncrypt, tc.B).DataSetReaders[0])
					return err
				},
				"ChangePubSubConfiguration": func(*ua.NodeID) error {
					return b.srv.ChangePubSubConfiguration(func(rt *pubsub.PubSub) error {
						cid, _ := rt.Lookup(pubsub.KindConnection, pubsub.Root, "b")
						_, err := rt.AddWriterGroup(cid, keyGroup(1, tc.B))
						return err
					})
				},
			} {
				n := addB()
				check(what, add(n))
				require.NoError(t, r.RemoveConnection(ctx, n))
			}

			// CloseAndUpdate, and an application that makes one: an element is refused,
			// the others are not.
			refs := []*ua.PubSubConfigurationRefDataType{remote.Ref(refAdd, refConn, 0, 0, 0), remote.Ref(refAdd, refWG, 0, 0, 0)}
			want := []ua.StatusCode{ua.StatusOK, ua.StatusOK}
			if !tc.Shared {
				want[1] = ua.StatusBadConfigurationError
			}
			file := func() *ua.PubSubConfiguration2DataType {
				_, x := newConns()
				return &ua.PubSubConfiguration2DataType{Connections: []*ua.PubSubConnectionDataType{pubsub.AttachWriterGroups(x, keyGroup(1, tc.B))}}
			}
			if !tc.WithoutApplication {
				require.Equal(t, want, updateResult(t, r, file(), false, refs...).Results)
				require.NoError(t, b.srv.ChangePubSubConfiguration(func(rt *pubsub.PubSub) error {
					cid, _ := rt.Lookup(pubsub.KindConnection, pubsub.Root, "b")
					return rt.RemoveConnection(cid)
				}))
			}
			require.Equal(t, ua.StatusOK, b.call(t, func(ctx context.Context) ua.StatusCode {
				u, sc := b.srv.UpdatePubSubConfiguration(ctx, file(), false, refs)
				if sc == ua.StatusOK && !slices.Equal(want, u.ReferenceResults) {
					return ua.StatusBadUnexpectedError
				}
				return cmpStatus(sc, u.Revert())
			}))
			require.Equal(t, before, rt.Configuration())
		})
	}
}

// cmpStatus is sc, or that err is one.
func cmpStatus(sc ua.StatusCode, err error) ua.StatusCode {
	if sc == ua.StatusOK && err != nil {
		return ua.StatusBadUnexpectedError
	}
	return sc
}

// TestPubSubKeyServicesDefaults: the DefaultSecurityKeyServices of a file count for
// what they are the default of: a conflict they make is Bad_ConfigurationError and
// nothing is applied, and what is changed with them, or undone, is checked with the
// ones it ends with.
func TestPubSubKeyServicesDefaults(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	x, y := []*ua.EndpointDescription{skscases.Pull("urn:x")}, []*ua.EndpointDescription{skscases.Pull("urn:y")}
	conn := pubsub.AttachWriterGroups(pubsub.UDPConnection("c", pubsubUDPURL(t), uint16(1)), keyGroup(1, x), keyGroup(2, nil))
	st := &gvStore{}
	var refuse error
	srv := startGVServer(t, st, testutil.AdminRoles(), server.WithPubSub(pubsub.NewConfiguration(nil, conn)))
	srv.SetPubSubConfigurationHook(funcHook{f: func(ch *server.PubSubChange) error {
		if ch.Revert {
			return nil
		}
		return refuse
	}})
	r := remote.New(testutil.NewEncryptedClient(t, fmt.Sprintf("opc.tcp://localhost:%d", srv.Port())))
	before := srv.PubSub().Configuration()
	match := remote.Ref(refMatch, refConn, 0, 0, 0)
	update := func(defaults []*ua.EndpointDescription, g1 []*ua.EndpointDescription, refs ...*ua.PubSubConfigurationRefDataType) (*remote.UpdateResult, error) {
		c := pubsub.AttachWriterGroups(pubsub.UDPConnection("c", conn.Address.Value.(*ua.NetworkAddressURLDataType).URL, uint16(1)), keyGroup(1, g1), keyGroup(2, nil))
		return r.UpdateConfiguration(ctx, &ua.PubSubConfiguration2DataType{Connections: []*ua.PubSubConnectionDataType{c}, DefaultSecurityKeyServices: defaults}, refs, false)
	}
	for _, refs := range [][]*ua.PubSubConfigurationRefDataType{{match}, {match, remote.Ref(refModify, refWG, 0, 0, 0)}} {
		_, err := update(y, x, refs...)
		require.ErrorIs(t, err, ua.StatusBadConfigurationError)
		require.Equal(t, before, srv.PubSub().Configuration())
		require.Empty(t, srv.PubSubDefaultSecurityKeyServices())
	}

	modify := remote.Ref(refModify, refWG, 0, 0, 0)
	services := func(want string) {
		t.Helper()
		require.Equal(t, want, srv.PubSubDefaultSecurityKeyServices()[0].Server.ApplicationURI)
		groups := srv.PubSub().Configuration().Connections[0].WriterGroups
		i := slices.IndexFunc(groups, func(g *ua.WriterGroupDataType) bool { return g.Name == "wg1" })
		require.Equal(t, want, groups[i].SecurityKeyServices[0].Server.ApplicationURI)
	}
	res, err := update(x, x, match)
	require.NoError(t, err)
	require.True(t, res.ChangesApplied)
	services("urn:x")
	// Both to y: neither the old nor the new alone.
	res, err = update(y, y, match, modify)
	require.NoError(t, err)
	require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusOK}, res.Results)
	services("urn:y")
	// Undone by the hook, and by the store.
	refuse = errors.New("no")
	_, err = update(x, x, match, modify)
	require.ErrorIs(t, err, ua.StatusBadInternalError)
	services("urn:y")
	refuse = nil
	st.mu.Lock()
	st.fail = []error{errors.New("disk")}
	st.mu.Unlock()
	_, err = update(x, x, match, modify)
	require.ErrorIs(t, err, ua.StatusBadInternalError)
	services("urn:y")
	// A Method is checked with the default, too.
	root := browseNames(t, testutil.NewEncryptedClient(t, fmt.Sprintf("opc.tcp://localhost:%d", srv.Port())), nid(id.PublishSubscribe))
	_, err = r.AddWriterGroup(ctx, root["c"].NodeID.NodeID, keyGroup(3, x))
	require.ErrorIs(t, err, ua.StatusBadConfigurationError)
	_, err = r.AddWriterGroup(ctx, root["c"].NodeID.NodeID, keyGroup(3, y))
	require.NoError(t, err)
}
