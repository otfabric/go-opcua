// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/pubsub/remote"
	pubsubsec "github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/pubsub/sks"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
	"github.com/stretchr/testify/require"
)

// guardsFull has Sign and SignAndEncrypt, guardsSign has Sign alone.
const (
	guardsFull = ua.SecurityPolicyURIBasic256Sha256
	guardsSign = ua.SecurityPolicyURIAes256Sha256RsaPss
)

type guardsServer struct {
	srv                 *server.Server
	urls                map[string]string
	signing, encryption *ua.NodeID // Variables with AccessRestrictions
	readIt, writeIt     *ua.NodeID // Methods whose handlers read and write encryption
	restricted          *ua.NodeID // an Object with EncryptionRequired and the Method readIt
}

// newGuardsServer starts a server on opc.tcp, opc.wss and opc.https with the
// services that need an encrypted channel, and a user alice who may use them.
func newGuardsServer(t *testing.T) *guardsServer {
	t.Helper()
	return newGuardsServerWith(t, newKeyService(t))
}

// newGuardsServerWith is newGuardsServer with a KeyService.
func newGuardsServerWith(t *testing.T, ks *pubsubsec.KeyService) *guardsServer {
	t.Helper()
	p, err := testpki.Get()
	require.NoError(t, err)
	srv, err := server.New(
		server.EndPoint("localhost", 0), server.WebSocketEndPoint("localhost", 0), server.HTTPSEndPoint("localhost", 0),
		server.TLSConfig(testutil.TLS(t).ServerConfig()),
		server.ApplicationIdentity(p.ServerCert, p.ServerKey),
		server.InsecureNoSecurity(),
		server.EnableSecurity(guardsFull, ua.MessageSecurityModeSign), server.EnableSecurity(guardsFull, signAndEncrypt),
		server.EnableSecurity(guardsSign, ua.MessageSecurityModeSign),
		server.EnableAuthMode(ua.UserTokenTypeUserName), server.AllowUsernameOnNone(),
		server.WithUsernameValidator(func(user, pass string) error {
			if testUsers[user] != pass {
				return errUnknownLogin
			}
			return nil
		}),
		server.WithRoleMapper(func(tok ua.IdentityToken) []*ua.NodeID {
			return []*ua.NodeID{ua.RoleAuthenticatedUser.NodeID(), ua.RoleSecurityAdmin.NodeID(), ua.RoleConfigureAdmin.NodeID(), ua.RoleOperator.NodeID(), ua.RoleSecurityKeyServerPush.NodeID(), ua.RoleSecurityKeyServerAdmin.NodeID()}
		}),
		server.WithAccessController(server.NewRBACAccessController(nil)),
		server.WithRoleManagement(server.RoleManagement{}),
		server.WithPushManagement(server.PushManagement{TrustList: &ua.TrustListDataType{TrustedCertificates: [][]byte{p.ClientCert}}}),
		server.WithPubSub(nil),
		server.WithManagedKeyCredentials(func(context.Context, []server.KeyCredential) error { return nil }))
	require.NoError(t, err)
	_, err = srv.EnableSecurityKeyService(ks)
	require.NoError(t, err)

	g := &guardsServer{srv: srv, urls: map[string]string{}}
	ns := server.NewNodeNameSpace(srv, "urn:test:guards")
	add := func(n *server.Node, r ua.AccessRestrictionType) *ua.NodeID {
		require.NoError(t, n.SetAttribute(ua.AttributeIDAccessRestrictions, server.DataValueFromValue(uint16(r))))
		ns.Objects().AddRef(n, id.HasComponent, true)
		return n.ID()
	}
	g.signing = add(ns.AddNewVariableStringNode("signing", int32(1)), ua.AccessRestrictionTypeSigningRequired)
	g.encryption = add(ns.AddNewVariableStringNode("encryption", int32(2)), ua.AccessRestrictionTypeEncryptionRequired)
	srv.SetHistorian(server.NewHistorian())
	g.readIt, g.writeIt = ua.NewStringNodeID(ns.ID(), "readIt"), ua.NewStringNodeID(ns.ID(), "writeIt")
	srv.RegisterMethod(nid(id.ObjectsFolder), g.readIt, func(ctx context.Context, _, _ *ua.NodeID, _ []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		_, st := srv.ReadValue(ctx, g.encryption)
		return nil, st
	})
	object := server.NewNode(ua.NewStringNodeID(ns.ID(), "object"), server.Attributes{
		ua.AttributeIDNodeClass:  server.DataValueFromValue(uint32(ua.NodeClassObject)),
		ua.AttributeIDBrowseName: server.DataValueFromValue(&ua.QualifiedName{NamespaceIndex: ns.ID(), Name: "object"}),
	}, nil, nil)
	g.restricted = add(ns.AddNode(object), ua.AccessRestrictionTypeEncryptionRequired)
	srv.RegisterMethod(g.restricted, g.readIt, func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		return nil, ua.StatusOK
	})
	srv.RegisterMethod(nid(id.ObjectsFolder), g.writeIt, func(ctx context.Context, _, _ *ua.NodeID, _ []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		return nil, srv.WriteValue(ctx, g.encryption, ua.MustVariant(int32(4)))
	})
	require.NoError(t, srv.Start(context.Background()))
	cleanup.Register(t, func() { _ = srv.Close() })
	for _, u := range srv.URLs() {
		g.urls[ua.TransportProfileForURL(u)] = u
	}
	return g
}

// client connects alice to the endpoint of a transport with policy and mode.
func (g *guardsServer) client(t *testing.T, profile, policy string, mode ua.MessageSecurityMode) *opcua.Client {
	t.Helper()
	return connectOver(t, g.urls[profile], policy, mode)
}

// connectOver connects alice to the endpoint of url with policy and mode.
func connectOver(t *testing.T, url, policy string, mode ua.MessageSecurityMode) *opcua.Client {
	t.Helper()
	profile := ua.TransportProfileForURL(url)
	p, err := testpki.Get()
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tlsc := opcua.TLSConfig(testutil.TLS(t).ClientConfig())
	eps, err := opcua.GetEndpoints(ctx, url, tlsc)
	require.NoError(t, err)
	var ep *ua.EndpointDescription
	for _, e := range eps {
		if e.TransportProfileURI == profile && e.SecurityPolicyURI == policy && e.SecurityMode == mode {
			ep = e
		}
	}
	require.NotNil(t, ep, "%s %s %s", profile, policy, mode)
	c, err := opcua.NewClient(url, opcua.InsecureNoSecurity(), tlsc, opcua.AutoReconnect(false),
		opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeUserName), opcua.AuthUsername("alice", testUsers["alice"]),
		opcua.Certificate(p.ClientCert), opcua.PrivateKey(p.ClientKey), opcua.TrustedCertificates(p.ServerCertX509))
	require.NoError(t, err)
	require.NoError(t, c.Connect(ctx))
	cleanup.Register(t, func() { _ = c.Close(context.Background()) })
	require.Equal(t, mode, c.SecureChannel().SecurityMode())
	return c
}

// status is the StatusCode of err, Good for nil.
func status(t *testing.T, err error) ua.StatusCode {
	t.Helper()
	if err == nil {
		return ua.StatusOK
	}
	var st ua.StatusCode
	require.ErrorAs(t, err, &st)
	return st
}

// callRaw is a call of c that is sent whatever its arguments are.
func callRaw(t *testing.T, c *opcua.Client, obj, method *ua.NodeID, in ...*ua.Variant) *ua.CallMethodResult {
	t.Helper()
	res, err := c.Call(context.Background(), &ua.CallMethodRequest{ObjectID: obj, MethodID: method, InputArguments: in})
	require.NoError(t, err)
	return res
}

func removeComponent(rt *pubsub.PubSub, i pubsub.ComponentInfo) error {
	switch i.Kind {
	case pubsub.KindWriterGroup, pubsub.KindReaderGroup:
		return rt.RemoveGroup(i.ID)
	case pubsub.KindDataSetWriter:
		return rt.RemoveDataSetWriter(i.ID)
	default:
		return rt.RemoveDataSetReader(i.ID)
	}
}

// cfgFileOps opens the PubSubConfiguration file, makes the call do with the handle
// and closes it. Where Open is refused, so is do, whatever the handle.
func cfgFileOps(t *testing.T, c *opcua.Client, mode byte, do func(h uint32) ua.StatusCode) ua.StatusCode {
	t.Helper()
	h, opened := openCfg(t, c, mode)
	sc := do(h)
	require.Equal(t, opened.Error(), sc.Error())
	if opened == ua.StatusOK {
		require.Equal(t, ua.StatusOK, closeCfg(t, c, h))
	}
	return sc
}

// TestHTTPSGuards: an operation that needs an encrypted channel (Part 3 §8.56,
// Part 12 §7.4 and §8.6.3, Part 14 §8.3.2 and §9.1.3.3, Part 18 §4.4.1) works
// over opc.https with a policy that SignAndEncrypt is enabled for, and is
// refused there with policy None and with one that has Sign alone, as on opc.tcp
// and opc.wss with the mode Sign. One that needs signed messages (Part 3 §8.56,
// Part 14 §8.4.2) follows the mode.
func TestHTTPSGuards(t *testing.T) {
	t.Parallel()
	g := newGuardsServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	cleanup.Register(t, cancel)
	none, sign := ua.MessageSecurityModeNone, ua.MessageSecurityModeSign

	read := func(node *ua.NodeID) func(*testing.T, *opcua.Client, string) ua.StatusCode {
		return func(t *testing.T, c *opcua.Client, _ string) ua.StatusCode {
			dv, err := c.ReadValue(ctx, node)
			require.NoError(t, err)
			return dv.Status
		}
	}
	create := func(c *opcua.Client, name string) (*uamethod.KeyCredentialConfigurationFolderTypeCreateCredentialOutput, error) {
		return uamethod.CallKeyCredentialConfigurationFolderTypeCreateCredential(ctx, c, nid(id.KeyCredentialConfiguration), nid(id.KeyCredentialConfigurationCreateCredential),
			&uamethod.KeyCredentialConfigurationFolderTypeCreateCredentialInput{Name: name, ResourceURI: "urn:test:" + name, ProfileURI: pubsub.ProfileMQTTUserName, EndpointURLs: []string{"mqtt://localhost:1883"}})
	}
	credential, err := create(g.client(t, ua.TransportProfileUATCP, guardsFull, signAndEncrypt), "first")
	require.NoError(t, err)
	type operation struct {
		name string
		do   func(t *testing.T, c *opcua.Client, unique string) ua.StatusCode
	}
	encrypted := []operation{
		{"Read, EncryptionRequired", read(g.encryption)},
		{"Write, EncryptionRequired", func(t *testing.T, c *opcua.Client, _ string) ua.StatusCode {
			st, err := c.WriteNodeValue(ctx, g.encryption, int32(3))
			require.NoError(t, err)
			return st
		}},
		{"MonitoredItem, EncryptionRequired", func(t *testing.T, c *opcua.Client, _ string) ua.StatusCode {
			sub, _, err := c.NewSubscription().Start(ctx)
			require.NoError(t, err)
			defer func() { _ = sub.Cancel(ctx) }()
			res, err := sub.Monitor(ctx, ua.TimestampsToReturnBoth, opcua.NewMonitoredItemCreateRequestWithDefaults(g.encryption, ua.AttributeIDValue, 1))
			require.NoError(t, err)
			return res.Results[0].StatusCode
		}},
		{"Server.ReadValue of a Method, EncryptionRequired", func(t *testing.T, c *opcua.Client, _ string) ua.StatusCode {
			return call(t, c, nid(id.ObjectsFolder), g.readIt).StatusCode
		}},
		{"Server.WriteValue of a Method, EncryptionRequired", func(t *testing.T, c *opcua.Client, _ string) ua.StatusCode {
			return call(t, c, nid(id.ObjectsFolder), g.writeIt).StatusCode
		}},
		{"HistoryRead of events, EncryptionRequired", func(t *testing.T, c *opcua.Client, _ string) ua.StatusCode {
			res, err := c.HistoryReadEvent(ctx, []*ua.HistoryReadValueID{{NodeID: g.encryption, DataEncoding: &ua.QualifiedName{}}}, &ua.ReadEventDetails{
				NumValuesPerNode: 1, EndTime: time.Now(), Filter: &ua.EventFilter{
					SelectClauses: []*ua.SimpleAttributeOperand{{TypeDefinitionID: nid(id.BaseEventType), BrowsePath: []*ua.QualifiedName{{Name: "EventId"}}, AttributeID: ua.AttributeIDValue}},
					WhereClause:   &ua.ContentFilter{}}})
			require.NoError(t, err)
			st := res.Results[0].StatusCode
			if st == ua.StatusBadHistoryOperationUnsupported {
				return ua.StatusOK // the next check: it has no events
			}
			return st
		}},
		{"Call, EncryptionRequired of the Object", func(t *testing.T, c *opcua.Client, _ string) ua.StatusCode {
			return call(t, c, g.restricted, g.readIt).StatusCode
		}},
		{"RoleSet AddRole", func(t *testing.T, c *opcua.Client, unique string) ua.StatusCode {
			_, err := uamethod.CallRoleSetTypeAddRole(ctx, c, nid(id.ServerServerCapabilitiesRoleSet), nid(id.ServerServerCapabilitiesRoleSetAddRole), &uamethod.RoleSetTypeAddRoleInput{RoleName: unique})
			return status(t, err)
		}},
		{"Role, write EndpointsExclude", func(t *testing.T, c *opcua.Client, _ string) ua.StatusCode {
			st, err := c.WriteNodeValue(ctx, nid(id.WellKnownRoleOperatorEndpointsExclude), true)
			require.NoError(t, err)
			return st
		}},
		{"ServerConfiguration GetRejectedList", func(t *testing.T, c *opcua.Client, _ string) ua.StatusCode {
			_, err := uamethod.CallServerConfigurationTypeGetRejectedList(ctx, c, nid(id.ServerConfiguration), nid(id.ServerConfigurationGetRejectedList))
			return status(t, err)
		}},
		{"AddPublishedDataItems, EncryptionRequired of the Variable", func(t *testing.T, c *opcua.Client, unique string) ua.StatusCode {
			res, err := remote.New(c).AddPublishedDataItems(ctx, unique, []string{"v"}, []ua.DataSetFieldFlags{0}, []*ua.PublishedVariableDataType{{PublishedVariable: g.encryption, AttributeID: ua.AttributeIDValue}})
			if err != nil {
				return status(t, err)
			}
			return res.AddResults[0]
		}},
		{"KeyCredential CreateCredential", func(t *testing.T, c *opcua.Client, unique string) ua.StatusCode {
			_, err := create(c, unique)
			return status(t, err)
		}},
		{"KeyCredential UpdateCredential", func(t *testing.T, c *opcua.Client, _ string) ua.StatusCode {
			// Not the Call function, which asks for the channel itself.
			in := &uamethod.KeyCredentialConfigurationTypeUpdateCredentialInput{CredentialID: "plant", CredentialSecret: []byte("secret")}
			return callRaw(t, c, credential.CredentialNodeID, uamethod.KeyCredentialConfigurationTypeUpdateCredential.NodeID(0), in.Pack()...).StatusCode
		}},
		{"PubSubConfiguration Open for Read, Read", func(t *testing.T, c *opcua.Client, _ string) ua.StatusCode {
			return cfgFileOps(t, c, 0x01, func(h uint32) ua.StatusCode {
				return cfgFileCall(t, c, id.PublishSubscribePubSubConfigurationRead, ua.MustVariant(h), ua.MustVariant(int32(10))).StatusCode
			})
		}},
		{"PubSubConfiguration Open for Read and Write, Write", func(t *testing.T, c *opcua.Client, _ string) ua.StatusCode {
			return cfgFileOps(t, c, 0x03, func(h uint32) ua.StatusCode {
				return cfgFileCall(t, c, id.PublishSubscribePubSubConfigurationWrite, ua.MustVariant(h), ua.MustVariant([]byte{1})).StatusCode
			})
		}},
		{"PubSubConfiguration Open for Write, CloseAndUpdate", func(t *testing.T, c *opcua.Client, _ string) ua.StatusCode {
			return cfgFileOps(t, c, 0x06, func(h uint32) ua.StatusCode {
				sc := cfgFileCall(t, c, id.PublishSubscribePubSubConfigurationCloseAndUpdate, ua.MustVariant(h), ua.MustVariant(false), ua.MustVariant([]*ua.ExtensionObject{})).StatusCode
				if sc == ua.StatusBadTypeMismatch {
					return ua.StatusOK // the next check: the file is empty
				}
				return sc
			})
		}},
		{"GetSecurityKeys", func(t *testing.T, c *opcua.Client, _ string) ua.StatusCode {
			return call(t, c, pubSubID, getKeysID, "sg1", uint32(0), uint32(0)).StatusCode
		}},
		{"GetSecurityGroup", func(t *testing.T, c *opcua.Client, _ string) ua.StatusCode {
			return call(t, c, pubSubID, getGroupID, "sg1").StatusCode
		}},
	}
	addConnection := func(mutate func(*ua.PubSubConnectionDataType)) func(*testing.T, *opcua.Client, string) ua.StatusCode {
		return func(t *testing.T, c *opcua.Client, unique string) ua.StatusCode {
			conn := pubsub.AttachReaderGroups(pubsub.AttachWriterGroups(pubsub.UDPConnection(unique, pubsubUDPURL(t), uint16(9)),
				pubsub.WriterGroup("w", 1, time.Hour)), pubsub.ReaderGroup("r", pubsub.DataSetReader("rd", uint16(1), 1, 1, nil)))
			mutate(conn)
			in := uamethod.PublishSubscribeTypeAddConnectionInput{Configuration: conn}
			res := callRaw(t, c, pubSubID, nid(id.PublishSubscribeAddConnection), in.Pack()...)
			if res.StatusCode == ua.StatusOK {
				rm := uamethod.PublishSubscribeTypeRemoveConnectionInput{ConnectionID: res.OutputArguments[0].Value().(*ua.NodeID)}
				require.Equal(t, ua.StatusOK, callRaw(t, c, pubSubID, nid(id.PublishSubscribeRemoveConnection), rm.Pack()...).StatusCode)
			}
			return res.StatusCode
		}
	}
	password := []*ua.KeyValuePair{kvPair("username", "u"), kvPair("Password", "hunter2")}
	// A connection for the groups, and a group of each kind.
	var parent, writers, readers *ua.NodeID
	{
		r := remote.New(g.client(t, ua.TransportProfileUATCP, guardsFull, signAndEncrypt))
		parent, err = r.AddConnection(ctx, pubsub.UDPConnection("parent", pubsubUDPURL(t), uint16(8)))
		require.NoError(t, err)
		writers, err = r.AddWriterGroup(ctx, parent, pubsub.WriterGroup("writers", 100, time.Hour))
		require.NoError(t, err)
		readers, err = r.AddReaderGroup(ctx, parent, pubsub.ReaderGroup("readers"))
		require.NoError(t, err)
	}
	add := func(obj *ua.NodeID, m *uamethod.Method, in interface{ Pack() []*ua.Variant }) func(*testing.T, *opcua.Client, string) ua.StatusCode {
		return func(t *testing.T, c *opcua.Client, _ string) ua.StatusCode {
			res := callRaw(t, c, obj, m.NodeID(0), in.Pack()...)
			if res.StatusCode == ua.StatusOK {
				require.NoError(t, g.srv.ChangePubSubConfiguration(func(rt *pubsub.PubSub) error {
					for _, i := range rt.Components() {
						if i.Name == "added" {
							return removeComponent(rt, i)
						}
					}
					return errors.New("not added")
				}))
			}
			return res.StatusCode
		}
	}
	wg, rg := func(props []*ua.KeyValuePair) *uamethod.PubSubConnectionTypeAddWriterGroupInput {
		x := pubsub.WriterGroup("added", 101, time.Hour)
		x.GroupProperties = props
		return &uamethod.PubSubConnectionTypeAddWriterGroupInput{Configuration: x}
	}, func(props []*ua.KeyValuePair) *uamethod.PubSubConnectionTypeAddReaderGroupInput {
		x := pubsub.ReaderGroup("added")
		x.GroupProperties = props
		return &uamethod.PubSubConnectionTypeAddReaderGroupInput{Configuration: x}
	}
	dw, dr := func(props []*ua.KeyValuePair) *uamethod.WriterGroupTypeAddDataSetWriterInput {
		x := pubsub.DataSetWriter("added", 102, "")
		x.DataSetWriterProperties = props
		return &uamethod.WriterGroupTypeAddDataSetWriterInput{Configuration: x}
	}, func(props []*ua.KeyValuePair) *uamethod.ReaderGroupTypeAddDataSetReaderInput {
		x := pubsub.DataSetReader("added", uint16(1), 1, 1, nil)
		x.DataSetReaderProperties = props
		return &uamethod.ReaderGroupTypeAddDataSetReaderInput{Configuration: x}
	}
	encrypted = append(encrypted, []operation{
		{"AddConnection, password", addConnection(func(c *ua.PubSubConnectionDataType) { c.ConnectionProperties = password })},
		{"AddConnection, password of a writer group", addConnection(func(c *ua.PubSubConnectionDataType) { c.WriterGroups[0].GroupProperties = password })},
		{"AddConnection, password of a reader", addConnection(func(c *ua.PubSubConnectionDataType) {
			c.ReaderGroups[0].DataSetReaders[0].DataSetReaderProperties = password
		})},
		{"AddConnection, nested in a property", addConnection(func(c *ua.PubSubConnectionDataType) {
			c.ConnectionProperties = []*ua.KeyValuePair{kvPair("auth", ua.NewExtensionObject(password[1]))}
		})},
		{"AddConnection, a body without a structure", addConnection(func(c *ua.PubSubConnectionDataType) {
			c.ConnectionProperties = []*ua.KeyValuePair{kvPair("auth", &ua.ExtensionObject{EncodingMask: ua.ExtensionObjectBinary,
				TypeID: ua.NewFourByteExpandedNodeID(1, 4711), Value: []byte("\x08\x00\x00\x00password")})}
		})},
		{"AddWriterGroup, password", add(parent, uamethod.PubSubConnectionTypeAddWriterGroup, wg(password))},
		{"AddReaderGroup, password", add(parent, uamethod.PubSubConnectionTypeAddReaderGroup, rg(password))},
		{"AddDataSetWriter, password", add(writers, uamethod.WriterGroupTypeAddDataSetWriter, dw(password))},
		{"AddDataSetReader, password", add(readers, uamethod.ReaderGroupTypeAddDataSetReader, dr(password))},
	}...)
	// Without a credential they work on any channel, with the null value too that
	// the Variables show for one.
	none1 := []*ua.KeyValuePair{kvPair("username", "u"), kvPair("password", nil)}
	open := []operation{
		{"AddConnection", addConnection(func(c *ua.PubSubConnectionDataType) { c.ConnectionProperties = none1 })},
		{"AddWriterGroup", add(parent, uamethod.PubSubConnectionTypeAddWriterGroup, wg(none1))},
		{"AddReaderGroup", add(parent, uamethod.PubSubConnectionTypeAddReaderGroup, rg(none1))},
		{"AddDataSetWriter", add(writers, uamethod.WriterGroupTypeAddDataSetWriter, dw(none1))},
		{"AddDataSetReader", add(readers, uamethod.ReaderGroupTypeAddDataSetReader, dr(none1))},
	}
	signed := []operation{
		{"Read, SigningRequired", read(g.signing)},
		{"AddSecurityGroup", func(t *testing.T, c *opcua.Client, unique string) ua.StatusCode {
			return call(t, c, groupsID, addGroupID, unique, 1000.0, pubsubsec.PolicyURIAes128CTR, uint32(1), uint32(1)).StatusCode
		}},
	}
	for i, tc := range []struct {
		name, profile, policy string
		mode                  ua.MessageSecurityMode
		signed, encrypted     bool
	}{
		{"opc.tcp SignAndEncrypt", ua.TransportProfileUATCP, guardsFull, signAndEncrypt, true, true},
		{"opc.wss SignAndEncrypt", ua.TransportProfileWSS, guardsFull, signAndEncrypt, true, true},
		{"opc.https", ua.TransportProfileHTTPS, guardsFull, sign, true, true},
		{"opc.https, Sign alone", ua.TransportProfileHTTPS, guardsSign, sign, true, false},
		{"opc.https None", ua.TransportProfileHTTPS, ua.SecurityPolicyURINone, none, false, false},
		{"opc.wss Sign", ua.TransportProfileWSS, guardsFull, sign, true, false},
		{"opc.tcp Sign", ua.TransportProfileUATCP, guardsFull, sign, true, false},
		{"opc.tcp None", ua.TransportProfileUATCP, ua.SecurityPolicyURINone, none, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := g.client(t, tc.profile, tc.policy, tc.mode)
			check := func(ops []operation, allowed bool) {
				want := ua.StatusOK
				if !allowed {
					want = ua.StatusBadSecurityModeInsufficient
				}
				for _, op := range ops {
					require.Equal(t, want.Error(), op.do(t, c, fmt.Sprintf("test%d", i)).Error(), op.name)
				}
			}
			check(encrypted, tc.encrypted)
			check(signed, tc.signed)
			check(open, true)
			// The client does not know that the policy has Sign alone.
			require.Equal(t, tc.encrypted || tc.profile == ua.TransportProfileHTTPS && tc.policy == guardsSign, c.ChannelEncrypted())

			// The events of a SourceNode with EncryptionRequired.
			messages := subscribeMessages(t, c, nid(id.Server))
			emit := func(message string, source *ua.NodeID) {
				require.NoError(t, g.srv.EmitBaseEvent(nid(id.Server), &server.BaseEvent{EventID: []byte(message), EventType: nid(id.BaseEventType),
					SourceNode: source, Time: time.Now(), Message: ua.NewLocalizedText(message), Severity: 1}))
			}
			emit("restricted", g.restricted)
			emit("end", nid(id.Server))
			if got := messages("end"); tc.encrypted {
				require.Equal(t, []string{"restricted"}, got)
			} else {
				require.Empty(t, got)
			}
		})
	}

	t.Run("SignAndEncrypt is needed", func(t *testing.T) {
		p, err := testpki.Get()
		require.NoError(t, err)
		eps, err := opcua.GetEndpoints(ctx, g.urls[ua.TransportProfileHTTPS], opcua.TLSConfig(testutil.TLS(t).ClientConfig()))
		require.NoError(t, err)
		var https []*ua.EndpointDescription
		for _, ep := range eps {
			if ep.TransportProfileURI == ua.TransportProfileHTTPS {
				require.NotEqual(t, signAndEncrypt, ep.SecurityMode)
				https = append(https, ep)
			}
		}
		require.Len(t, https, 3)
		opts := []opcua.Option{opcua.TLSConfig(testutil.TLS(t).ClientConfig()), opcua.Certificate(p.ClientCert), opcua.PrivateKey(p.ClientKey), opcua.TrustedCertificates(p.ServerCertX509)}
		// Part 14 §8.6.1 and §6.2.5.4: there is none on opc.https.
		_, err = (&sks.PushDialer{Certificate: p.ClientCert, Options: opts}).Dial(ctx, pubsubsec.PushTarget{
			ApplicationURI: https[0].Server.ApplicationURI, EndpointURL: g.urls[ua.TransportProfileHTTPS], SecurityPolicyURI: guardsFull})
		require.ErrorContains(t, err, "no SignAndEncrypt endpoint")
		_, err = (&sks.EndpointDialer{Certificate: p.ClientCert, Options: opts}).Dial(ctx, &ua.EndpointDescription{
			Server: &ua.ApplicationDescription{ApplicationType: ua.ApplicationTypeServer, DiscoveryURLs: []string{g.urls[ua.TransportProfileHTTPS]}}})
		require.ErrorContains(t, err, "no SignAndEncrypt endpoint")
	})
}

// TestHTTPSGuards_SetSecurityKeys: SetSecurityKeys needs encryption as
// GetSecurityKeys does (Part 14 §9.1.3.3, §8.3.2). Where the configuration names
// the SKS, the caller must be that application (§9.1.3.3), which a session on
// opc.https, whose channel has no application certificate, is not.
func TestHTTPSGuards_SetSecurityKeys(t *testing.T) {
	t.Parallel()
	var cfg atomic.Pointer[ua.PubSubConfigurationDataType]
	conf := &ua.PubSubConfigurationDataType{Connections: []*ua.PubSubConnectionDataType{{WriterGroups: []*ua.WriterGroupDataType{{
		SecurityMode: signAndEncrypt, SecurityGroupID: "g", SecurityKeyServices: sksEndpoints(testpki.ClientAppURI)}}}}}
	for name, sksOpts := range map[string][]server.SKSOption{
		"not configured": nil,
		"configured":     {server.SKSConfiguration(cfg.Load)},
	} {
		cfg.Store(conf)
		s := startSKSServer(t, newKeyService(t), []server.Option{
			server.HTTPSEndPoint("localhost", 0), server.TLSConfig(testutil.TLS(t).ServerConfig()),
			server.EnableSecurity(guardsSign, ua.MessageSecurityModeSign),
		}, nil, sksOpts...)
		s.rings.Add(pubsubsec.NewKeyRing("g", pubsubsec.Aes128CTR()))
		var https string
		for _, u := range s.srv.URLs() {
			if ua.TransportProfileForURL(u) == ua.TransportProfileHTTPS {
				https = u
			}
		}
		want := ua.StatusOK
		if sksOpts != nil {
			want = ua.StatusBadUserAccessDenied
		}
		for _, tc := range []struct {
			url, policy string
			mode        ua.MessageSecurityMode
			want        ua.StatusCode
		}{
			{s.url, guardsFull, signAndEncrypt, ua.StatusOK},
			{https, guardsFull, ua.MessageSecurityModeSign, want},
			{https, guardsSign, ua.MessageSecurityModeSign, ua.StatusBadSecurityModeInsufficient},
			{https, ua.SecurityPolicyURINone, ua.MessageSecurityModeNone, ua.StatusBadSecurityModeInsufficient},
			{s.url, guardsFull, ua.MessageSecurityModeSign, ua.StatusBadSecurityModeInsufficient},
		} {
			require.Equal(t, tc.want, pushTo(t, connectOver(t, tc.url, tc.policy, tc.mode), "g"), "%s: %s %s %s", name, tc.url, tc.policy, tc.mode)
		}
	}
}
