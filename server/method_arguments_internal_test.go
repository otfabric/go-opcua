// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/methodargs"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	pubsubsec "github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/ua"
)

// nullable reports whether an argument has a null value: an array, and a
// scalar whose built-in type has one (OPC 10000-6 §5.1.2, Table 1). For a
// Structure the Methods below have none, but for those of nullStructures.
func nullable(s *Server, a *ua.Argument) bool {
	if a.ValueRank >= 0 {
		return true
	}
	typ, _ := argumentBuiltinType(s, a.DataType)
	return slices.Contains([]ua.TypeID{
		ua.TypeIDString, ua.TypeIDDateTime, ua.TypeIDByteString, ua.TypeIDNodeID, ua.TypeIDLocalizedText,
	}, typ)
}

// nullStructures are the Methods with a meaning for a null Structure: "The
// default is Anonymous" (OPC 10000-14 §8.7.2), and a rule or an EndpointType
// that is not in the list of the Role, Bad_NotFound (OPC 10000-18 §4.4.6,
// §4.4.10).
var nullStructures = []string{"AddPushTarget", "RemoveIdentity", "RemoveEndpoint"}

// newMethodServer returns a server (not started) with the files, TrustLists,
// RoleSet, SKS, push management and PubSub configuration, and the root of the
// files.
func newMethodServer(t *testing.T) (s *Server, dir *ua.NodeID) {
	t.Helper()
	s = newPushServer(t, PushManagement{}, WithRoleManagement(RoleManagement{}))
	s.cfg.pubsub = &pubsubConfig{}
	require.NotNil(t, s.PubSub())
	cleanup.Register(t, s.closePubSub)
	require.NoError(t, s.buildPubSubModel())
	ks := pubsubsec.NewKeyService()
	require.NoError(t, ks.AddSecurityGroup(pubsubsec.SecurityGroupConfig{
		SecurityGroupID: "sg", SecurityPolicyURI: pubsubsec.PolicyURIAes128CTR, KeyLifetime: defaultKeyLifetime,
	}))
	p, err := pubsubsec.NewKeyPusher(ks, pubsubsec.KeyPusherConfig{
		Dial: func(context.Context, pubsubsec.PushTarget) (pubsubsec.PushSession, error) {
			return nil, errors.New("no network")
		},
	})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = p.Close() })
	require.NoError(t, p.AddPushTarget(pubsubsec.PushTarget{
		ApplicationURI: "urn:a", EndpointURL: "opc.tcp://h", SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256,
		RequestedKeyCount: 3, RetryInterval: defaultKeyLifetime,
	}))
	_, err = s.EnableSecurityKeyService(ks, SKSAuthorizer(pubsubsec.AllowAll), SKSKeyPusher(p))
	require.NoError(t, err)
	rings := &pubsubsec.KeyRings{}
	policy, err := pubsubsec.PolicyByURI(pubsubsec.PolicyURIAes128CTR)
	require.NoError(t, err)
	rings.Add(pubsubsec.NewKeyRing("sg", policy))
	require.NoError(t, s.EnableSecurityKeyPush(rings, SKSAuthorizer(pubsubsec.AllowAll)))
	ns, objects := fileNS(t, s)
	md := NewMemoryDirectory()
	require.NoError(t, md.Mkdir("sub"))
	require.NoError(t, md.WriteFile("file", []byte("content")))
	dir = ua.NewStringNodeID(ns.ID(), "dir")
	_, err = s.AddFileDirectory(objects, dir, &ua.QualifiedName{NamespaceIndex: ns.ID(), Name: "Dir"},
		FileDirectoryConfig{Backend: md})
	require.NoError(t, err)
	return s, dir
}

// TestServedMethodArguments: every handler of the file, TrustList, RoleSet,
// ServerType, SKS, push management and PubSub configuration Methods, called
// without the checks of the Call service, names each argument of a wrong type
// in the inputArgumentResults of Bad_InvalidArgument (OPC 10000-4 §5.12.2.2,
// §5.12.2.4 Tables 61 and 62), and takes the null value of an argument whose
// DataType has one, with a nil or a null Variant (OPC 10000-6 §5.1.2 Table 1,
// §5.1.9).
func TestServedMethodArguments(t *testing.T) {
	s, _ := newMethodServer(t)
	handlers := map[string]MethodHandler{}
	s.mu.Lock()
	for k, h := range s.methods {
		handlers[k] = h
	}
	s.mu.Unlock()
	ctx, _ := adminCtx(s)
	seen := map[string]bool{}
	for key, h := range handlers {
		objID, methodID, _ := strings.Cut(key, "\x00")
		obj, err := ua.ParseNodeID(objID)
		require.NoError(t, err)
		method, err := ua.ParseNodeID(methodID)
		require.NoError(t, err)
		args := declaredInputArguments(s, method)
		if len(args) == 0 {
			continue
		}
		name := s.Node(method).BrowseName().Name
		seen[name] = true
		call := func(v *ua.Variant) ([]ua.StatusCode, ua.StatusCode) {
			r := &methodargs.Results{N: len(args)}
			vs := make([]*ua.Variant, len(args))
			for i := range vs {
				vs[i] = v
			}
			_, sc := h(methodargs.With(ctx, r), obj, method, vs)
			return r.Codes, sc
		}
		t.Run(name+" "+objID, func(t *testing.T) {
			wrong, noNull, refused := make([]ua.StatusCode, len(args)), make([]ua.StatusCode, len(args)), false
			for i, a := range args {
				wrong[i] = ua.StatusBadTypeMismatch
				typ, _ := argumentBuiltinType(s, a.DataType)
				if !nullable(s, a) && (typ != ua.TypeIDExtensionObject || !slices.Contains(nullStructures, name)) {
					noNull[i], refused = ua.StatusBadTypeMismatch, true
				}
			}
			codes, sc := call(ua.MustVariant(ua.NewGUID("72962B91-FA75-4AE6-8D28-B404DC7DAF63")))
			require.Equal(t, ua.StatusBadInvalidArgument, sc)
			require.Equal(t, wrong, codes)
			for _, null := range []*ua.Variant{nil, {}} {
				codes, sc = call(null)
				if refused {
					require.Equal(t, ua.StatusBadInvalidArgument, sc)
					require.Equal(t, noNull, codes)
					continue
				}
				require.NotEqual(t, ua.StatusBadTypeMismatch, sc)
				require.NotContains(t, codes, ua.StatusBadTypeMismatch)
			}
		})
	}
	// Every family has its Methods.
	for _, name := range []string{
		"Open", "Close", "Read", "Write", "GetPosition", "SetPosition", "CreateDirectory", "CreateFile", "Delete", "MoveOrCopy",
		"OpenWithMasks", "CloseAndUpdate", "AddCertificate", "RemoveCertificate", "AddRole", "RemoveRole", "AddIdentity", "RemoveIdentity",
		"AddApplication", "RemoveApplication", "AddEndpoint", "RemoveEndpoint", "GetMonitoredItems", "ResendData", "SetSubscriptionDurable",
		"RequestServerStateChange", "GetSecurityKeys", "GetSecurityGroup", "AddSecurityGroup", "RemoveSecurityGroup", "AddSecurityGroupFolder",
		"RemoveSecurityGroupFolder", "AddPushTarget", "RemovePushTarget", "AddPushTargetFolder", "RemovePushTargetFolder", "ConnectSecurityGroups",
		"DisconnectSecurityGroups", "SetSecurityKeys", "UpdateCertificate", "CreateSigningRequest", "CreateSelfSignedCertificate",
		"GetCertificates", "ReserveIds",
	} {
		require.True(t, seen[name], name)
	}
}

// TestRefusedArguments: the inputArgumentResults of Bad_InvalidArgument are
// "the specific status code for each invalid argument" (OPC 10000-4 §5.12.2.4,
// Table 61), Bad_OutOfRange for a value the Method does not accept (Table 62),
// and empty for another result.
func TestRefusedArguments(t *testing.T) {
	s, dir := newMethodServer(t)
	ctx, _ := adminCtx(s)
	i := func(n uint32) *ua.NodeID { return ua.NewNumericNodeID(0, n) }
	file, sub := ua.NewStringNodeID(dir.Namespace(), "dir/file"), ua.NewStringNodeID(dir.Namespace(), "dir/sub")
	observer, roleSet := i(id.WellKnownRoleObserver), i(id.ServerServerCapabilitiesRoleSet)
	pubSub := i(id.PublishSubscribe)
	server, sc, tl := i(id.Server), i(scObj), i(tlObj)
	nonce := make([]byte, 32)
	none := ua.NewStringNodeID(9, "none")
	long := strings.Repeat("n", 70000)
	configFile := i(id.PublishSubscribePubSubConfiguration)

	for _, tc := range []struct {
		obj  *ua.NodeID
		name string
		args []any
		want ua.StatusCode
		bad  []int
	}{
		// FileType (OPC 10000-20 §4.2.2 to §4.2.7).
		{file, "Open", []any{byte(4)}, ua.StatusBadInvalidArgument, []int{0}},
		{file, "Close", []any{uint32(9)}, ua.StatusBadInvalidArgument, []int{0}},
		{file, "Read", []any{uint32(9), int32(1)}, ua.StatusBadInvalidArgument, []int{0}},
		{file, "Read", []any{uint32(9), int32(-1)}, ua.StatusBadInvalidArgument, []int{0, 1}},
		{file, "Write", []any{uint32(9), []byte{1}}, ua.StatusBadInvalidArgument, []int{0}},
		{file, "GetPosition", []any{uint32(9)}, ua.StatusBadInvalidArgument, []int{0}},
		{file, "SetPosition", []any{uint32(9), uint64(1)}, ua.StatusBadInvalidArgument, []int{0}},
		// FileDirectoryType (OPC 10000-20 §4.3.3 to §4.3.6).
		{dir, "CreateDirectory", []any{""}, ua.StatusBadInvalidArgument, []int{0}},
		{dir, "CreateFile", []any{"a/b", false}, ua.StatusBadInvalidArgument, []int{0}},
		{dir, "CreateFile", []any{"file", false}, ua.StatusBadBrowseNameDuplicated, nil},
		{dir, "MoveOrCopy", []any{file, none, true, ""}, ua.StatusBadInvalidArgument, []int{1}},
		{dir, "MoveOrCopy", []any{sub, sub, true, ""}, ua.StatusBadInvalidArgument, []int{1}},
		{dir, "MoveOrCopy", []any{file, sub, true, "a/b"}, ua.StatusBadInvalidArgument, []int{3}},
		// TrustListType (OPC 10000-12 §7.8.2).
		{tl, "Open", []any{byte(0x40)}, ua.StatusBadNotSupported, nil},
		{tl, "CloseAndUpdate", []any{uint32(9)}, ua.StatusBadInvalidArgument, []int{0}},
		{tl, "RemoveCertificate", []any{"00", true}, ua.StatusBadInvalidArgument, []int{0}},
		// RoleSetType and RoleType (OPC 10000-18 §4.2.2, §4.4.5 to §4.4.10).
		{roleSet, "AddRole", []any{"", "urn:x"}, ua.StatusBadInvalidArgument, []int{0}},
		{roleSet, "AddRole", []any{"Nobody", uaNamespaceURI}, ua.StatusBadInvalidArgument, []int{0}},
		{roleSet, "AddRole", []any{"Nobody", long}, ua.StatusBadInvalidArgument, []int{1}},
		{observer, "AddIdentity", []any{ua.NewExtensionObject(&ua.IdentityMappingRuleType{})}, ua.StatusBadInvalidArgument, []int{0}},
		{observer, "AddApplication", []any{""}, ua.StatusBadInvalidArgument, []int{0}},
		{observer, "AddEndpoint", []any{ua.NewExtensionObject(&ua.EndpointType{})}, ua.StatusBadInvalidArgument, []int{0}},
		// ServerType (OPC 10000-5 §9.1 to §9.4).
		{server, "GetMonitoredItems", []any{uint32(9)}, ua.StatusBadSubscriptionIDInvalid, nil},
		{server, "SetSubscriptionDurable", []any{uint32(9), uint32(1)}, ua.StatusBadSubscriptionIDInvalid, nil},
		// The SKS (OPC 10000-14 §8.3.3).
		{pubSub, "GetSecurityGroup", []any{"none"}, ua.StatusBadNoMatch, nil},
		{pubSub, "GetSecurityGroup", []any{ua.MustVariant(nil)}, ua.StatusBadNoMatch, nil},
		// PubSubConfigurationType (OPC 10000-14 §9.1.3.7.6).
		{configFile, "CloseAndUpdate", []any{uint32(9), false, []*ua.ExtensionObject{}}, ua.StatusBadInvalidArgument, []int{0}},
		// ServerConfigurationType (OPC 10000-12 §7.10.5 to §7.10.11).
		{sc, "UpdateCertificate", []any{none, rsaType, []byte{1}, [][]byte{}, "", []byte{}}, ua.StatusBadInvalidArgument, []int{0}},
		{sc, "UpdateCertificate", []any{defaultGroup, none, []byte{1}, [][]byte{}, "", []byte{}}, ua.StatusBadInvalidArgument, []int{1}},
		{sc, "CreateSigningRequest", []any{none, rsaType, "", false, nonce}, ua.StatusBadInvalidArgument, []int{0}},
		{sc, "CreateSigningRequest", []any{defaultGroup, rsaType, "X=1", false, nonce}, ua.StatusBadInvalidArgument, []int{2}},
		{sc, "CreateSigningRequest", []any{defaultGroup, rsaType, "", true, nonce[:31]}, ua.StatusBadInvalidArgument, []int{4}},
		{sc, "CreateSelfSignedCertificate", []any{none, rsaType, "", []string{}, []string{}, uint16(1), uint16(0)}, ua.StatusBadInvalidArgument, []int{0}},
		{sc, "CreateSelfSignedCertificate", []any{defaultGroup, rsaType, "X=1", []string{"a"}, []string{}, uint16(1), uint16(0)}, ua.StatusBadInvalidArgument, []int{2}},
		{sc, "CreateSelfSignedCertificate", []any{defaultGroup, rsaType, "", []string{""}, []string{}, uint16(1), uint16(0)}, ua.StatusBadInvalidArgument, []int{3}},
		{sc, "CreateSelfSignedCertificate", []any{defaultGroup, rsaType, "", []string{}, []string{"x"}, uint16(1), uint16(0)}, ua.StatusBadInvalidArgument, []int{4}},
		{sc, "CreateSelfSignedCertificate", []any{defaultGroup, rsaType, "", []string{}, []string{}, uint16(1), uint16(0)}, ua.StatusBadInvalidArgument, []int{3, 4}},
		{sc, "CreateSelfSignedCertificate", []any{defaultGroup, rsaType, "", []string{"a"}, []string{}, uint16(1), uint16(1024)}, ua.StatusBadInvalidState, nil},
		{sc, "GetCertificates", []any{none}, ua.StatusBadInvalidArgument, []int{0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var h MethodHandler
			var method *ua.NodeID
			s.mu.Lock()
			for key, f := range s.methods {
				if o, m, _ := strings.Cut(key, "\x00"); o == tc.obj.String() {
					if m := ua.MustParseNodeID(m); s.Node(m).BrowseName().Name == tc.name {
						h, method = f, m
					}
				}
			}
			s.mu.Unlock()
			require.NotNil(t, h)
			r := &methodargs.Results{N: len(tc.args)}
			vs := make([]*ua.Variant, len(tc.args))
			for n, a := range tc.args {
				v, ok := a.(*ua.Variant)
				if !ok {
					v = ua.MustVariant(a)
				}
				vs[n] = v
			}
			_, st := h(methodargs.With(ctx, r), tc.obj, method, vs)
			require.Equal(t, tc.want, st)
			var want []ua.StatusCode
			if tc.bad != nil {
				want = make([]ua.StatusCode, len(tc.args))
			}
			for _, n := range tc.bad {
				want[n] = ua.StatusBadOutOfRange
			}
			require.Equal(t, want, r.Codes)
		})
	}
}
