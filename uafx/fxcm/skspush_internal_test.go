// SPDX-License-Identifier: MIT

package fxcm

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxstore"
)

// pushSession is an sksSession that answers Browse.
type pushSession struct {
	sksSession
	browse func(req *ua.BrowseRequest) (*ua.BrowseResponse, error)
}

func (s *pushSession) Browse(_ context.Context, req *ua.BrowseRequest) (*ua.BrowseResponse, error) {
	return s.browse(req)
}

type pushDialer struct{ s *pushSession }

func (d pushDialer) Dial(context.Context, ServerAddress) (Session, error) { return d.s, nil }

func testPushTarget() *ua.PubSubKeyPushTargetDataType {
	return &ua.PubSubKeyPushTargetDataType{
		ApplicationURI: "urn:t", EndpointURL: "opc.tcp://t:4840", SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256,
		RequestedKeyCount: 3, RetryInterval: 1000, SecurityGroups: []string{"g", "h"},
	}
}

// TestRemoteSKSPushResults: the results of the Methods of the push model
// (OPC 10000-14 §8.6.3, §8.6.4, §8.7.2, §8.7.3) as RemoteSKS takes them.
func TestRemoteSKSPushResults(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	errCall := errors.New("call failed")
	target := ua.NewNumericNodeID(1, 9)
	out := func(st ua.StatusCode, v any) *ua.CallMethodResult {
		r := &ua.CallMethodResult{StatusCode: st}
		if v != nil {
			r.OutputArguments = []*ua.Variant{ua.MustVariant(v)}
		}
		return r
	}
	codes := func(st ...ua.StatusCode) *ua.CallMethodResult { return out(0, st) }
	ok, added, gone := out(0, nil), out(0, target), out(ua.StatusBadNoMatch, nil)
	denied, unknown := out(ua.StatusBadUserAccessDenied, nil), out(ua.StatusBadNodeIDUnknown, nil)
	g, h := out(0, ua.NewNumericNodeID(1, 7)), out(0, ua.NewNumericNodeID(1, 8))
	refs := func(name string) *ua.BrowseResult {
		return &ua.BrowseResult{References: []*ua.ReferenceDescription{nil, {}, {
			// One of another server.
			BrowseName: &ua.QualifiedName{NamespaceIndex: 1, Name: name}, NodeID: ua.NewExpandedNodeID(ua.NewNumericNodeID(1, 10), "", 1),
		}, {
			BrowseName: &ua.QualifiedName{NamespaceIndex: 1, Name: name}, NodeID: ua.NewExpandedNodeID(target, "", 0),
		}}}
	}
	there := refs("urn:t")
	// A call that answers errCall is a nil answer.
	run := func(browse *ua.BrowseResult, answers []*ua.CallMethodResult) (*RemoteSKS, *[]*ua.CallMethodRequest) {
		reqs := &[]*ua.CallMethodRequest{}
		s := &pushSession{
			browse: func(*ua.BrowseRequest) (*ua.BrowseResponse, error) {
				if browse == nil {
					return nil, errCall
				}
				return &ua.BrowseResponse{Results: []*ua.BrowseResult{browse}}, nil
			},
		}
		s.call = func(req *ua.CallMethodRequest) (*ua.CallMethodResult, error) {
			a := answers[len(*reqs)]
			*reqs = append(*reqs, req)
			if a == nil {
				return nil, errCall
			}
			return a, nil
		}
		return &RemoteSKS{Dialer: pushDialer{s}}, reqs
	}
	check := func(name string, err, want error) {
		t.Helper()
		if want == nil {
			assert.NoError(t, err, name)
		} else {
			assert.ErrorIs(t, err, want, name)
		}
	}
	at := uafx.SecurityKeyServerAddress{Address: "opc.tcp://sks"}

	for name, tc := range map[string]struct {
		answers   []*ua.CallMethodResult
		created   bool
		connected []string
		want      error
	}{
		"added":                {[]*ua.CallMethodResult{added, g, h, codes(0, 0)}, true, []string{"g", "h"}, nil},
		"found":                {[]*ua.CallMethodResult{out(ua.StatusGoodDataIgnored, target), g, h, codes(0, ua.StatusGoodEntryReplaced)}, false, []string{"g"}, nil},
		"add fails":            {[]*ua.CallMethodResult{nil}, false, nil, errCall},
		"add refused":          {[]*ua.CallMethodResult{denied}, false, nil, ua.StatusBadUserAccessDenied},
		"add without a NodeId": {[]*ua.CallMethodResult{ok}, true, nil, ua.StatusBadUnexpectedError},
		"no group":             {[]*ua.CallMethodResult{added, gone}, true, nil, ua.StatusBadNoMatch},
		"group fails":          {[]*ua.CallMethodResult{added, g, nil}, true, nil, errCall},
		"connect fails":        {[]*ua.CallMethodResult{added, g, h, nil}, true, nil, errCall},
		"connect refused":      {[]*ua.CallMethodResult{added, g, h, denied}, true, nil, ua.StatusBadUserAccessDenied},
		"one result":           {[]*ua.CallMethodResult{added, g, h, codes(0)}, true, nil, ua.StatusBadUnexpectedError},
		"no result":            {[]*ua.CallMethodResult{added, g, h, ok}, true, nil, ua.StatusBadUnexpectedError},
		"one refused":          {[]*ua.CallMethodResult{added, g, h, codes(ua.StatusBadNodeIDInvalid, 0)}, true, []string{"h"}, ua.StatusBadNodeIDInvalid},
	} {
		r, reqs := run(there, tc.answers)
		created, connected, err := r.AddPushTarget(ctx, at, testPushTarget())
		check(name, err, tc.want)
		assert.Equal(t, tc.created, created, name)
		assert.Equal(t, tc.connected, connected, name)
		req := (*reqs)[0]
		assert.Equal(t, ua.NewNumericNodeID(0, id.PublishSubscribeKeyPushTargets), req.ObjectID)
		// "The default is Anonymous" (§8.7.2).
		tok, _ := req.InputArguments[3].Value().(*ua.ExtensionObject)
		assert.Equal(t, &ua.UserTokenPolicy{TokenType: ua.UserTokenTypeAnonymous}, tok.Value)
		if name == "added" {
			assert.Equal(t, target, (*reqs)[3].ObjectID, "ConnectSecurityGroups of the target")
		}
	}
	// A UserTokenType of the set.
	tgt := testPushTarget()
	tgt.SecurityGroups, tgt.UserTokenType = nil, &ua.UserTokenPolicy{PolicyID: "p", TokenType: ua.UserTokenTypeUserName}
	r, reqs := run(there, []*ua.CallMethodResult{added})
	created, _, err := r.AddPushTarget(ctx, at, tgt)
	require.NoError(t, err)
	assert.True(t, created)
	assert.Equal(t, tgt.UserTokenType, (*reqs)[0].InputArguments[3].Value().(*ua.ExtensionObject).Value)

	for name, tc := range map[string]struct {
		browse  *ua.BrowseResult
		answers []*ua.CallMethodResult
		want    error
	}{
		"disconnected":         {there, []*ua.CallMethodResult{g, h, codes(0, 0)}, nil},
		"no target":            {refs("urn:other"), nil, nil},
		"browse fails":         {nil, nil, errCall},
		"browse refused":       {&ua.BrowseResult{StatusCode: ua.StatusBadUserAccessDenied}, nil, ua.StatusBadUserAccessDenied},
		"browse incomplete":    {&ua.BrowseResult{ContinuationPoint: []byte{1}}, nil, ua.StatusBadTooManyMatches},
		"no group":             {there, []*ua.CallMethodResult{gone, gone}, nil},
		"one group":            {there, []*ua.CallMethodResult{gone, h, codes(0)}, nil},
		"group fails":          {there, []*ua.CallMethodResult{nil}, errCall},
		"disconnect fails":     {there, []*ua.CallMethodResult{g, h, nil}, errCall},
		"disconnect refused":   {there, []*ua.CallMethodResult{g, h, denied}, ua.StatusBadUserAccessDenied},
		"one result":           {there, []*ua.CallMethodResult{g, h, codes(0)}, ua.StatusBadUnexpectedError},
		"one refused":          {there, []*ua.CallMethodResult{g, h, codes(0, ua.StatusBadNodeIDInvalid)}, ua.StatusBadNodeIDInvalid},
		"group gone meanwhile": {there, []*ua.CallMethodResult{g, h, codes(ua.StatusBadNodeIDUnknown, 0)}, nil},
		"gone meanwhile":       {there, []*ua.CallMethodResult{g, h, unknown}, nil},
	} {
		r, reqs := run(tc.browse, tc.answers)
		check("disconnect: "+name, r.DisconnectSecurityGroups(ctx, at, "urn:t", []string{"g", "h"}), tc.want)
		assert.Len(t, *reqs, len(tc.answers), name)
	}
	for name, tc := range map[string]struct {
		browse  *ua.BrowseResult
		answers []*ua.CallMethodResult
		want    error
	}{
		"removed":        {there, []*ua.CallMethodResult{ok}, nil},
		"no target":      {refs("urn:other"), nil, nil},
		"browse fails":   {nil, nil, errCall},
		"remove fails":   {there, []*ua.CallMethodResult{nil}, errCall},
		"refused":        {there, []*ua.CallMethodResult{denied}, ua.StatusBadUserAccessDenied},
		"gone meanwhile": {there, []*ua.CallMethodResult{unknown}, nil},
	} {
		r, reqs := run(tc.browse, tc.answers)
		check("remove: "+name, r.RemovePushTarget(ctx, at, "urn:t"), tc.want)
		if name == "removed" {
			assert.Equal(t, target, (*reqs)[0].InputArguments[0].Value())
		}
	}
	// A Browse without a result.
	s := &pushSession{browse: func(*ua.BrowseRequest) (*ua.BrowseResponse, error) { return &ua.BrowseResponse{}, nil }}
	_, _, err = targetNode(ctx, s, "urn:t")
	assert.ErrorIs(t, err, ua.StatusBadUnexpectedError)
}

// TestLocalSKSPush: the push targets of a KeyPusher (OPC 10000-14 §8.7.2,
// §8.6.3, §8.6.4, §8.7.3).
func TestLocalSKSPush(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	at := uafx.SecurityKeyServerAddress{}
	ks := security.NewKeyService()
	kp, err := security.NewKeyPusher(ks, security.KeyPusherConfig{Dial: func(context.Context, security.PushTarget) (security.PushSession, error) {
		return nil, ua.StatusBadCommunicationError
	}})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = kp.Close() })
	l := &LocalSKS{KeyService: ks, KeyPusher: kp}
	_, err = l.AddSecurityGroup(ctx, at, testGroup())
	require.NoError(t, err)

	// The SecurityGroup h is not there: what was done comes with the error.
	created, connected, err := l.AddPushTarget(ctx, at, testPushTarget())
	assert.ErrorIs(t, err, ua.StatusBadNotFound)
	assert.True(t, created)
	assert.Equal(t, []string{"g"}, connected)
	tgt := testPushTarget()
	tgt.SecurityGroups = []string{"g"}
	created, connected, err = l.AddPushTarget(ctx, at, tgt)
	require.NoError(t, err)
	assert.False(t, created)
	assert.Empty(t, connected, "connected before")
	for name, edit := range map[string]func(*ua.PubSubKeyPushTargetDataType){
		"url":      func(x *ua.PubSubKeyPushTargetDataType) { x.EndpointURL = "opc.tcp://u:4840" },
		"policy":   func(x *ua.PubSubKeyPushTargetDataType) { x.SecurityPolicyURI = ua.SecurityPolicyURIAes128Sha256RsaOaep },
		"keys":     func(x *ua.PubSubKeyPushTargetDataType) { x.RequestedKeyCount = 4 },
		"interval": func(x *ua.PubSubKeyPushTargetDataType) { x.RetryInterval = 2000 },
	} {
		x := testPushTarget()
		edit(x)
		_, _, err := l.AddPushTarget(ctx, at, x)
		assert.ErrorIs(t, err, ua.StatusBadNodeIDExists, name)
	}
	// The PushTargetFolder and PushTargetProperties (§6.2.12.3).
	full := func(folder string, v string) *ua.PubSubKeyPushTargetDataType {
		x := testPushTarget()
		x.ApplicationURI, x.SecurityGroups, x.PushTargetFolder = "urn:full", nil, []string{folder}
		if v != "" {
			x.PushTargetProperties = []*ua.KeyValuePair{{Key: &ua.QualifiedName{Name: "k"}, Value: ua.MustVariant(v)}}
		}
		return x
	}
	for i, x := range []*ua.PubSubKeyPushTargetDataType{full("f", "v"), full("f", "v"), full("f", "")} {
		created, _, err = l.AddPushTarget(ctx, at, x)
		require.NoError(t, err)
		assert.Equal(t, i == 0, created)
	}
	st, _ := kp.PushTarget("urn:full")
	assert.Equal(t, []string{"f"}, st.Folder)
	assert.Equal(t, full("f", "v").PushTargetProperties, st.Properties)
	for _, x := range []*ua.PubSubKeyPushTargetDataType{full("g", "v"), full("f", "w")} {
		_, _, err = l.AddPushTarget(ctx, at, x)
		assert.ErrorIs(t, err, ua.StatusBadNodeIDExists)
	}
	for _, tc := range []struct {
		sks              SecurityKeyServer
		folder, property bool
	}{{l, true, true}, {&RemoteSKS{}, true, false}, {struct{ SecurityKeyPushServer }{l}, false, false}} {
		m := &Manager{opts: Options{SecurityKeyServer: tc.sks}}
		for i, ok := range []bool{tc.folder, tc.property} {
			x := testPushTarget()
			if i == 0 {
				x.PushTargetFolder = []string{"f"}
			} else {
				x.PushTargetProperties = full("f", "v").PushTargetProperties
			}
			err := m.checkSKS(&uafx.SecurityKeyServerAddressConf{UsePushModel: true, PubSubKeyPushTargets: []*ua.PubSubKeyPushTargetDataType{x}})
			if ok {
				assert.NoError(t, err)
			} else {
				assert.ErrorIs(t, err, ua.StatusBadNotSupported)
			}
		}
	}
	require.NoError(t, l.RemovePushTarget(ctx, at, "urn:full"))
	x := testPushTarget()
	x.ApplicationURI, x.SecurityPolicyURI = "urn:u", ua.SecurityPolicyURINone
	_, _, err = l.AddPushTarget(ctx, at, x)
	assert.ErrorIs(t, err, ua.StatusBadInvalidArgument)
	x.RetryInterval = 0
	_, _, err = l.AddPushTarget(ctx, at, x)
	assert.ErrorIs(t, err, ErrConfig)

	require.NoError(t, l.DisconnectSecurityGroups(ctx, at, "urn:t", []string{"g", "h"}))
	require.NoError(t, l.DisconnectSecurityGroups(ctx, at, "urn:none", []string{"g"}))
	require.NoError(t, l.RemovePushTarget(ctx, at, "urn:t"))
	require.NoError(t, l.RemovePushTarget(ctx, at, "urn:t"))
	require.NoError(t, kp.Close())
	assert.ErrorIs(t, l.DisconnectSecurityGroups(ctx, at, "urn:t", []string{"g"}), security.ErrPusherClosed)
	assert.ErrorIs(t, l.RemovePushTarget(ctx, at, "urn:t"), security.ErrPusherClosed)

	// Without a KeyPusher there is no push model.
	none := &LocalSKS{KeyService: ks}
	_, _, err = none.AddPushTarget(ctx, at, testPushTarget())
	assert.ErrorIs(t, err, ua.StatusBadNotSupported)
	assert.ErrorIs(t, none.DisconnectSecurityGroups(ctx, at, "urn:t", nil), ua.StatusBadNotSupported)
	assert.ErrorIs(t, none.RemovePushTarget(ctx, at, "urn:t"), ua.StatusBadNotSupported)
	assert.Nil(t, (&Manager{}).keyPushServer())
	assert.Nil(t, (&Manager{opts: Options{SecurityKeyServer: none}}).keyPushServer())
	assert.NotNil(t, (&Manager{opts: Options{SecurityKeyServer: l}}).keyPushServer())
}

// TestPushNeeds: a set has a push target of its own SKS in the push model
// only.
func TestPushNeeds(t *testing.T) {
	t.Parallel()
	conf := named("s")
	conf.SecurityKeyServer = &uafx.SecurityKeyServerAddressConf{Address: "opc.tcp://sks", ServerURI: "urn:sks", UsePushModel: true, PubSubKeyPushTargets: []*ua.PubSubKeyPushTargetDataType{nil, testPushTarget()}}
	r := PushTargetRecord{Address: "opc.tcp://sks", ServerURI: "urn:sks", ApplicationURI: "urn:t"}
	cfgs := []*Config{{conf: named("t")}, {conf: conf}}
	groups, used := needs(cfgs, false, r)
	assert.True(t, used)
	assert.Equal(t, []string{"g", "h"}, groups)
	_, used = needs(cfgs, false, PushTargetRecord{Address: "opc.tcp://sks", ServerURI: "urn:sks", ApplicationURI: "urn:u"})
	assert.False(t, used)
	conf.SecurityKeyServer.UsePushModel = false
	_, used = needs(cfgs, false, r)
	assert.False(t, used)
}

// TestPushRecords (design §3.2): a push target record that does not decode
// or is not valid is failed and retained; it blocks nothing, and the Manager
// does not take the push target as its own.
func TestPushRecords(t *testing.T) {
	t.Parallel()
	good := &pushRecord{Address: "opc.tcp://sks", ServerURI: "urn:sks", ApplicationURI: "urn:t", Created: true, SecurityGroups: []string{"g"}}
	k := pushKey(good.Address, good.ServerURI, good.ApplicationURI)
	for name, tc := range map[string]struct {
		key string
		v   any
	}{
		"no uri":    {pushKey("opc.tcp://sks", "urn:sks", ""), &pushRecord{Address: "opc.tcp://sks", ServerURI: "urn:sks"}},
		"wrong key": {pushKey("opc.tcp://sks", "urn:sks", "urn:u"), good},
		"corrupt":   {k, []byte{1, 2, 3}},
	} {
		st := encodeState(t, map[string]any{"counters": &countersRecord{}, tc.key: tc.v})
		l := decodeState(st)
		assert.Contains(t, l.failed, tc.key, name)
		assert.Empty(t, l.push, name)

		mem := &fxstore.MemoryStore{}
		m0 := storeManager(t, mem) // a store with its meta
		_, err := m0.Add(named("seed"))
		require.NoError(t, err)
		require.NoError(t, m0.Close())
		require.NoError(t, mem.Apply(context.Background(), fxstore.Batch{Puts: map[string][]byte{"cm/" + tc.key: st[tc.key]}}))
		m := storeManager(t, mem)
		ss, _ := m.StoreStatus()
		assert.Contains(t, ss.Failed, tc.key, name)
		assert.Empty(t, ss.BlockedAll, name)
		assert.Empty(t, m.PushTargets(), name)
		_, err = m.Add(named("s"))
		assert.NoError(t, err, name)
	}
	l := decodeState(encodeState(t, map[string]any{"counters": &countersRecord{}, k: good}))
	assert.Empty(t, l.failed)
	assert.Equal(t, map[string]PushTargetRecord{k: PushTargetRecord(*good)}, pushTargetsOf(l))
}
