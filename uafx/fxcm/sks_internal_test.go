// SPDX-License-Identifier: MIT

package fxcm

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxstore"
)

// sksSession is a Session of an SKS whose Method calls answer call.
type sksSession struct {
	Session
	call func(req *ua.CallMethodRequest) (*ua.CallMethodResult, error)
	// refs are the results of Browse by NodeId, of the inverse References too;
	// others have no References.
	refs map[string]*ua.BrowseResult
}

func (s *sksSession) Browse(_ context.Context, req *ua.BrowseRequest) (*ua.BrowseResponse, error) {
	res := s.refs[req.NodesToBrowse[0].NodeID.String()]
	if res == nil {
		res = &ua.BrowseResult{}
	}
	// The caller may change it.
	return &ua.BrowseResponse{Results: []*ua.BrowseResult{{StatusCode: res.StatusCode, References: slices.Clone(res.References)}}}, nil
}

func (s *sksSession) Call(_ context.Context, req *ua.CallMethodRequest) (*ua.CallMethodResult, error) {
	return s.call(req)
}

func (s *sksSession) Close(context.Context) error { return nil }

type sksDialer struct{ s *sksSession }

func (d sksDialer) Dial(context.Context, ServerAddress) (Session, error) { return d.s, nil }

func testGroup() *ua.SecurityGroupDataType {
	return &ua.SecurityGroupDataType{Name: "g", KeyLifetime: 1000, SecurityPolicyURI: security.PolicyURIAes128CTR, MaxFutureKeyCount: 1}
}

// TestRemoteSKSResults: the results of the Methods of an SKS (OPC 10000-14
// §8.3.3, §8.5.2, §8.5.3) as RemoteSKS takes them.
func TestRemoteSKSResults(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	errCall := errors.New("call failed")
	nid := ua.NewNumericNodeID(1, 7)
	found := &ua.CallMethodResult{OutputArguments: []*ua.Variant{ua.MustVariant(nid)}}
	type answer struct {
		res *ua.CallMethodResult
		err error
	}
	run := func(answers ...answer) (*RemoteSKS, *[]*ua.CallMethodRequest) {
		var reqs []*ua.CallMethodRequest
		s := &sksSession{call: func(req *ua.CallMethodRequest) (*ua.CallMethodResult, error) {
			a := answers[len(reqs)]
			reqs = append(reqs, req)
			return a.res, a.err
		}}
		return &RemoteSKS{Dialer: sksDialer{s}}, &reqs
	}

	// Without an Address there is no remote SKS (Part 81 §9.3.2).
	r, reqs := run()
	_, err := r.AddSecurityGroup(ctx, uafx.SecurityKeyServerAddress{ServerURI: "urn:sks"}, testGroup())
	assert.ErrorIs(t, err, ErrConfig)
	assert.ErrorIs(t, err, ua.StatusBadConfigurationError)
	assert.NotErrorIs(t, err, ErrSKSConnection)
	assert.Empty(t, *reqs)

	// AddSecurityGroup: the SecurityGroupId is the Name (§6.2.12.2).
	at := uafx.SecurityKeyServerAddress{Address: "opc.tcp://sks"}
	r, reqs = run(answer{res: &ua.CallMethodResult{}})
	created, err := r.AddSecurityGroup(ctx, at, testGroup())
	require.NoError(t, err)
	assert.True(t, created)
	req := (*reqs)[0]
	assert.Equal(t, ua.NewNumericNodeID(0, id.PublishSubscribeSecurityGroupsAddSecurityGroup), req.MethodID)
	assert.Equal(t, "g", req.InputArguments[0].Value())
	r, _ = run(answer{err: errCall})
	_, err = r.AddSecurityGroup(ctx, at, testGroup())
	assert.ErrorIs(t, err, errCall)
	r, _ = run(answer{res: &ua.CallMethodResult{StatusCode: ua.StatusBadUserAccessDenied}})
	_, err = r.AddSecurityGroup(ctx, at, testGroup())
	assert.ErrorIs(t, err, ua.StatusBadUserAccessDenied)

	// RemoveSecurityGroup.
	for name, tc := range map[string]struct {
		answers []answer
		want    error
	}{
		"removed":              {[]answer{{res: found}, {res: &ua.CallMethodResult{}}}, nil},
		"removed meanwhile":    {[]answer{{res: found}, {res: &ua.CallMethodResult{StatusCode: ua.StatusBadNodeIDUnknown}}}, nil},
		"not there":            {[]answer{{res: &ua.CallMethodResult{StatusCode: ua.StatusBadNoMatch}}}, nil},
		"not found":            {[]answer{{res: &ua.CallMethodResult{StatusCode: ua.StatusBadNotFound}}}, nil},
		"get fails":            {[]answer{{err: errCall}}, errCall},
		"get refused":          {[]answer{{res: &ua.CallMethodResult{StatusCode: ua.StatusBadUserAccessDenied}}}, ua.StatusBadUserAccessDenied},
		"get without a NodeId": {[]answer{{res: &ua.CallMethodResult{}}}, ua.StatusBadUnexpectedError},
		"remove fails":         {[]answer{{res: found}, {err: errCall}}, errCall},
		"remove refused":       {[]answer{{res: found}, {res: &ua.CallMethodResult{StatusCode: ua.StatusBadUserAccessDenied}}}, ua.StatusBadUserAccessDenied},
	} {
		r, reqs := run(tc.answers...)
		err := r.RemoveSecurityGroup(ctx, at, "g")
		if tc.want == nil {
			assert.NoError(t, err, name)
		} else {
			assert.ErrorIs(t, err, tc.want, name)
		}
		if name == "removed" {
			assert.Equal(t, nid, (*reqs)[1].InputArguments[0].Value(), name)
		}
	}
}

// ref is a Reference to a node, of the type Organizes for a folder.
func ref(n uint32, name string, folder bool) *ua.ReferenceDescription {
	r := &ua.ReferenceDescription{BrowseName: &ua.QualifiedName{Name: name}, NodeID: ua.NewExpandedNodeID(ua.NewNumericNodeID(1, n), "", 0), ReferenceTypeID: ua.NewNumericNodeID(0, id.HasComponent)}
	if folder {
		r.ReferenceTypeID = ua.NewNumericNodeID(0, id.Organizes)
	}
	return r
}

// TestRemoteSKSFolderResults: a SecurityGroup or push target that the SKS has in
// another folder is none of the set, and a Method is called on the folder of its
// Object (OPC 10000-14 §8.5.1 to §8.5.3, §8.7.1 to §8.7.3).
func TestRemoteSKSFolderResults(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	at := uafx.SecurityKeyServerAddress{Address: "opc.tcp://sks"}
	groups, targets := ua.NewNumericNodeID(0, id.PublishSubscribeSecurityGroups).String(), ua.NewNumericNodeID(0, id.PublishSubscribeKeyPushTargets).String()
	const folder, object, sub = "ns=1;i=1", "ns=1;i=7", "ns=1;i=2"
	results := func(r ...*ua.ReferenceDescription) *ua.BrowseResult { return &ua.BrowseResult{References: r} }
	f := ref(1, "f", true)
	nid := ua.NewNumericNodeID(1, 7)
	found := &ua.CallMethodResult{StatusCode: ua.StatusGoodDataIgnored, OutputArguments: []*ua.Variant{ua.MustVariant("g"), ua.MustVariant(nid)}}
	foundTarget := &ua.CallMethodResult{StatusCode: ua.StatusGoodDataIgnored, OutputArguments: []*ua.Variant{ua.MustVariant(nid)}}
	get := &ua.CallMethodResult{OutputArguments: []*ua.Variant{ua.MustVariant(nid)}}
	denied := &ua.BrowseResult{StatusCode: ua.StatusBadUserAccessDenied}
	group := func() *ua.SecurityGroupDataType {
		g := testGroup()
		g.SecurityGroupFolder = []string{"f"}
		return g
	}
	target := func() *ua.PubSubKeyPushTargetDataType {
		x := testPushTarget()
		x.PushTargetFolder, x.SecurityGroups = []string{"f"}, nil
		return x
	}
	add := func(r *RemoteSKS) error { _, err := r.AddSecurityGroup(ctx, at, group()); return err }
	remove := func(r *RemoteSKS) error { return r.RemoveSecurityGroup(ctx, at, "g") }
	push := func(r *RemoteSKS) error { _, _, err := r.AddPushTarget(ctx, at, target()); return err }
	pull := func(r *RemoteSKS) error { return r.RemovePushTarget(ctx, at, "urn:t") }
	disconnect := func(r *RemoteSKS) error { return r.DisconnectSecurityGroups(ctx, at, "urn:t", nil) }
	for name, tc := range map[string]struct {
		refs    map[string]*ua.BrowseResult
		do      func(*RemoteSKS) error
		answers []*ua.CallMethodResult
		// on is the Object of the last call.
		on   string
		want error
	}{
		"group":                {map[string]*ua.BrowseResult{groups: results(f), object: results(f)}, add, []*ua.CallMethodResult{found}, folder, nil},
		"group, other folder":  {map[string]*ua.BrowseResult{groups: results(f), object: results(ref(2, "f", false))}, add, []*ua.CallMethodResult{found}, folder, ua.StatusBadNodeIDExists},
		"group, no folder":     {map[string]*ua.BrowseResult{groups: results(f)}, add, []*ua.CallMethodResult{found}, folder, ua.StatusBadNodeIDExists},
		"group, no result":     {map[string]*ua.BrowseResult{groups: results(f)}, add, []*ua.CallMethodResult{{StatusCode: ua.StatusGoodDataIgnored}}, folder, ua.StatusBadUnexpectedError},
		"group, denied":        {map[string]*ua.BrowseResult{groups: denied}, add, nil, "", ua.StatusBadUserAccessDenied},
		"group removed":        {map[string]*ua.BrowseResult{object: results(f)}, remove, []*ua.CallMethodResult{get, {}}, folder, nil},
		"group removed, root":  {nil, remove, []*ua.CallMethodResult{get, {}}, groups, nil},
		"group, parent denied": {map[string]*ua.BrowseResult{object: denied}, remove, []*ua.CallMethodResult{get}, "", ua.StatusBadUserAccessDenied},
		"target":               {map[string]*ua.BrowseResult{targets: results(f), object: results(f)}, push, []*ua.CallMethodResult{foundTarget}, folder, nil},
		"target, other folder": {map[string]*ua.BrowseResult{targets: results(f), object: results(ref(2, "f", false))}, push, []*ua.CallMethodResult{foundTarget}, folder, ua.StatusBadNodeIDExists},
		"target, denied":       {map[string]*ua.BrowseResult{targets: denied}, push, nil, "", ua.StatusBadUserAccessDenied},
		// The folders contain each other.
		"target removed":       {map[string]*ua.BrowseResult{targets: results(f, ref(1, "f", true)), folder: results(ref(2, "g", true), ref(8, "urn:u", false)), sub: results(f, ref(7, "urn:t", false))}, pull, []*ua.CallMethodResult{{}}, sub, nil},
		"two targets":          {map[string]*ua.BrowseResult{targets: results(f, ref(8, "urn:t", false)), folder: results(ref(7, "urn:t", false))}, pull, nil, "", ua.StatusBadTooManyMatches},
		"two targets, connect": {map[string]*ua.BrowseResult{targets: results(f, ref(8, "urn:t", false)), folder: results(ref(7, "urn:t", false))}, disconnect, nil, "", ua.StatusBadTooManyMatches},
		"folder gone":          {map[string]*ua.BrowseResult{targets: results(f, ref(8, "urn:t", false)), folder: {StatusCode: ua.StatusBadNodeIDUnknown}}, pull, []*ua.CallMethodResult{{}}, targets, nil},
		"folder denied":        {map[string]*ua.BrowseResult{targets: results(f, ref(8, "urn:t", false)), folder: denied}, pull, nil, "", ua.StatusBadUserAccessDenied},
	} {
		var reqs []*ua.CallMethodRequest
		s := &sksSession{refs: tc.refs, call: func(req *ua.CallMethodRequest) (*ua.CallMethodResult, error) {
			reqs = append(reqs, req)
			return tc.answers[len(reqs)-1], nil
		}}
		err := tc.do(&RemoteSKS{Dialer: sksDialer{s}})
		if tc.want == nil {
			assert.NoError(t, err, name)
		} else {
			assert.ErrorIs(t, err, tc.want, name)
		}
		assert.Len(t, reqs, len(tc.answers), name)
		if tc.on != "" {
			assert.Equal(t, tc.on, reqs[len(reqs)-1].ObjectID.String(), name)
		}
	}
}

// TestLocalSKS: AddSecurityGroup of a KeyService adds, finds and refuses
// (OPC 10000-14 §8.5.2); RemoveSecurityGroup of one that is not there is
// no error.
func TestLocalSKS(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	l := &LocalSKS{KeyService: security.NewKeyService()}
	created, err := l.AddSecurityGroup(ctx, uafx.SecurityKeyServerAddress{}, testGroup())
	require.NoError(t, err)
	assert.True(t, created)
	created, err = l.AddSecurityGroup(ctx, uafx.SecurityKeyServerAddress{}, testGroup())
	require.NoError(t, err)
	assert.False(t, created)
	other := testGroup()
	other.MaxPastKeyCount = 3
	_, err = l.AddSecurityGroup(ctx, uafx.SecurityKeyServerAddress{}, other)
	assert.ErrorIs(t, err, ua.StatusBadNodeIDExists)
	_, err = l.AddSecurityGroup(ctx, uafx.SecurityKeyServerAddress{}, &ua.SecurityGroupDataType{Name: "x", KeyLifetime: 1, GroupProperties: []*ua.KeyValuePair{{}}})
	assert.ErrorIs(t, err, ErrConfig)
	require.NoError(t, l.RemoveSecurityGroup(ctx, uafx.SecurityKeyServerAddress{}, "g"))
	require.NoError(t, l.RemoveSecurityGroup(ctx, uafx.SecurityKeyServerAddress{}, "g"))
}

// TestLocalSKSOptions: the RolePermissions, GroupProperties and SecurityGroupFolder of
// a SecurityGroup (OPC 10000-14 §6.2.12.2) are those of the group of the KeyService;
// the SKS Methods have no argument for them (§8.5.2).
func TestLocalSKSOptions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	l := &LocalSKS{KeyService: security.NewKeyService()}
	at := uafx.SecurityKeyServerAddress{Address: "opc.tcp://sks"}
	perms := func(role uint32) []*ua.RolePermissionType {
		return []*ua.RolePermissionType{{RoleID: ua.NewNumericNodeID(0, role), Permissions: ua.PermissionTypeCall}}
	}
	props := func(v any) []*ua.KeyValuePair {
		return []*ua.KeyValuePair{{Key: &ua.QualifiedName{Name: "k"}, Value: ua.MustVariant(v)}}
	}
	full := func(edit func(*ua.SecurityGroupDataType)) *ua.SecurityGroupDataType {
		g := testGroup()
		g.RolePermissions, g.GroupProperties, g.SecurityGroupFolder = perms(id.WellKnownRoleSecurityKeyServerAccess), props("v"), []string{"f"}
		if edit != nil {
			edit(g)
		}
		return g
	}
	created, err := l.AddSecurityGroup(ctx, at, full(nil))
	require.NoError(t, err)
	assert.True(t, created)
	cfg, _ := l.KeyService.SecurityGroup("g")
	assert.Equal(t, full(nil).RolePermissions, cfg.RolePermissions)
	assert.Equal(t, full(nil).GroupProperties, cfg.GroupProperties)
	assert.Equal(t, []string{"f"}, cfg.SecurityGroupFolder)
	for name, tc := range map[string]struct {
		edit func(*ua.SecurityGroupDataType)
		want error
	}{
		"same":              {nil, nil},
		"no RolePermission": {func(g *ua.SecurityGroupDataType) { g.RolePermissions = nil }, nil},
		"no property":       {func(g *ua.SecurityGroupDataType) { g.GroupProperties = nil }, nil},
		"other role":        {func(g *ua.SecurityGroupDataType) { g.RolePermissions = perms(id.WellKnownRoleObserver) }, ua.StatusBadNodeIDExists},
		"other property":    {func(g *ua.SecurityGroupDataType) { g.GroupProperties = props("w") }, ua.StatusBadNodeIDExists},
		"other folder":      {func(g *ua.SecurityGroupDataType) { g.SecurityGroupFolder = nil }, ua.StatusBadNodeIDExists},
		"null permission":   {func(g *ua.SecurityGroupDataType) { g.RolePermissions = []*ua.RolePermissionType{nil} }, ErrConfig},
		"no role":           {func(g *ua.SecurityGroupDataType) { g.RolePermissions = perms(0) }, ErrConfig},
		"null property":     {func(g *ua.SecurityGroupDataType) { g.GroupProperties = []*ua.KeyValuePair{nil} }, ErrConfig},
		"no key":            {func(g *ua.SecurityGroupDataType) { g.GroupProperties[0].Key.Name = "" }, ErrConfig},
		"no folder name":    {func(g *ua.SecurityGroupDataType) { g.SecurityGroupFolder = []string{""} }, ErrConfig},
	} {
		created, err := l.AddSecurityGroup(ctx, at, full(tc.edit))
		assert.False(t, created, name)
		if tc.want == nil {
			assert.NoError(t, err, name)
		} else {
			assert.ErrorIs(t, err, tc.want, name)
		}
	}

	// A RemoteSKS and a SecurityKeyServer that does not say it takes them.
	plain := struct{ SecurityKeyServer }{l}
	for name, edit := range map[string]func(*ua.SecurityGroupDataType){
		"RolePermissions":     func(g *ua.SecurityGroupDataType) { g.RolePermissions = full(nil).RolePermissions },
		"GroupProperties":     func(g *ua.SecurityGroupDataType) { g.GroupProperties = full(nil).GroupProperties },
		"SecurityGroupFolder": func(g *ua.SecurityGroupDataType) { g.SecurityGroupFolder = []string{"f"} },
	} {
		g := testGroup()
		edit(g)
		conf := &uafx.SecurityKeyServerAddressConf{Address: "opc.tcp://sks", SecurityGroups: []*ua.SecurityGroupDataType{g}}
		for _, sks := range []SecurityKeyServer{&RemoteSKS{}, plain} {
			err := (&Manager{opts: Options{SecurityKeyServer: sks}}).checkSKS(conf)
			if _, remote := sks.(*RemoteSKS); remote && name == "SecurityGroupFolder" {
				assert.NoError(t, err, "a folder the SKS may have")
				continue
			}
			assert.ErrorIs(t, err, ua.StatusBadNotSupported, name)
		}
		if name != "SecurityGroupFolder" {
			_, err := (&RemoteSKS{}).AddSecurityGroup(ctx, at, g)
			assert.ErrorIs(t, err, ua.StatusBadNotSupported, name)
		}
		assert.NoError(t, (&Manager{opts: Options{SecurityKeyServer: l}}).checkSKS(conf), name)
	}
}

// TestFillSecurityKeyServices: only the secured groups and readers of a
// SecurityGroup of the set that name no SKS get the SKS of the set (E.5;
// OPC 10000-14 §6.2.5.4 Table 40).
func TestFillSecurityKeyServices(t *testing.T) {
	t.Parallel()
	m := &Manager{opts: Options{SecurityKeyServer: &LocalSKS{}}}
	conf := named("s")
	conf.SecurityKeyServer = &uafx.SecurityKeyServerAddressConf{Address: "opc.tcp://sks", ServerURI: "urn:sks", SecurityGroups: []*ua.SecurityGroupDataType{nil, testGroup()}}
	c := &Config{conf: conf}
	own := []*ua.EndpointDescription{{EndpointURL: "opc.tcp://own"}}
	enc := ua.MessageSecurityModeSignAndEncrypt
	cfg := &ua.PubSubConfiguration2DataType{Connections: []*ua.PubSubConnectionDataType{nil, {
		WriterGroups: []*ua.WriterGroupDataType{nil,
			{SecurityMode: enc, SecurityGroupID: "g"},
			{SecurityMode: ua.MessageSecurityModeNone, SecurityGroupID: "g"},
			{SecurityMode: enc, SecurityGroupID: "other"},
			{SecurityMode: enc, SecurityGroupID: "g", SecurityKeyServices: own},
		},
		ReaderGroups: []*ua.ReaderGroupDataType{nil, {
			SecurityMode: ua.MessageSecurityModeSign, SecurityGroupID: "g",
			DataSetReaders: []*ua.DataSetReaderDataType{nil, {SecurityMode: enc, SecurityGroupID: "g"}},
		}},
	}}}
	m.fillSecurityKeyServices(c, cfg)
	wgs := cfg.Connections[1].WriterGroups
	require.Len(t, wgs[1].SecurityKeyServices, 1)
	assert.Equal(t, "urn:sks", wgs[1].SecurityKeyServices[0].Server.ApplicationURI)
	assert.Empty(t, wgs[2].SecurityKeyServices)
	assert.Empty(t, wgs[3].SecurityKeyServices)
	assert.Equal(t, own, wgs[4].SecurityKeyServices)
	rg := cfg.Connections[1].ReaderGroups[1]
	assert.Len(t, rg.SecurityKeyServices, 1)
	assert.Len(t, rg.DataSetReaders[1].SecurityKeyServices, 1)

	// A co-located SKS without an Address, and the push model: nothing.
	for _, edit := range []func(*uafx.SecurityKeyServerAddressConf){
		func(s *uafx.SecurityKeyServerAddressConf) { s.Address = "" },
		func(s *uafx.SecurityKeyServerAddressConf) { s.UsePushModel = true },
	} {
		edit(conf.SecurityKeyServer)
		cfg := &ua.PubSubConfiguration2DataType{Connections: []*ua.PubSubConnectionDataType{{WriterGroups: []*ua.WriterGroupDataType{{SecurityMode: enc, SecurityGroupID: "g"}}}}}
		m.fillSecurityKeyServices(c, cfg)
		assert.Empty(t, cfg.Connections[0].WriterGroups[0].SecurityKeyServices)
		conf.SecurityKeyServer.Address, conf.SecurityKeyServer.UsePushModel = "opc.tcp://sks", false
	}
}

// TestSKSLists: a set lists a SecurityGroup of its own SKS only.
func TestSKSLists(t *testing.T) {
	t.Parallel()
	conf := named("s")
	conf.SecurityKeyServer = &uafx.SecurityKeyServerAddressConf{Address: "opc.tcp://sks", ServerURI: "urn:sks", SecurityGroups: []*ua.SecurityGroupDataType{testGroup()}}
	c := &Config{conf: conf}
	r := SecurityGroupRecord{Address: "opc.tcp://sks", ServerURI: "urn:sks", SecurityGroupID: "g"}
	assert.True(t, lists(c, false, r))
	r.Address = "opc.tcp://other"
	assert.False(t, lists(c, false, r))
	assert.True(t, lists(c, true, r), "a LocalSKS is the SKS of every set")
	assert.False(t, lists(&Config{conf: named("t")}, false, r))
}

// TestSKSRecords (design §3.2): a SecurityGroup record that does not
// decode or is not valid is failed and retained; it blocks nothing, and the
// Manager does not take the SecurityGroup as its own.
func TestSKSRecords(t *testing.T) {
	t.Parallel()
	good := &sksRecord{Address: "opc.tcp://sks", ServerURI: "urn:sks", SecurityGroupID: "g"}
	k := sksKey(good.Address, good.ServerURI, good.SecurityGroupID)
	for name, tc := range map[string]struct {
		key string
		v   any
	}{
		"no id":     {sksKey("opc.tcp://sks", "urn:sks", ""), &sksRecord{Address: "opc.tcp://sks", ServerURI: "urn:sks"}},
		"wrong key": {sksKey("opc.tcp://sks", "urn:sks", "h"), good},
		"corrupt":   {k, []byte{1, 2, 3}},
	} {
		st := encodeState(t, map[string]any{"counters": &countersRecord{}, tc.key: tc.v})
		l := decodeState(st)
		assert.Contains(t, l.failed, tc.key, name)
		assert.Empty(t, l.sks, name)

		mem := &fxstore.MemoryStore{}
		// A store with its meta (a write of a Manager), and the record.
		m0 := storeManager(t, mem)
		_, err := m0.Add(named("seed"))
		require.NoError(t, err)
		require.NoError(t, m0.Close())
		b := fxstore.Batch{Puts: map[string][]byte{}, Deletes: []string{"cm/" + setStoreKey(KeyOf(named("seed")))}}
		for k, v := range st {
			if k != "counters" {
				b.Puts["cm/"+k] = v
			}
		}
		require.NoError(t, mem.Apply(context.Background(), b))
		m := storeManager(t, mem)
		ss, _ := m.StoreStatus()
		assert.Contains(t, ss.Failed, tc.key, name)
		assert.Empty(t, ss.BlockedAll, name)
		assert.Empty(t, m.SecurityGroups(), name)
		_, err = m.Add(named("s"))
		assert.NoError(t, err, name)
	}
	l := decodeState(encodeState(t, map[string]any{"counters": &countersRecord{}, k: good}))
	assert.Empty(t, l.failed)
	assert.Equal(t, map[string]SecurityGroupRecord{k: good.group()}, groupsOf(l))
}
