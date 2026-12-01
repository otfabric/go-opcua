// SPDX-License-Identifier: MIT

package remote_test

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/nsindex"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/pubsub/remote"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// named is a reference to n with a BrowseName of the namespace ns.
func named(ns uint16, name string, n *ua.NodeID) *ua.ReferenceDescription {
	r := testutil.BrowseRef(name, n, 0, 0)
	r.BrowseName.NamespaceIndex = ns
	return r
}

// TestNames: the Methods, Status and State are those with a BrowseName of namespace
// 0, where OPC 10000-14 §9 defines them, and a Property prefers it.
func TestNames(t *testing.T) {
	t.Parallel()
	conn, only := ua.NewStringNodeID(1, "conn"), ua.NewStringNodeID(1, "only")
	array, vendor := ua.NewNumericNodeID(0, id.ServerNamespaceArray), ua.NewNumericNodeID(0, id.ServerServerArray)
	r := remote.New(testutil.NewBrowseClient(t, map[string][]*ua.ReferenceDescription{
		conn.String(): {named(1, "P", vendor), named(0, "P", array), named(1, "Status", vendor)},
		only.String(): {named(1, "P", array), named(1, "P", vendor)},
	}))
	ctx := context.Background()
	for _, n := range []*ua.NodeID{conn, only} {
		v, err := r.Property(ctx, n, "P")
		require.NoError(t, err)
		require.Contains(t, v.Value().([]string), "http://opcfoundation.org/UA/")
	}
	_, err := r.State(ctx, conn)
	require.ErrorIs(t, err, ua.StatusBadNotFound)
}

// TestMethodsOfTheSession: the NodeIds of the Methods are looked up again in another
// session, the server of which may have others.
func TestMethodsOfTheSession(t *testing.T) {
	t.Parallel()
	srv, err := server.New(server.InsecureNoSecurity(), server.EndPoint("localhost", 0), server.EnableAuthMode(ua.UserTokenTypeAnonymous), testutil.AdminRoles())
	require.NoError(t, err)
	conn := ua.NewStringNodeID(1, "conn")
	var mu sync.Mutex
	method := ua.NewNumericNodeID(0, id.PublishSubscribeRemoveConnection)
	var browses, called int
	srv.RegisterHandler(id.BrowseRequestEncodingDefaultBinary, func(_ context.Context, _ *uasc.SecureChannel, r ua.Request, _ uint32) (ua.Response, error) {
		mu.Lock()
		defer mu.Unlock()
		browses++
		vendor, m := named(1, "RemoveConnection", ua.NewStringNodeID(1, "vendor")), named(0, "RemoveConnection", method)
		return &ua.BrowseResponse{ResponseHeader: header(r), Results: []*ua.BrowseResult{{References: []*ua.ReferenceDescription{vendor, m}}}}, nil
	})
	srv.RegisterMethod(remote.PublishSubscribe, ua.NewNumericNodeID(0, id.PublishSubscribeRemoveConnection), func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		mu.Lock()
		defer mu.Unlock()
		called++
		return nil, ua.StatusOK
	})
	require.NoError(t, srv.Start(context.Background()))
	cleanup.Register(t, func() { _ = srv.Close() })
	c := testutil.NewTestClient(t, fmt.Sprintf("opc.tcp://localhost:%d", srv.Port()))
	r := remote.New(c)
	ctx := context.Background()
	remove := func() { require.NoError(t, r.RemoveConnection(ctx, conn)) }
	remove()
	remove()
	mu.Lock()
	require.Equal(t, 1, browses)
	method = ua.NewNumericNodeID(0, id.PublishSubscribeAddConnection)
	mu.Unlock()
	s, err := c.CreateSession(ctx, &uasc.SessionConfig{SessionTimeout: time.Minute})
	require.NoError(t, err)
	require.NoError(t, c.ActivateSession(ctx, s))
	err = r.RemoveConnection(ctx, conn)
	require.ErrorIs(t, err, ua.StatusBadMethodInvalid, "AddConnection has no handler")
	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, 2, browses)
	require.Equal(t, 2, called)
}

func header(r ua.Request) *ua.ResponseHeader {
	return &ua.ResponseHeader{Timestamp: time.Now(), RequestHandle: r.Header().RequestHandle,
		ServiceDiagnostics: &ua.DiagnosticInfo{}, AdditionalHeader: ua.NewExtensionObject(nil)}
}

// TestReadConfigurationNamespaces: the NamespaceIndexes of the file are those of its
// Namespaces, without that of index 0 (OPC 10000-5 §12.31) or with it, and those of
// the result those of the NamespaceArray.
func TestReadConfigurationNamespaces(t *testing.T) {
	t.Parallel()
	const uaURI, uri = "http://opcfoundation.org/UA/", "urn:remote:namespaces"
	srv, url := testutil.NewTestServer(t, testutil.AdminRoles())
	const own = "urn:remote:own"
	server.NewNodeNameSpace(srv, own)
	ns := server.NewNodeNameSpace(srv, uri)
	require.Greater(t, ns.ID(), uint16(1))
	var mu sync.Mutex
	var file []byte
	reg := func(m uint32, h func(in []*ua.Variant) []*ua.Variant) {
		srv.RegisterMethod(remote.PubSubConfiguration, ua.NewNumericNodeID(0, m), func(_ context.Context, _, _ *ua.NodeID, in []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
			mu.Lock()
			defer mu.Unlock()
			return h(in), ua.StatusOK
		})
	}
	reg(id.PublishSubscribePubSubConfigurationOpen, func([]*ua.Variant) []*ua.Variant { return []*ua.Variant{ua.MustVariant(uint32(1))} })
	reg(id.PublishSubscribePubSubConfigurationClose, func([]*ua.Variant) []*ua.Variant { return nil })
	reg(id.PublishSubscribePubSubConfigurationRead, func(in []*ua.Variant) []*ua.Variant {
		n, _ := in[1].Value().(int32)
		b := file[:min(len(file), int(n))]
		file = file[len(b):]
		return []*ua.Variant{ua.MustVariant(b)}
	})
	c := testutil.NewTestClient(t, url)
	r := remote.New(c)
	ctx := context.Background()
	for name, tc := range map[string]struct {
		namespaces []string
		index      uint16
		want       uint16 // 0: refused
	}{
		"none":                           {nil, ns.ID(), ns.ID()},
		"without that of index 0":        {[]string{uri, own}, 1, ns.ID()},
		"the second":                     {[]string{uri, own}, 2, 1},
		"with that of index 0":           {[]string{uaURI, uri}, 1, ns.ID()},
		"as the server has them":         {[]string{own}, 1, 1},
		"an index without namespace":     {[]string{own}, ns.ID(), 0},
		"another one":                    {[]string{uri}, 2, 0},
		"a namespace the server has not": {[]string{"urn:unknown"}, 1, 0},
	} {
		pds := pubsub.PublishedDataItems("d", pubsub.Var("v", ua.NewStringNodeID(tc.index, "v"), ua.TypeIDInt32))
		b, err := ua.Encode(&ua.UABinaryFileDataType{Namespaces: tc.namespaces, Body: ua.MustVariant(ua.NewExtensionObject(
			&ua.PubSubConfiguration2DataType{PublishedDataSets: []*ua.PublishedDataSetDataType{pds}}))})
		require.NoError(t, err)
		mu.Lock()
		file = b
		mu.Unlock()
		cfg, err := r.ReadConfiguration(ctx)
		if tc.want == 0 {
			require.ErrorIs(t, err, nsindex.ErrNamespace, name)
			continue
		}
		require.NoError(t, err, name)
		items, ok := cfg.PublishedDataSets[0].DataSetSource.Value.(*ua.PublishedDataItemsDataType)
		require.True(t, ok)
		require.Equal(t, ua.NewStringNodeID(tc.want, "v"), items.PublishedData[0].PublishedVariable, name)
	}
	// A server that does not tell its namespaces.
	mu.Lock()
	b, err := ua.Encode(&ua.UABinaryFileDataType{Namespaces: []string{own}, Body: ua.MustVariant(ua.NewExtensionObject(&ua.PubSubConfiguration2DataType{}))})
	file = b
	mu.Unlock()
	require.NoError(t, err)
	srv.Node(ua.NewNumericNodeID(0, id.ServerNamespaceArray)).SetValueFunc(func() *ua.DataValue { return server.DataValueFromValue(int32(1)) })
	_, err = r.ReadConfiguration(ctx)
	require.ErrorIs(t, err, errors.ErrInvalidNamespaceType)
}
