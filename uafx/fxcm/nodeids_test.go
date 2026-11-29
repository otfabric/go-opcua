// SPDX-License-Identifier: MIT

package fxcm

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxacid"
)

// refSession is a Session with the references of every Node, the targets of
// every browse path and the value of every Node.
type refSession struct {
	offlineSession
	refs    map[string][]*ua.ReferenceDescription
	targets []*ua.BrowsePathTarget
	reads   []*ua.NodeID
	values  map[string]any // by String identifier
}

func (s *refSession) Browse(_ context.Context, req *ua.BrowseRequest) (*ua.BrowseResponse, error) {
	return &ua.BrowseResponse{Results: []*ua.BrowseResult{{References: s.refs[req.NodesToBrowse[0].NodeID.String()]}}}, nil
}

func (s *refSession) TranslateBrowsePaths(_ context.Context, req *ua.TranslateBrowsePathsToNodeIDsRequest) (*ua.TranslateBrowsePathsToNodeIDsResponse, error) {
	res := &ua.TranslateBrowsePathsToNodeIDsResponse{}
	for range req.BrowsePaths {
		res.Results = append(res.Results, &ua.BrowsePathResult{Targets: s.targets})
	}
	return res, nil
}

func (s *refSession) Read(_ context.Context, req *ua.ReadRequest) (*ua.ReadResponse, error) {
	res := &ua.ReadResponse{}
	for _, r := range req.NodesToRead {
		s.reads = append(s.reads, r.NodeID)
		var v any = time.Unix(1, 0)
		if s.values != nil {
			v = s.values[r.NodeID.StringID()]
		}
		dv := &ua.DataValue{}
		if v != nil {
			dv = &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(v)}
		}
		res.Results = append(res.Results, dv)
	}
	return res, nil
}

// TestOtherServers: the Nodes of another server are not those of this one with
// the same NodeId (OPC 10000-4 §7.16).
func TestOtherServers(t *testing.T) {
	ctx := context.Background()
	const acNS = 4
	far, near := ua.NewStringNodeID(2, "far"), ua.NewStringNodeID(2, "near")
	ref := func(name string, ns uint16, n *ua.NodeID, server uint32) *ua.ReferenceDescription {
		return &ua.ReferenceDescription{NodeID: ua.NewExpandedNodeID(n, "", server), BrowseName: &ua.QualifiedName{NamespaceIndex: ns, Name: name}, NodeClass: ua.NodeClassObject}
	}
	s := &refSession{refs: map[string][]*ua.ReferenceDescription{}}
	tg := testTarget(s)
	tg.idx[fxacid.NamespaceURI] = acNS

	s.refs[near.String()] = []*ua.ReferenceDescription{ref("x", 0, far, 1), ref("x", 0, near, 0)}
	n, err := parentOf(ctx, tg, near, id.HasDataSetWriter)
	require.NoError(t, err)
	require.Equal(t, near, n)

	// The folder of the endpoints, and an endpoint, of another server.
	fe, folder := ua.NewStringNodeID(2, "fe"), ua.NewStringNodeID(2, "folder")
	s.refs[fe.String()] = []*ua.ReferenceDescription{ref("ConnectionEndpoints", acNS, far, 1), ref("ConnectionEndpoints", acNS, folder, 0)}
	s.refs[folder.String()] = []*ua.ReferenceDescription{ref("ep", acNS, far, 1), ref("ep", acNS, near, 0)}
	eps, err := observeName(ctx, tg, fe, "ep", &uafx.RelatedEndpoint{})
	require.NoError(t, err)
	require.Len(t, eps, 1)
	require.Equal(t, near, eps[0].NodeID)

	// The PublishedDataSet of another server is not the one of the set.
	s.refs[ua.NewNumericNodeID(0, id.PublishSubscribePublishedDataSets).String()] = []*ua.ReferenceDescription{ref("P", 0, far, 1)}
	a := &acRun{t: tg, comm: &commModel{
		cfg:  &ua.PubSubConfiguration2DataType{PublishedDataSets: []*ua.PublishedDataSetDataType{{Name: "P"}}},
		refs: []*ua.PubSubConfigurationRefDataType{{ConfigurationMask: ua.PubSubConfigurationRefMaskReferencePubDataset | ua.PubSubConfigurationRefMaskElementAdd}},
	}}
	require.NoError(t, (&run{}).reuseDataSets(ctx, a))
	require.Len(t, a.comm.refs, 1)

	// The namespace metadata of another server.
	s.refs[ua.NewNumericNodeID(0, id.ServerNamespaces).String()] = []*ua.ReferenceDescription{ref("ns", 0, far, 1)}
	require.Empty(t, tg.publicationDates(ctx))
	s.refs[ua.NewNumericNodeID(0, id.ServerNamespaces).String()] = []*ua.ReferenceDescription{ref("ns", 0, near, 0)}
	s.reads = nil
	s.targets = []*ua.BrowsePathTarget{{TargetID: ua.NewExpandedNodeID(far, "", 1), RemainingPathIndex: 0xffffffff}}
	require.NotEmpty(t, tg.publicationDates(ctx))
	require.Equal(t, []*ua.NodeID{ua.NewNumericNodeID(0, 0), ua.NewNumericNodeID(0, 0)}, s.reads)
	_, err = tg.translate(ctx, near, &ua.RelativePath{Elements: []*ua.RelativePathElement{{}}})
	require.Error(t, err)

	// The References of a connection endpoint to another server.
	controls := func(n *ua.NodeID, server uint32) *ua.ReferenceDescription {
		r := ref("c", 0, n, server)
		r.ReferenceTypeID, r.IsForward = ua.NewNumericNodeID(0, id.Controls), true
		return r
	}
	s.refs[near.String()] = []*ua.ReferenceDescription{controls(far, 1), controls(near, 0)}
	s.values = map[string]any{"Mode": int32(1), "IsPersistent": true, "CleanupTimeout": 1.0}
	for _, name := range []string{"Mode", "InputVariables", "OutputVariables", "IsPersistent", "CleanupTimeout", "RelatedEndpoint"} {
		s.refs[near.String()] = append(s.refs[near.String()], ref(name, acNS, ua.NewStringNodeID(2, name), 0))
	}
	act, err := readActual(ctx, tg, near)
	require.NoError(t, err)
	require.Equal(t, []*ua.NodeID{near}, act.controls)
}

// shortReads is a refSession whose Read returns res.
type shortReads struct {
	refSession
	res []*ua.DataValue
}

func (s *shortReads) Read(context.Context, *ua.ReadRequest) (*ua.ReadResponse, error) {
	return &ua.ReadResponse{Results: s.res}, nil
}

// TestReadPropsNotRead: a value that the server does not return is an error,
// also that of an optional Property it has; one it does not have is not read.
func TestReadPropsNotRead(t *testing.T) {
	ctx := context.Background()
	n := ua.NewStringNodeID(2, "group")
	s := &shortReads{}
	prop := func(name string) *ua.ReferenceDescription {
		return &ua.ReferenceDescription{NodeID: ua.NewExpandedNodeID(ua.NewStringNodeID(2, name), "", 0), BrowseName: &ua.QualifiedName{Name: name}}
	}
	s.refs = map[string][]*ua.ReferenceDescription{n.String(): {prop("SecurityMode")}}
	paths := []string{"SecurityMode", "SecurityKeyServices"}
	mode := &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(int32(1))}

	s.res = []*ua.DataValue{mode}
	got, err := readProps(ctx, testTarget(s), n, paths)
	require.NoError(t, err)
	require.Equal(t, map[string]*ua.Variant{"SecurityMode": mode.Value}, got)

	s.res = []*ua.DataValue{mode, mode}
	_, err = readProps(ctx, testTarget(s), n, paths)
	require.ErrorContains(t, err, "2 results")

	s.refs[n.String()] = append(s.refs[n.String()], prop("SecurityKeyServices"))
	for _, dv := range []*ua.DataValue{nil, {EncodingMask: ua.DataValueStatusCode, Status: ua.StatusBadUserAccessDenied}} {
		s.res = []*ua.DataValue{mode, dv}
		_, err = readProps(ctx, testTarget(s), n, paths)
		require.ErrorContains(t, err, "the SecurityKeyServices of ")
	}
}
