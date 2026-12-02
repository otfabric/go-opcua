// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"fmt"
	"runtime"
	"testing"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// wideFolder adds a folder with n HasComponent references to srv.
func wideFolder(srv *Server, n int) *ua.NodeID {
	ns := NewNodeNameSpace(srv, "urn:test:wide")
	folder := ns.AddNode(NewFolderNode(ua.NewStringNodeID(ns.ID(), "wide"), "wide"))
	for i := range n {
		folder.AddRef(ns.AddNewVariableStringNode(fmt.Sprintf("v%d", i), int32(i)), id.HasComponent, true)
	}
	return folder.ID()
}

// browseWide is a Browse of node with room for one reference, as many times
// as the session may hold continuation points and one more.
func browseWide(hdr *ua.RequestHeader, node *ua.NodeID, times int) *ua.BrowseRequest {
	req := &ua.BrowseRequest{RequestHeader: hdr, RequestedMaxReferencesPerNode: 1}
	for range times {
		req.NodesToBrowse = append(req.NodesToBrowse, &ua.BrowseDescription{
			NodeID:          node,
			BrowseDirection: ua.BrowseDirectionForward,
			ReferenceTypeID: ua.NewNumericNodeID(0, id.HierarchicalReferences),
			IncludeSubtypes: true,
			ResultMask:      uint32(ua.BrowseResultMaskAll),
		})
	}
	return req
}

func heapInUse() uint64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

// BenchmarkBrowseContinuationPointMemory reports the heap that the Browse
// continuation points of a 10000-reference folder hold when each of 100
// sessions keeps as many as it may.
func BenchmarkBrowseContinuationPointMemory(b *testing.B) {
	b.ReportAllocs()
	for range b.N {
		srv := newTestServer()
		svc := &ViewService{srv: srv}
		srv.view = svc
		node := wideFolder(srv, 10000)
		before := heapInUse()
		for range 100 {
			sess := srv.sb.NewSession()
			sess.activated.Store(true)
			hdr := &ua.RequestHeader{RequestHandle: 1, AuthenticationToken: sess.AuthTokenID}
			if _, err := svc.Browse(context.Background(), nil, browseWide(hdr, node, srv.cfg.browseContinuationPointLimit()+1), 1); err != nil {
				b.Fatal(err)
			}
		}
		after := heapInUse()
		b.ReportMetric(float64(after-before)/(1<<20), "MiB-held")
		b.ReportMetric(float64(svc.store().len()), "points")
		runtime.KeepAlive(svc)
	}
}
