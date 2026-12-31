//go:build interop

// SPDX-License-Identifier: MIT

// Self tests: a go-opcua client against the go-opcua server, for operations no
// adapter client offers. They are no evidence for another stack: the rows
// write.encoding-mask and browse.next-release of the peer clients are unverified.

package interop

import (
	"testing"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// TestGoServer_WriteEncodingMask: a Write of the value alone is accepted, one with
// a timestamp is Bad_WriteNotSupported (Part 4 §5.11.4.2).
func TestGoServer_WriteEncodingMask(t *testing.T) {
	endpoint := startGoServer(t)
	c := dialClient(t, endpoint)
	ctx, nsIdx := findNS(t, c)
	nodeID := ua.NewStringNodeID(nsIdx, "Access.ReadWrite")

	ok, err := c.Write(ctx, &ua.WriteRequest{
		NodesToWrite: []*ua.WriteValue{{
			NodeID: nodeID, AttributeID: ua.AttributeIDValue,
			Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(int32(11))},
		}},
	})
	if err != nil {
		t.Fatalf("value-only Write: %v", err)
	}
	if len(ok.Results) == 0 || ok.Results[0] != ua.StatusOK {
		t.Errorf("value-only Write: got %v", ok.Results)
	}

	bad, err := c.Write(ctx, &ua.WriteRequest{
		NodesToWrite: []*ua.WriteValue{{
			NodeID: nodeID, AttributeID: ua.AttributeIDValue,
			Value: &ua.DataValue{
				EncodingMask:    ua.DataValueValue | ua.DataValueServerTimestamp,
				Value:           ua.MustVariant(int32(12)),
				ServerTimestamp: time.Now(),
			},
		}},
	})
	if err != nil {
		t.Fatalf("timestamp Write: %v", err)
	}
	if len(bad.Results) == 0 || bad.Results[0] != ua.StatusBadWriteNotSupported {
		t.Errorf("timestamp Write: got %v, want BadWriteNotSupported", bad.Results)
	}
}

// TestGoServer_BrowseNextRelease: a continuation point that was released is gone
// (Part 4 §5.9.3).
func TestGoServer_BrowseNextRelease(t *testing.T) {
	endpoint := startGoServer(t)
	c := dialClient(t, endpoint)
	ctx, nsIdx := findNS(t, c)
	objectsID := ua.NewNumericNodeID(nsIdx, id.ObjectsFolder)

	resp, err := c.Browse(ctx, &ua.BrowseRequest{
		NodesToBrowse: []*ua.BrowseDescription{{
			NodeID: objectsID, BrowseDirection: ua.BrowseDirectionForward,
			ReferenceTypeID: ua.NewNumericNodeID(0, id.HierarchicalReferences),
			IncludeSubtypes: true, ResultMask: uint32(ua.BrowseResultMaskAll),
		}},
		RequestedMaxReferencesPerNode: 2,
	})
	if err != nil {
		t.Fatalf("Browse: %v", err)
	}
	cp := resp.Results[0].ContinuationPoint
	if len(cp) == 0 {
		t.Fatal("expected non-empty continuation point for BrowseNext release")
	}
	if _, err := c.BrowseNext(ctx, &ua.BrowseNextRequest{
		ContinuationPoints: [][]byte{cp}, ReleaseContinuationPoints: true,
	}); err != nil {
		t.Fatalf("release: %v", err)
	}
	again, err := c.BrowseNext(ctx, &ua.BrowseNextRequest{
		ContinuationPoints: [][]byte{cp},
	})
	if err != nil {
		t.Fatalf("after release: %v", err)
	}
	if again.Results[0].StatusCode != ua.StatusBadContinuationPointInvalid {
		t.Errorf("after release: got %v", again.Results[0].StatusCode)
	}
}
