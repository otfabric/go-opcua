//go:build interop

// SPDX-License-Identifier: MIT

// go-opcua client → awcullen server: session, view, attribute, method and
// subscription services, and the secured endpoints. The capabilities asserted
// with helpers shared by all peers are in awcullen_peer_test.go.

package interop

import (
	"context"
	"crypto/x509"
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	opcua "github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// awcullenFixtureInt32 is the value of Scalar.Int32 in the baseline fixture.
const awcullenFixtureInt32 int32 = -123456789

// requireAwcullenInt32 reads Scalar.Int32 with c and compares it with the
// fixture: a session that serves requests.
func requireAwcullenInt32(t *testing.T, c *opcua.Client) {
	t.Helper()
	ctx, nsIdx := findNS(t, c)
	v, err := c.Node(ua.NewStringNodeID(nsIdx, "Scalar.Int32")).Value(ctx)
	if err != nil {
		t.Fatalf("Value(Scalar.Int32): %v", err)
	}
	if got := v.Value(); got != awcullenFixtureInt32 {
		t.Fatalf("Scalar.Int32 = %v (%T), want %d", got, got, awcullenFixtureInt32)
	}
}

func TestAwcullenServer_Connect(t *testing.T) {
	h := startAwcullenServer(t)
	t.Run("coverage/session.connect/go-client-to-awcullen-server", func(t *testing.T) {
		requireAwcullenInt32(t, dialClient(t, h.endpoint))
	})
	t.Run("coverage/session.namespace/go-client-to-awcullen-server", func(t *testing.T) {
		c := dialClient(t, h.endpoint)
		if _, nsIdx := findNS(t, c); nsIdx == 0 {
			t.Errorf("the interop namespace has index 0")
		}
	})
}

// TestAwcullenServer_VerifyServerEndpoints: the go-opcua client compares the
// GetEndpoints list of the server with the serverEndpoints of its CreateSession
// response (OPC 10000-4 §5.7.2.2; see dotnet_verify_endpoints_test.go).
func TestAwcullenServer_VerifyServerEndpoints(t *testing.T) {
	h := startAwcullenSecureServer(t)
	t.Run("coverage/session.verify-server-endpoints/go-client-to-awcullen-server", func(t *testing.T) {
		requireAwcullenInt32(t, connectVerifiedClient(t, h.endpoint, "None", ua.MessageSecurityModeNone, false))
		requireAwcullenInt32(t, connectVerifiedClient(t, h.endpoint, "Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt, false))
	})
}

// awcullenBrowse is one Browse of the hierarchical references of node.
func awcullenBrowse(t *testing.T, ctx context.Context, c *opcua.Client, node *ua.NodeID, classes ua.NodeClass, mask ua.BrowseResultMask, maxRefs uint32) *ua.BrowseResult {
	t.Helper()
	resp, err := c.Browse(ctx, &ua.BrowseRequest{
		NodesToBrowse: []*ua.BrowseDescription{{
			NodeID: node, BrowseDirection: ua.BrowseDirectionForward,
			ReferenceTypeID: ua.NewNumericNodeID(0, id.HierarchicalReferences), IncludeSubtypes: true,
			NodeClassMask: uint32(classes), ResultMask: uint32(mask),
		}},
		RequestedMaxReferencesPerNode: maxRefs,
	})
	if err != nil {
		t.Fatalf("Browse(%s): %v", node, err)
	}
	if len(resp.Results) != 1 {
		t.Fatalf("Browse(%s): %d results, want 1", node, len(resp.Results))
	}
	return resp.Results[0]
}

// awcullenBrowseGood is awcullenBrowse of a node that has references.
func awcullenBrowseGood(t *testing.T, ctx context.Context, c *opcua.Client, node *ua.NodeID, classes ua.NodeClass, mask ua.BrowseResultMask, maxRefs uint32) *ua.BrowseResult {
	t.Helper()
	r := awcullenBrowse(t, ctx, c, node, classes, mask, maxRefs)
	if r.StatusCode != ua.StatusOK || len(r.References) == 0 {
		t.Fatalf("Browse(%s): %v with %d references", node, r.StatusCode, len(r.References))
	}
	return r
}

// browseNames are the names in the references of a Browse.
func browseNames(refs []*ua.ReferenceDescription) []string {
	names := make([]string, 0, len(refs))
	for _, r := range refs {
		if r.BrowseName != nil {
			names = append(names, r.BrowseName.Name)
		}
	}
	return names
}

func requireBrowseNames(t *testing.T, refs []*ua.ReferenceDescription, want ...string) {
	t.Helper()
	names := browseNames(refs)
	for _, w := range want {
		if !slices.Contains(names, w) {
			t.Errorf("%s is not among the references: %v", w, names)
		}
	}
}

func TestAwcullenServer_Browse(t *testing.T) {
	h := startAwcullenServer(t)
	c := dialClient(t, h.endpoint)
	ctx, nsIdx := findNS(t, c)
	objects := ua.NewNumericNodeID(0, id.ObjectsFolder)
	scalars := ua.NewStringNodeID(nsIdx, "Scalars")
	all := awcullenBrowseGood(t, ctx, c, scalars, ua.NodeClassAll, ua.BrowseResultMaskAll, 0)

	t.Run("coverage/browse.objects/go-client-to-awcullen-server", func(t *testing.T) {
		requireBrowseNames(t, awcullenBrowseGood(t, ctx, c, objects, ua.NodeClassAll, ua.BrowseResultMaskAll, 0).References, "Server")
	})
	t.Run("coverage/browse.namespace/go-client-to-awcullen-server", func(t *testing.T) {
		// The fixture folders are children of Objects or of one folder below it.
		var refs []*ua.ReferenceDescription
		for _, r := range awcullenBrowseGood(t, ctx, c, objects, ua.NodeClassAll, ua.BrowseResultMaskAll, 0).References {
			refs = append(refs, r)
			if r.NodeID.NodeID.Namespace() == nsIdx {
				refs = append(refs, awcullenBrowse(t, ctx, c, r.NodeID.NodeID, ua.NodeClassAll, ua.BrowseResultMaskAll, 0).References...)
			}
		}
		requireBrowseNames(t, refs, "Scalars", "Arrays", "Dynamic", "Methods", "Access", "DataValues")
	})
	t.Run("coverage/browse.scalars-folder/go-client-to-awcullen-server", func(t *testing.T) {
		requireBrowseNames(t, all.References, "Scalar.Boolean", "Scalar.Int32", "Scalar.Double", "Scalar.String", "Scalar.StatusCode")
	})
	t.Run("coverage/browse.next/go-client-to-awcullen-server", func(t *testing.T) {
		r := awcullenBrowseGood(t, ctx, c, scalars, ua.NodeClassAll, ua.BrowseResultMaskAll, 3)
		refs := r.References
		if len(refs) > 3 || len(r.ContinuationPoint) == 0 {
			t.Fatalf("Browse with RequestedMaxReferencesPerNode 3: %d references, continuation point %x", len(refs), r.ContinuationPoint)
		}
		for cp := r.ContinuationPoint; len(cp) > 0; {
			next, err := c.BrowseNext(ctx, &ua.BrowseNextRequest{ContinuationPoints: [][]byte{cp}})
			if err != nil {
				t.Fatalf("BrowseNext: %v", err)
			}
			if len(next.Results) != 1 || next.Results[0].StatusCode != ua.StatusOK || len(next.Results[0].References) > 3 {
				t.Fatalf("BrowseNext: %+v", next.Results)
			}
			refs = append(refs, next.Results[0].References...)
			cp = next.Results[0].ContinuationPoint
		}
		if got, want := browseNames(refs), browseNames(all.References); !slices.Equal(got, want) {
			t.Errorf("pages of 3: %v, want the references of one Browse %v", got, want)
		}
	})
	t.Run("coverage/browse.next-release/go-client-to-awcullen-server", func(t *testing.T) {
		cp := awcullenBrowseGood(t, ctx, c, scalars, ua.NodeClassAll, ua.BrowseResultMaskAll, 3).ContinuationPoint
		if len(cp) == 0 {
			t.Fatal("Browse with RequestedMaxReferencesPerNode 3 returned no ContinuationPoint")
		}
		rel, err := c.BrowseNext(ctx, &ua.BrowseNextRequest{ContinuationPoints: [][]byte{cp}, ReleaseContinuationPoints: true})
		if err != nil {
			t.Fatalf("BrowseNext with ReleaseContinuationPoints: %v", err)
		}
		if len(rel.Results) > 0 && rel.Results[0].StatusCode != ua.StatusOK {
			t.Errorf("release: %v, want Good", rel.Results[0].StatusCode)
		}
		again, err := c.BrowseNext(ctx, &ua.BrowseNextRequest{ContinuationPoints: [][]byte{cp}})
		if err != nil {
			t.Fatalf("BrowseNext after the release: %v", err)
		}
		if len(again.Results) != 1 || again.Results[0].StatusCode != ua.StatusBadContinuationPointInvalid {
			t.Errorf("BrowseNext after the release: %+v, want BadContinuationPointInvalid", again.Results)
		}
	})
	t.Run("coverage/browse.result-mask/go-client-to-awcullen-server", func(t *testing.T) {
		for _, r := range awcullenBrowseGood(t, ctx, c, scalars, ua.NodeClassAll, ua.BrowseResultMaskBrowseName, 0).References {
			if r.BrowseName == nil || r.BrowseName.Name == "" {
				t.Errorf("BrowseName missing with the ResultMask BrowseName")
			}
			if r.DisplayName != nil && r.DisplayName.Text != "" || r.NodeClass != 0 {
				t.Errorf("DisplayName %v and NodeClass %v with the ResultMask BrowseName", r.DisplayName, r.NodeClass)
			}
		}
	})
	t.Run("coverage/browse.filtering/go-client-to-awcullen-server", func(t *testing.T) {
		// The Objects folder has Objects and no Variables; Scalars has Variables only.
		for _, r := range awcullenBrowseGood(t, ctx, c, scalars, ua.NodeClassVariable, ua.BrowseResultMaskAll, 0).References {
			if r.NodeClass != ua.NodeClassVariable {
				t.Errorf("%s has NodeClass %v, want Variable", r.BrowseName.Name, r.NodeClass)
			}
		}
		if r := awcullenBrowse(t, ctx, c, scalars, ua.NodeClassMethod, ua.BrowseResultMaskAll, 0); r.StatusCode != ua.StatusOK || len(r.References) != 0 {
			t.Errorf("Methods below Scalars: %v with %v, want none", r.StatusCode, browseNames(r.References))
		}
	})
}

// awcullenScalars are the scalars and arrays of the baseline fixture as the
// go-opcua client decodes them.
var awcullenScalars = map[string]any{
	"Scalar.Boolean":       true,
	"Scalar.SByte":         int8(-100),
	"Scalar.Byte":          uint8(200),
	"Scalar.Int16":         int16(-12345),
	"Scalar.UInt16":        uint16(54321),
	"Scalar.Int32":         awcullenFixtureInt32,
	"Scalar.UInt32":        uint32(3234567890),
	"Scalar.Int64":         int64(-1234567890123456789),
	"Scalar.UInt64":        uint64(12345678901234567890),
	"Scalar.Float":         float32(12.5),
	"Scalar.Double":        -12345.6789,
	"Scalar.String":        "OPC UA \u2013 \u517c\u5bb9\u6027 \u2013 \u0394",
	"Scalar.DateTime":      time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC),
	"Scalar.Guid":          ua.NewGUID("72962B91-FA75-4AE6-8D28-B404DC7DAF63"),
	"Scalar.ByteString":    []byte("opcua-compat"),
	"Scalar.XmlElement":    ua.XMLElement("<compat>test</compat>"),
	"Scalar.NodeId":        ua.NewTwoByteNodeID(85),
	"Scalar.QualifiedName": &ua.QualifiedName{Name: "Objects"},
	"Scalar.LocalizedText": ua.NewLocalizedTextWithLocale("OPC UA Compatibility", "en"),
	"Scalar.StatusCode":    ua.StatusOK,
}

var awcullenArrays = map[string]any{
	"Array.Int32":      []int32{0, 1, -1, 2147483647, -2147483648, awcullenFixtureInt32},
	"Array.Empty":      []int32{},
	"Array.String":     []string{"alpha", "beta", "OPC UA \u2013 \u517c\u5bb9\u6027", ""},
	"Array.ByteString": [][]byte{{1, 2, 3}, {4, 5, 6}},
	"Array.Boolean":    []bool{true, false, true},
	"Array.Double":     []float64{0, 1.5, -1.5, 3.141592653589793},
	"Array.Matrix2D":   [][]float64{{1.1, 2.2}, {3.3, 4.4}, {5.5, 6.6}},
}

func TestAwcullenServer_Read(t *testing.T) {
	h := startAwcullenServer(t)
	c := dialClient(t, h.endpoint)
	ctx, nsIdx := findNS(t, c)
	node := func(name string) *ua.NodeID { return ua.NewStringNodeID(nsIdx, name) }
	read := func(t *testing.T, req *ua.ReadRequest) []*ua.DataValue {
		t.Helper()
		resp, err := c.Read(ctx, req)
		if err != nil {
			t.Fatalf("Read: %v", err)
		}
		if len(resp.Results) != len(req.NodesToRead) {
			t.Fatalf("Read: %d results for %d nodes", len(resp.Results), len(req.NodesToRead))
		}
		return resp.Results
	}
	value := func(name, indexRange string) []*ua.ReadValueID {
		return []*ua.ReadValueID{{NodeID: node(name), AttributeID: ua.AttributeIDValue, IndexRange: indexRange}}
	}
	compare := func(t *testing.T, want map[string]any) {
		for name, w := range want {
			dv := read(t, &ua.ReadRequest{NodesToRead: value(name, "")})[0]
			if dv.Status != ua.StatusOK {
				t.Errorf("%s: %v", name, dv.Status)
				continue
			}
			got := dv.Value.Value()
			if ts, ok := got.(time.Time); ok {
				got = ts.UTC()
			}
			if !reflect.DeepEqual(got, w) {
				t.Errorf("%s = %#v, want %#v", name, got, w)
			}
		}
	}

	t.Run("coverage/read.scalar/go-client-to-awcullen-server", func(t *testing.T) { compare(t, awcullenScalars) })
	t.Run("coverage/read.array/go-client-to-awcullen-server", func(t *testing.T) { compare(t, awcullenArrays) })
	t.Run("coverage/read.batch/go-client-to-awcullen-server", func(t *testing.T) {
		names := []string{"Scalar.Boolean", "Scalar.Int32", "Scalar.Double", "Scalar.String"}
		ids := make([]*ua.NodeID, len(names))
		for i, name := range names {
			ids[i] = node(name)
		}
		dvs, err := c.ReadValues(ctx, ids...)
		if err != nil || len(dvs) != len(names) {
			t.Fatalf("ReadValues: %d results, %v", len(dvs), err)
		}
		for i, name := range names {
			if dvs[i].Status != ua.StatusOK || !reflect.DeepEqual(dvs[i].Value.Value(), awcullenScalars[name]) {
				t.Errorf("%s: %v %v, want %v", name, dvs[i].Status, dvs[i].Value.Value(), awcullenScalars[name])
			}
		}
	})
	t.Run("coverage/read.dynamic/go-client-to-awcullen-server", func(t *testing.T) {
		counter := func() int64 {
			return counterValue(t, read(t, &ua.ReadRequest{NodesToRead: value("Dynamic.Counter", "")})[0].Value)
		}
		first := counter()
		awaitDiscovery(t, "Dynamic.Counter to advance", func() bool { return counter() > first })
	})
	t.Run("coverage/read.timestamps/go-client-to-awcullen-server", func(t *testing.T) {
		// Part 4 §7.39 TimestampsToReturn.
		for ts, want := range map[ua.TimestampsToReturn]byte{
			ua.TimestampsToReturnSource:  ua.DataValueSourceTimestamp,
			ua.TimestampsToReturnServer:  ua.DataValueServerTimestamp,
			ua.TimestampsToReturnBoth:    ua.DataValueSourceTimestamp | ua.DataValueServerTimestamp,
			ua.TimestampsToReturnNeither: 0,
		} {
			dv := read(t, &ua.ReadRequest{TimestampsToReturn: ts, NodesToRead: value("Scalar.Int32", "")})[0]
			if got := dv.EncodingMask & (ua.DataValueSourceTimestamp | ua.DataValueServerTimestamp); got != want {
				t.Errorf("TimestampsToReturn %v: timestamps %#x, want %#x", ts, got, want)
			}
			if dv.Value.Value() != awcullenFixtureInt32 {
				t.Errorf("TimestampsToReturn %v: value %v", ts, dv.Value.Value())
			}
		}
	})
	t.Run("coverage/read.index-range/go-client-to-awcullen-server", func(t *testing.T) {
		dv := read(t, &ua.ReadRequest{NodesToRead: value("Array.Int32", "1:2")})[0]
		if dv.Status != ua.StatusOK || !reflect.DeepEqual(dv.Value.Value(), []int32{1, -1}) {
			t.Errorf("Array.Int32[1:2]: %v %v, want [1 -1]", dv.Status, dv.Value)
		}
		// Part 4 §7.27: no data in the range.
		for _, tc := range [][2]string{{"Array.Int32", "100:101"}, {"Scalar.Int32", "0:1"}} {
			if st := read(t, &ua.ReadRequest{NodesToRead: value(tc[0], tc[1])})[0].Status; st != ua.StatusBadIndexRangeNoData {
				t.Errorf("%s[%s]: %v, want BadIndexRangeNoData", tc[0], tc[1], st)
			}
		}
	})
	t.Run("coverage/read.invalid-node/go-client-to-awcullen-server", func(t *testing.T) {
		if st := read(t, &ua.ReadRequest{NodesToRead: value("DoesNotExist", "")})[0].Status; st != ua.StatusBadNodeIDUnknown {
			t.Errorf("Read of an unknown node: %v, want BadNodeIdUnknown", st)
		}
		if st := awcullenBrowse(t, ctx, c, node("DoesNotExist"), ua.NodeClassAll, ua.BrowseResultMaskAll, 0).StatusCode; st != ua.StatusBadNodeIDUnknown {
			t.Errorf("Browse of an unknown node: %v, want BadNodeIdUnknown", st)
		}
	})
	t.Run("coverage/datavalue.timestamps/go-client-to-awcullen-server", func(t *testing.T) {
		dv, err := c.ReadValue(ctx, node("DataValues.GoodWithTimestamps"))
		if err != nil {
			t.Fatalf("ReadValue: %v", err)
		}
		if dv.Status != ua.StatusOK || dv.Value.Value() != 3.14159 || dv.SourceTimestamp.IsZero() || dv.ServerTimestamp.IsZero() {
			t.Errorf("DataValues.GoodWithTimestamps: %v %v source %v server %v", dv.Status, dv.Value.Value(), dv.SourceTimestamp, dv.ServerTimestamp)
		}
	})
	t.Run("coverage/datavalue.uncertain/go-client-to-awcullen-server", func(t *testing.T) {
		dv, err := c.ReadValue(ctx, node("DataValues.Uncertain"))
		if err != nil {
			t.Fatalf("ReadValue: %v", err)
		}
		if uint32(dv.Status)>>30 != 1 {
			t.Errorf("DataValues.Uncertain: %v, want an Uncertain status", dv.Status)
		}
	})
	t.Run("coverage/access.write-only/go-client-to-awcullen-server", func(t *testing.T) {
		// Part 4 §5.11.2.4.
		if st := read(t, &ua.ReadRequest{NodesToRead: value("Access.WriteOnly", "")})[0].Status; st != ua.StatusBadNotReadable && st != ua.StatusBadUserAccessDenied {
			t.Errorf("Read of Access.WriteOnly: %v, want BadNotReadable or BadUserAccessDenied", st)
		}
	})
}

func TestAwcullenServer_Write(t *testing.T) {
	h := startAwcullenServer(t)
	c := dialClient(t, h.endpoint)
	ctx, nsIdx := findNS(t, c)
	item := func(name string, dv *ua.DataValue) *ua.WriteValue {
		return &ua.WriteValue{NodeID: ua.NewStringNodeID(nsIdx, name), AttributeID: ua.AttributeIDValue, Value: dv}
	}
	value := func(v any) *ua.DataValue {
		return &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(v)}
	}
	write := func(t *testing.T, items ...*ua.WriteValue) []ua.StatusCode {
		t.Helper()
		resp, err := c.Write(ctx, &ua.WriteRequest{NodesToWrite: items})
		if err != nil {
			t.Fatalf("Write: %v", err)
		}
		if len(resp.Results) != len(items) {
			t.Fatalf("Write: %d results for %d nodes", len(resp.Results), len(items))
		}
		return resp.Results
	}
	isReadOnly := func(sc ua.StatusCode) bool {
		// Part 4 §5.11.4.4.
		return sc == ua.StatusBadNotWritable || sc == ua.StatusBadUserAccessDenied
	}

	t.Run("coverage/write.value/go-client-to-awcullen-server", func(t *testing.T) {
		for _, w := range []struct {
			node  string
			value any
		}{{"Access.ReadWrite", int32(8888)}, {"Scalar.Boolean", false}, {"Scalar.Float", float32(99.5)}, {"Scalar.String", "interop-write-test"}, {"Array.Int32", []int32{4, 5, 6}}} {
			if got := write(t, item(w.node, value(w.value)))[0]; got != ua.StatusOK {
				t.Errorf("Write %s: %v", w.node, got)
				continue
			}
			v, err := c.Node(ua.NewStringNodeID(nsIdx, w.node)).Value(ctx)
			if err != nil {
				t.Fatalf("Value(%s): %v", w.node, err)
			}
			if !reflect.DeepEqual(v.Value(), w.value) {
				t.Errorf("%s after the write: %v, want %v", w.node, v.Value(), w.value)
			}
		}
	})
	t.Run("coverage/write.batch/go-client-to-awcullen-server", func(t *testing.T) {
		got := write(t, item("Access.ReadWrite", value(int32(42))), item("Access.ReadOnly", value("x")), item("DoesNotExist", value(int32(1))))
		if got[0] != ua.StatusOK || !isReadOnly(got[1]) || got[2] != ua.StatusBadNodeIDUnknown {
			t.Errorf("Write: %v, want Good, BadNotWritable / BadUserAccessDenied and BadNodeIdUnknown", got)
		}
	})
	t.Run("coverage/write.type-mismatch/go-client-to-awcullen-server", func(t *testing.T) {
		if got := write(t, item("Scalar.Int32", value("not-an-int")))[0]; got != ua.StatusBadTypeMismatch {
			t.Errorf("a String to Scalar.Int32: %v, want BadTypeMismatch", got)
		}
	})
	// write.encoding-mask is unsupported: a Server that does not write timestamps
	// answers BadWriteNotSupported (Part 4 §5.11.4); awcullen/opcua answers Good
	// and stores the value with its own SourceTimestamp.
	t.Run("write with a SourceTimestamp", func(t *testing.T) {
		written := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
		dv := value(int32(4))
		dv.EncodingMask |= ua.DataValueSourceTimestamp
		dv.SourceTimestamp = written
		if got := write(t, item("Access.ReadWrite", dv))[0]; got != ua.StatusOK {
			t.Fatalf("a value with a SourceTimestamp: %v; awcullen/opcua answered Good: review the ledger row", got)
		}
		got, err := c.ReadValue(ctx, ua.NewStringNodeID(nsIdx, "Access.ReadWrite"))
		if err != nil {
			t.Fatalf("ReadValue: %v", err)
		}
		if got.Value.Value() != int32(4) || got.SourceTimestamp.Equal(written) {
			t.Errorf("after the write: %v at %v; awcullen/opcua did not store the timestamp of the client: review the ledger row", got.Value.Value(), got.SourceTimestamp)
		}
	})
	t.Run("coverage/access.read-only/go-client-to-awcullen-server", func(t *testing.T) {
		if got := write(t, item("Access.ReadOnly", value("should-fail")))[0]; !isReadOnly(got) {
			t.Errorf("Write of Access.ReadOnly: %v, want BadNotWritable or BadUserAccessDenied", got)
		}
	})
}

func TestAwcullenServer_CallMethod(t *testing.T) {
	h := startAwcullenServer(t)
	c := dialClient(t, h.endpoint)
	ctx, nsIdx := findNS(t, c)
	call := func(t *testing.T, object, method string, args ...any) *ua.CallMethodResult {
		t.Helper()
		r, err := c.CallMethod(ctx, ua.NewStringNodeID(nsIdx, object), ua.NewStringNodeID(nsIdx, method), args...)
		if err != nil {
			t.Fatalf("CallMethod(%s): %v", method, err)
		}
		return r
	}

	t.Run("coverage/method.call/go-client-to-awcullen-server", func(t *testing.T) {
		for _, tc := range []struct {
			method    string
			args, out []any
		}{
			{"Methods.Add", []any{int32(3), int32(4)}, []any{int32(7)}},
			{"Methods.Multiply", []any{3.0, 4.0}, []any{12.0}},
			{"Methods.Echo", []any{"OPC UA — 兼容性"}, []any{"OPC UA — 兼容性"}},
			{"Methods.NoArguments", nil, []any{true}},
			{"Methods.MultipleOutputs", []any{int32(7)}, []any{int32(14), "7"}},
		} {
			r := call(t, "Methods", tc.method, tc.args...)
			if r.StatusCode != ua.StatusOK {
				t.Errorf("%s: %v", tc.method, r.StatusCode)
				continue
			}
			out := make([]any, len(r.OutputArguments))
			for i, o := range r.OutputArguments {
				out[i] = o.Value()
			}
			if !reflect.DeepEqual(out, tc.out) {
				t.Errorf("%s%v = %v, want %v", tc.method, tc.args, out, tc.out)
			}
		}
		if r := call(t, "Methods", "Methods.Fail"); uint32(r.StatusCode)>>31 != 1 {
			t.Errorf("Methods.Fail: %v, want a Bad status", r.StatusCode)
		}
	})
	t.Run("coverage/method.validation/go-client-to-awcullen-server", func(t *testing.T) {
		// Part 4 §5.12.2.4, Table 62.
		if r := call(t, "Methods", "Methods.Add"); r.StatusCode != ua.StatusBadArgumentsMissing {
			t.Errorf("too few arguments: %v, want BadArgumentsMissing", r.StatusCode)
		}
		if r := call(t, "Methods", "Methods.NoArguments", int32(5)); r.StatusCode != ua.StatusBadTooManyArguments {
			t.Errorf("too many arguments: %v, want BadTooManyArguments", r.StatusCode)
		}
		if r := call(t, "Methods", "Methods.DoesNotExist"); r.StatusCode != ua.StatusBadMethodInvalid && r.StatusCode != ua.StatusBadNodeIDUnknown {
			t.Errorf("an unknown method: %v, want BadMethodInvalid or BadNodeIdUnknown", r.StatusCode)
		}
	})
}

// awcullenCounterBatch subscribes to Dynamic.Counter, which changes every
// 250 ms, sampled every 100 ms, and returns the values of the first
// notification with n values (the queue size).
func awcullenCounterBatch(t *testing.T, endpoint string, n int, discardOldest bool) []int64 {
	t.Helper()
	c := dialClient(t, endpoint)
	ctx, nsIdx := findNS(t, c)
	req := opcua.NewMonitoredItemCreateRequestWithDefaults(ua.NewStringNodeID(nsIdx, "Dynamic.Counter"), ua.AttributeIDValue, 0)
	req.RequestedParameters.QueueSize = uint32(n)
	req.RequestedParameters.DiscardOldest = discardOldest
	req.RequestedParameters.SamplingInterval = 100
	notifyCh := make(chan *opcua.PublishNotificationData, 256)
	sub, _, err := c.NewSubscription().Interval(2 * time.Second).NotifyChannel(notifyCh).MonitorItems(req).Start(ctx)
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer func() { _ = sub.Cancel(ctx) }()
	deadline := time.After(20 * time.Second)
	for {
		select {
		case msg := <-notifyCh:
			if msg.Error != nil {
				t.Fatalf("notification: %v", msg.Error)
			}
			dcn, ok := msg.Value.(*ua.DataChangeNotification)
			if !ok {
				continue
			}
			var batch []int64
			for _, item := range dcn.MonitoredItems {
				batch = append(batch, counterValue(t, item.Value.Value))
			}
			if len(batch) > n {
				t.Fatalf("%d values in one notification of a queue of %d: %v", len(batch), n, batch)
			}
			if len(batch) == n {
				return batch
			}
		case <-deadline:
			t.Fatalf("no notification with %d queued values", n)
		}
	}
}

func TestAwcullenServer_Subscribe(t *testing.T) {
	h := startAwcullenServer(t)
	t.Run("coverage/subscription.data-change/go-client-to-awcullen-server", func(t *testing.T) {
		c := dialClient(t, h.endpoint)
		ctx, nsIdx := findNS(t, c)
		sub, notifyCh, err := c.NewSubscription().Interval(300 * time.Millisecond).Monitor(ua.NewStringNodeID(nsIdx, "Dynamic.Counter")).Start(ctx)
		if err != nil {
			t.Fatalf("Subscribe: %v", err)
		}
		defer func() { _ = sub.Cancel(ctx) }()
		last := awaitCounterAdvance(t, notifyCh, -1, 15*time.Second, "first value")
		for range 3 {
			last = awaitCounterAdvance(t, notifyCh, last, 15*time.Second, "next value")
		}
	})
	t.Run("coverage/subscription.queue-window/go-client-to-awcullen-server", func(t *testing.T) {
		// Eight changes fall into an interval of 2 s; the queue holds three.
		// Part 4 §7.21 discardOldest: true drops the oldest values, so what is
		// delivered is consecutive; false replaces the last value in the queue
		// with the newest one.
		newest := awcullenCounterBatch(t, h.endpoint, 3, true)
		if newest[1] != newest[0]+1 || newest[2] != newest[1]+1 {
			t.Errorf("discardOldest true: %v, want three consecutive values", newest)
		}
		oldest := awcullenCounterBatch(t, h.endpoint, 3, false)
		if oldest[1] != oldest[0]+1 || oldest[2] <= oldest[1] {
			t.Errorf("discardOldest false: %v, want the two oldest values and a later one", oldest)
		}
	})
}

// TestAwcullenServer_SecurityPolicies: a session and a read over each secured
// profile the adapter declares.
func TestAwcullenServer_SecurityPolicies(t *testing.T) {
	h := startAwcullenSecureServer(t)
	check := func(policy, mode string) func(*testing.T) {
		return func(t *testing.T) {
			c := dialSecureClient(t, h.endpoint, policy, mode)
			if got := c.SecurityPolicy(); got != ua.FormatSecurityPolicyURI(policy) {
				t.Errorf("connected with %s, want %s", got, policy)
			}
			requireAwcullenInt32(t, c)
		}
	}
	t.Run("coverage/security.basic256sha256.sign/go-client-to-awcullen-server", check("Basic256Sha256", "Sign"))
	t.Run("coverage/security.basic256sha256.sign-encrypt/go-client-to-awcullen-server", check("Basic256Sha256", "SignAndEncrypt"))
	t.Run("coverage/security.aes128.sign-encrypt/go-client-to-awcullen-server", check("Aes128_Sha256_RsaOaep", "SignAndEncrypt"))
	t.Run("coverage/security.aes256.sign-encrypt/go-client-to-awcullen-server", check("Aes256_Sha256_RsaPss", "SignAndEncrypt"))
}

// TestAwcullenServer_ApplicationCertificates: the server accepts the consumer
// certificate, which the CA of its trust list issued, and refuses the
// self-signed certificate of the untrusted identity.
func TestAwcullenServer_ApplicationCertificates(t *testing.T) {
	h := startAwcullenSecureServer(t)
	t.Run("coverage/security.cert.trusted/go-client-to-awcullen-server", func(t *testing.T) {
		requireAwcullenInt32(t, dialSecureClient(t, h.endpoint, "Basic256Sha256", "SignAndEncrypt"))
	})
	t.Run("coverage/security.cert.untrusted/go-client-to-awcullen-server", func(t *testing.T) {
		pki := pkiDir(t)
		// The identity comes last: it replaces the consumer one.
		_, err := connectSecureClient(t, h.endpoint, "Basic256Sha256", "SignAndEncrypt", ua.UserTokenTypeAnonymous, opcua.AuthAnonymous(),
			opcua.CertificateFile(filepath.Join(pki, "untrusted", "cert.crt")),
			opcua.PrivateKeyFile(filepath.Join(pki, "untrusted", "cert.key")))
		if !isCertRejectionError(err) {
			t.Fatalf("Connect with the untrusted certificate: %v, want BadCertificateUntrusted or BadSecurityChecksFailed", err)
		}
		t.Logf("refused: %v", err)
	})
}

// TestAwcullenServer_WrongCA: the go-opcua client refuses the certificate of the
// awcullen server when its trust list does not have the CA that issued it (here:
// the self-signed certificate of the untrusted identity only).
func TestAwcullenServer_WrongCA(t *testing.T) {
	h := startAwcullenSecureServer(t)
	ctx := shortTestCtx(t)
	eps, err := opcua.GetEndpoints(ctx, h.endpoint)
	if err != nil {
		t.Fatalf("GetEndpoints: %v", err)
	}
	pki := pkiDir(t)
	certFile := filepath.Join(pki, "consumer", "cert.crt")
	ep, err := opcua.SelectEndpoint(eps, ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt, pemCertDER(t, mustReadFile(t, certFile)))
	if err != nil {
		t.Fatalf("SelectEndpoint: %v", err)
	}
	c, err := opcua.NewClient(h.endpoint,
		opcua.SecurityFromEndpoint(ep, ua.UserTokenTypeAnonymous),
		opcua.CertificateFile(certFile),
		opcua.PrivateKeyFile(filepath.Join(pki, "consumer", "cert.key")),
		opcua.TrustedCertificates(loadCACert(t, filepath.Join(pki, "untrusted", "cert.crt"))),
		opcua.AuthAnonymous(),
	)
	if err == nil {
		if err = c.Connect(ctx); err == nil {
			_ = c.Close(ctx)
		}
	}
	var unknown x509.UnknownAuthorityError
	if !errors.As(err, &unknown) {
		t.Fatalf("Connect with a trust list of another CA: %v, want x509.UnknownAuthorityError", err)
	}
}

func TestAwcullenServer_Username(t *testing.T) {
	h := startAwcullenSecureServer(t)
	connect := func(t *testing.T, password string) (*opcua.Client, error) {
		return connectSecureClient(t, h.endpoint, "Basic256Sha256", "SignAndEncrypt", ua.UserTokenTypeUserName, opcua.AuthUsername("test-user", password))
	}
	t.Run("coverage/security.username.valid/go-client-to-awcullen-server", func(t *testing.T) {
		c, err := connect(t, "test-password")
		if err != nil {
			t.Fatalf("Connect as test-user: %v", err)
		}
		requireAwcullenInt32(t, c)
	})
	t.Run("coverage/security.username.invalid/go-client-to-awcullen-server", func(t *testing.T) {
		if _, err := connect(t, "wrong-password"); !isIdentityRejectedError(err) {
			t.Fatalf("Connect with a wrong password: %v, want BadUserAccessDenied or BadIdentityTokenRejected", err)
		}
	})
}

// TestAwcullenServer_X509UserToken: the consumer certificate, which the CA of the
// server's trust list issued, as X.509 user identity (Part 4 §7.40.5) over
// Basic256Sha256 and Aes256_Sha256_RsaPss; the untrusted certificate is refused.
func TestAwcullenServer_X509UserToken(t *testing.T) {
	requireServerFeature(t, awcullenEnv, defaultAwcullenImage, "x509-user-token")
	h := startAwcullenSecureServer(t)
	t.Run("coverage/security.x509-user-token.valid/go-client-to-awcullen-server", func(t *testing.T) {
		cert, key := consumerUserIdentity(t)
		for _, policy := range x509UserPolicies {
			c, err := connectSecureClient(t, h.endpoint, policy, "SignAndEncrypt", ua.UserTokenTypeCertificate, opcua.AuthCertificate(cert), opcua.AuthPrivateKey(key))
			if err != nil {
				t.Fatalf("%s: Connect with an X.509 user token: %v", policy, err)
			}
			requireAwcullenInt32(t, c)
		}
	})
	t.Run("coverage/security.x509-user-token.untrusted/go-client-to-awcullen-server", func(t *testing.T) {
		cert, key := untrustedUserIdentity(t)
		_, err := connectSecureClient(t, h.endpoint, "Basic256Sha256", "SignAndEncrypt", ua.UserTokenTypeCertificate, opcua.AuthCertificate(cert), opcua.AuthPrivateKey(key))
		if !isIdentityRejectedError(err) {
			t.Fatalf("Connect with an untrusted X.509 user certificate: %v, want BadIdentityTokenRejected or BadUserAccessDenied", err)
		}
		t.Logf("refused: %v", err)
	})
}
