//go:build interop

// SPDX-License-Identifier: MIT

// What the client of a peer has to show against the go-opcua server, once for
// every peer: the values, timestamps and statuses its own stack decoded.
// COVERAGE.md: access.read-only, browse.result-mask, datavalue.timestamps,
// history.read.raw, read.timestamps

package interop

import (
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// peerClient runs one client operation of a peer; its exit code may say that the
// operation failed.
type peerClient func(t *testing.T, endpoint, subcmd string, args ...string) adapterResult

func interopNode(name string) string { return "nsu=" + interopNamespaceURI + ";s=" + name }

// peerItems parses the results of r, of which there must be n.
func peerItems[T any](t *testing.T, r adapterResult, n int) []T {
	t.Helper()
	var items []T
	if err := json.Unmarshal(r.Results, &items); err != nil || len(items) != n {
		t.Fatalf("%s: %d results, want %d (%v): serviceResult=%s error=%s raw=%s", r.Operation, len(items), n, err, r.ServiceResult, r.Error, r.Results)
	}
	return items
}

type peerReadItem struct {
	StatusCode      statusCodeObj   `json:"statusCode"`
	Value           json.RawMessage `json:"value"`
	SourceTimestamp string          `json:"sourceTimestamp"`
	ServerTimestamp string          `json:"serverTimestamp"`
}

// peerTime parses a timestamp of an adapter; how many digits of the fraction it
// has differs between the stacks.
func peerTime(t *testing.T, what, s string) time.Time {
	t.Helper()
	ts, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		t.Fatalf("%s %q: %v", what, s, err)
	}
	return ts
}

func peerFloat(t *testing.T, what string, raw json.RawMessage) float64 {
	t.Helper()
	f, err := strconv.ParseFloat(string(raw), 64)
	if err != nil {
		t.Fatalf("%s %s is not a number", what, raw)
	}
	return f
}

// assertPeerClientReadOnly: a Write to a variable without the CurrentWrite
// access level is refused with Bad_NotWritable (Part 4 §5.11.4.4) and leaves the
// value as it was.
func assertPeerClientReadOnly(t *testing.T, run peerClient) {
	t.Helper()
	endpoint := startGoServer(t)
	c := dialClient(t, endpoint)
	ctx, nsIdx := findNS(t, c)
	value := func() any {
		t.Helper()
		v, err := c.Node(ua.NewStringNodeID(nsIdx, "Access.ReadOnly")).Value(ctx)
		if err != nil {
			t.Fatalf("Value(Access.ReadOnly): %v", err)
		}
		return v.Value()
	}
	before := value()
	r := run(t, endpoint, "write", "--node", interopNode("Access.ReadOnly"), "--type", "String", "--value", "should-fail")
	if r.Success {
		t.Fatalf("the write to Access.ReadOnly succeeded: %s", r.Results)
	}
	// The status of the item: a refusal of the arguments by the adapter has none.
	got := peerItems[struct {
		StatusCode statusCodeObj `json:"statusCode"`
	}](t, r, 1)[0].StatusCode
	if !statusCodeIs(got, ua.StatusBadNotWritable) {
		t.Errorf("write to Access.ReadOnly: %s, want BadNotWritable", got)
	}
	if after := value(); after != before {
		t.Errorf("the refused write changed the value from %v to %v", before, after)
	}
}

// assertPeerClientTimestamps: the timestamps the client asked for arrive, and no
// others (Part 4 §7.39 TimestampsToReturn).
func assertPeerClientTimestamps(t *testing.T, run peerClient) {
	t.Helper()
	endpoint := startGoServer(t)
	for _, tc := range []struct {
		ask            string
		source, server bool
	}{{"Source", true, false}, {"Server", false, true}, {"Both", true, true}, {"Neither", false, false}} {
		r := run(t, endpoint, "read", "--node", interopNode("Scalar.Int32"), "--timestamps", tc.ask)
		if !r.Success {
			t.Errorf("read with TimestampsToReturn %s: %s error=%s", tc.ask, r.ServiceResult, r.Error)
			continue
		}
		got := peerItems[peerReadItem](t, r, 1)[0]
		if (got.SourceTimestamp != "") != tc.source || (got.ServerTimestamp != "") != tc.server {
			t.Errorf("TimestampsToReturn %s: source %q, server %q, want source %v, server %v", tc.ask, got.SourceTimestamp, got.ServerTimestamp, tc.source, tc.server)
		}
		if string(got.Value) != "-123456789" {
			t.Errorf("TimestampsToReturn %s: value %s, want -123456789", tc.ask, got.Value)
		}
	}
}

// assertPeerClientDataValue: value and source timestamp of a DataValue reach the
// peer as the server holds them.
func assertPeerClientDataValue(t *testing.T, run peerClient) {
	t.Helper()
	endpoint := startGoServer(t)
	r := run(t, endpoint, "read", "--node", interopNode("DataValues.GoodWithTimestamps"))
	if !r.Success {
		t.Fatalf("read DataValues.GoodWithTimestamps: %s error=%s", r.ServiceResult, r.Error)
	}
	got := peerItems[peerReadItem](t, r, 1)[0]
	if v := peerFloat(t, "value", got.Value); v != 3.14159 {
		t.Errorf("value %v, want 3.14159", v)
	}
	if ts := peerTime(t, "sourceTimestamp", got.SourceTimestamp); !ts.Equal(goodSourceTimestamp) {
		t.Errorf("source timestamp %v, want %v", ts, goodSourceTimestamp)
	}
}

// assertPeerClientResultMask: a Browse with the ResultMask BrowseName has the
// BrowseName and no DisplayName, which is there with every field asked for
// (Part 4 §5.9.2, Table 34).
func assertPeerClientResultMask(t *testing.T, run peerClient) {
	t.Helper()
	endpoint := startGoServer(t)
	type ref struct {
		BrowseName struct {
			Name string `json:"name"`
		} `json:"browseName"`
		DisplayName struct {
			Text string `json:"text"`
		} `json:"displayName"`
	}
	browse := func(mask ua.BrowseResultMask) []ref {
		t.Helper()
		r := run(t, endpoint, "browse", "--node", "nsu="+interopNamespaceURI+";i="+strconv.Itoa(id.ObjectsFolder),
			"--result-mask", strconv.FormatUint(uint64(mask), 10))
		var refs []ref
		if err := json.Unmarshal(r.Results, &refs); err != nil || !r.Success || len(refs) == 0 {
			t.Fatalf("browse --result-mask %d: %d references (%v): %s error=%s", mask, len(refs), err, r.ServiceResult, r.Error)
		}
		return refs
	}
	all, masked := browse(ua.BrowseResultMaskAll), browse(ua.BrowseResultMaskBrowseName)
	if len(all) != len(masked) {
		t.Errorf("%d references with the ResultMask BrowseName, %d with all fields", len(masked), len(all))
	}
	for _, x := range all {
		if x.BrowseName.Name == "" || x.DisplayName.Text == "" {
			t.Errorf("ResultMask All: BrowseName %q, DisplayName %q, want both", x.BrowseName.Name, x.DisplayName.Text)
		}
	}
	for _, x := range masked {
		// An adapter may have to print a member that the stack has empty.
		if x.BrowseName.Name == "" || x.DisplayName.Text != "" {
			t.Errorf("ResultMask BrowseName: BrowseName %q, DisplayName %q, want the BrowseName only", x.BrowseName.Name, x.DisplayName.Text)
		}
	}
}

// assertPeerClientHistoryRaw: the first five of the recorded samples, in order,
// with their values and source timestamps (Part 11 §6.5.3).
func assertPeerClientHistoryRaw(t *testing.T, run peerClient) {
	t.Helper()
	endpoint, _, _ := startGoServerWithHistory(t)
	r := run(t, endpoint, "history-read", "--node", interopNode("History.Temperature"),
		"--start", "2026-07-24T10:00:00Z", "--end", "2026-07-24T10:00:20Z", "--num-values", "5")
	if !r.Success {
		t.Fatalf("history-read: %s error=%s", r.ServiceResult, r.Error)
	}
	values := peerItems[struct {
		Values []peerReadItem `json:"values"`
	}](t, r, 1)[0].Values
	if len(values) != 5 {
		t.Fatalf("%d values, want 5: %s", len(values), r.Results)
	}
	base := time.Date(2026, 7, 24, 10, 0, 0, 0, time.UTC)
	for i, v := range values {
		if got, want := peerFloat(t, "value", v.Value), 20+0.5*float64(i); got != want {
			t.Errorf("value %d: %v, want %v", i, got, want)
		}
		if got, want := peerTime(t, "sourceTimestamp", v.SourceTimestamp), base.Add(time.Duration(i)*time.Second); !got.Equal(want) {
			t.Errorf("value %d at %v, want %v", i, got, want)
		}
	}
}

// readTimestamps reads Scalar.Int32 of a peer with ts and returns the timestamp
// bits of the DataValue.
func readTimestamps(t *testing.T, endpoint string, ts ua.TimestampsToReturn) byte {
	t.Helper()
	c := dialClient(t, endpoint)
	ctx, nsIdx := findNS(t, c)
	resp, err := c.Read(ctx, &ua.ReadRequest{
		TimestampsToReturn: ts,
		NodesToRead:        []*ua.ReadValueID{{NodeID: ua.NewStringNodeID(nsIdx, "Scalar.Int32"), AttributeID: ua.AttributeIDValue}},
	})
	if err != nil {
		t.Fatalf("Read with TimestampsToReturn %v: %v", ts, err)
	}
	dv := resp.Results[0]
	if dv.Status != ua.StatusOK || dv.Value == nil || dv.Value.Value() != int32(-123456789) {
		t.Fatalf("Read with TimestampsToReturn %v: status %v, value %v, want -123456789", ts, dv.Status, dv.Value)
	}
	return dv.EncodingMask & (ua.DataValueSourceTimestamp | ua.DataValueServerTimestamp)
}

// assertPeerServerTimestamps: the server of a peer returns the timestamps
// go-opcua asked for, and no others (Part 4 §7.39).
func assertPeerServerTimestamps(t *testing.T, endpoint string) {
	t.Helper()
	for ts, want := range map[ua.TimestampsToReturn]byte{
		ua.TimestampsToReturnSource:  ua.DataValueSourceTimestamp,
		ua.TimestampsToReturnServer:  ua.DataValueServerTimestamp,
		ua.TimestampsToReturnBoth:    ua.DataValueSourceTimestamp | ua.DataValueServerTimestamp,
		ua.TimestampsToReturnNeither: 0,
	} {
		if got := readTimestamps(t, endpoint, ts); got != want {
			t.Errorf("TimestampsToReturn %v: timestamp bits %#x, want %#x", ts, got, want)
		}
	}
}

// goodSourceTimestamp is the source timestamp of DataValues.GoodWithTimestamps
// on the go-opcua server; its fraction shows a client that rounds to seconds.
var goodSourceTimestamp = time.Date(2026, 1, 2, 3, 4, 5, 678_000_000, time.UTC)

// goodWithTimestamps is the DataValue of that variable.
func goodWithTimestamps() *ua.DataValue {
	dv := server.DataValueFromValue(float64(3.14159))
	dv.EncodingMask |= ua.DataValueSourceTimestamp | ua.DataValueServerTimestamp
	dv.SourceTimestamp = goodSourceTimestamp
	dv.ServerTimestamp = time.Now()
	return dv
}
