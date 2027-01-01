//go:build interop

package interop

import (
	"testing"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// The history of data beyond a raw read, with the client of a peer and the
// built-in Historian of go-opcua: ReadAtTimeDetails (Part 11 §6.5.5),
// ReadProcessedDetails (§6.5.4), modified values (§6.5.3.3), UpdateDataDetails
// (§6.9.2), DeleteRawModifiedDetails (§6.9.5) and DeleteAtTimeDetails (§6.9.6).

func TestGoServer_MiloClient_HistoryData(t *testing.T) {
	requireAdapterClientFeature(t, "MILO_IMAGE", defaultMiloImage, "history-data")
	testPeerClientHistoryData(t, dirMiloClientToGoServer, runMiloClientResult)
}

func TestGoServer_AwcullenClient_HistoryData(t *testing.T) {
	requireAdapterClientFeature(t, "AWCULLEN_IMAGE", defaultAwcullenImage, "history-data")
	testPeerClientHistoryData(t, dirAwcullenClientToGoServer, runAwcullenClientResult)
}

// histAt is the time s seconds after the first of the 20 recorded samples,
// which are a second apart with the values 20, 20.5, 21, ...
func histAt(s float64) string {
	return time.Date(2026, 7, 24, 10, 0, 0, 0, time.UTC).Add(time.Duration(s * float64(time.Second))).Format(time.RFC3339Nano)
}

type peerHistoryValue struct {
	peerReadItem
	Modification *struct {
		ModificationTime string `json:"modificationTime"`
		UpdateType       int    `json:"updateType"`
		UserName         string `json:"userName"`
	} `json:"modification"`
}

func testPeerClientHistoryData(t *testing.T, direction string, run peerClient) {
	node := interopNode("History.Temperature")

	read := func(t *testing.T, endpoint string, args ...string) []peerHistoryValue {
		t.Helper()
		r := run(t, endpoint, "history-read", append([]string{"--node", node}, args...)...)
		if !r.Success {
			t.Fatalf("history-read %v: %s error=%s results=%s", args, r.ServiceResult, r.Error, r.Results)
		}
		return peerItems[struct {
			Values []peerHistoryValue `json:"values"`
		}](t, r, 1)[0].Values
	}
	// want: the values at these seconds after the first sample.
	check := func(t *testing.T, got []peerHistoryValue, seconds, want []float64) {
		t.Helper()
		if len(got) != len(want) {
			t.Fatalf("%d values, want %d: %+v", len(got), len(want), got)
		}
		for i, v := range got {
			if v.StatusCode.Severity == "Bad" {
				t.Errorf("value %d: status %s", i, v.StatusCode.Name)
				continue
			}
			if f := peerFloat(t, "value", v.Value); f != want[i] {
				t.Errorf("value %d: %v, want %v", i, f, want[i])
			}
			if ts := peerTime(t, "sourceTimestamp", v.SourceTimestamp); !ts.Equal(peerTime(t, "want", histAt(seconds[i]))) {
				t.Errorf("value %d at %v, want %s", i, ts, histAt(seconds[i]))
			}
		}
	}
	// update sends one HistoryUpdate and compares the OperationResults.
	update := func(t *testing.T, endpoint string, args []string, want ...ua.StatusCode) {
		t.Helper()
		r := run(t, endpoint, "history-update-data", append([]string{"--node", node}, args...)...)
		item := peerItems[struct {
			StatusCode       statusCodeObj   `json:"statusCode"`
			OperationResults []statusCodeObj `json:"operationResults"`
		}](t, r, 1)[0]
		if item.StatusCode.Code != uint32(ua.StatusOK) || len(item.OperationResults) != len(want) {
			t.Fatalf("history-update-data %v: status %s, operation results %+v, want Good and %v", args, item.StatusCode.Name, item.OperationResults, want)
		}
		for i, st := range item.OperationResults {
			if st.Code != uint32(want[i]) {
				t.Errorf("history-update-data %v: operation %d is %s, want %v", args, i, st.Name, want[i])
			}
		}
	}
	// stored are the values of the Historian between two seconds, the end excluded.
	stored := func(t *testing.T, s *server.Server, hist *server.Historian, from, to float64) []float64 {
		t.Helper()
		ns, err := s.Namespace(1)
		if err != nil {
			t.Fatal(err)
		}
		res, err := hist.ReadRaw(ua.NewStringNodeID(ns.ID(), "History.Temperature"), peerTime(t, "from", histAt(from)), peerTime(t, "to", histAt(to)), 0, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		var out []float64
		if res.HistoryData != nil {
			for _, dv := range res.HistoryData.Value.(*ua.HistoryData).DataValues {
				out = append(out, dv.Value.Value().(float64))
			}
		}
		return out
	}
	equal := func(t *testing.T, what string, got []float64, want ...float64) {
		t.Helper()
		if len(got) != len(want) {
			t.Fatalf("%s: the history has %v, want %v", what, got, want)
		}
		for i := range got {
			if got[i] != want[i] {
				t.Fatalf("%s: the history has %v, want %v", what, got, want)
			}
		}
	}
	row := func(capability string, f func(t *testing.T)) {
		t.Run("coverage/"+capability+"/"+direction, f)
	}

	row("history.read.at-time", func(t *testing.T) {
		endpoint, _, _ := startGoServerWithHistory(t)
		// A recorded sample, and one interpolated between 20.5 and 21.
		check(t, read(t, endpoint, "--at-time", histAt(3), "--at-time", histAt(1.5)), []float64{3, 1.5}, []float64{21.5, 20.75})
	})
	row("history.read.processed", func(t *testing.T) {
		endpoint, _, _ := startGoServerWithHistory(t)
		average := ua.NewNumericNodeID(0, id.AggregateFunctionAverage).String()
		check(t, read(t, endpoint, "--start", histAt(0), "--end", histAt(10), "--aggregate", average, "--processing-interval-ms", "5000"),
			[]float64{0, 5}, []float64{21, 23.5})
	})
	row("history.read.modified", func(t *testing.T) {
		endpoint, _, _ := startGoServerWithHistory(t)
		update(t, endpoint, []string{"--perform", "replace", "--value", "99@" + histAt(3)}, ua.StatusOK)
		got := read(t, endpoint, "--start", histAt(0), "--end", histAt(10), "--modified", "true")
		check(t, got, []float64{3}, []float64{21.5}) // the value that was replaced
		if m := got[0].Modification; m == nil || m.UpdateType != int(ua.HistoryUpdateTypeReplace) || m.ModificationTime == "" {
			t.Errorf("modification %+v, want one with updateType %d and its time", m, ua.HistoryUpdateTypeReplace)
		}
	})
	row("history.update.data", func(t *testing.T) {
		endpoint, s, hist := startGoServerWithHistory(t)
		update(t, endpoint, []string{"--perform", "insert", "--value", "42@" + histAt(30), "--value", "43@" + histAt(3)}, ua.StatusOK, ua.StatusBadEntryExists)
		update(t, endpoint, []string{"--perform", "replace", "--value", "44@" + histAt(30), "--value", "45@" + histAt(31)}, ua.StatusOK, ua.StatusBadNoEntryExists)
		update(t, endpoint, []string{"--perform", "update", "--value", "46@" + histAt(30), "--value", "47@" + histAt(32)}, ua.StatusGoodEntryReplaced, ua.StatusGoodEntryInserted)
		equal(t, "after the updates", stored(t, s, hist, 30, 40), 46, 47)
		equal(t, "the entry the insert found", stored(t, s, hist, 3, 4), 21.5)
	})
	row("history.delete", func(t *testing.T) {
		endpoint, s, hist := startGoServerWithHistory(t)
		update(t, endpoint, []string{"--perform", "delete", "--start", histAt(5), "--end", histAt(7)})
		update(t, endpoint, []string{"--perform", "delete", "--at-time", histAt(8), "--at-time", histAt(8.5)}, ua.StatusOK, ua.StatusBadNoEntryExists)
		equal(t, "after the deletes", stored(t, s, hist, 4, 10), 22, 23.5, 24.5)
	})
}
