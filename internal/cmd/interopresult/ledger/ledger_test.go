// SPDX-License-Identifier: MIT

package ledger

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const recorded = "../testdata"

func recordedRun(t *testing.T, names ...string) Run {
	t.Helper()
	var b strings.Builder
	for _, n := range names {
		raw, err := os.ReadFile(filepath.Join(recorded, n))
		if err != nil {
			t.Fatal(err)
		}
		b.Write(raw)
		b.WriteString("\n")
	}
	run, err := ReadRun(strings.NewReader(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	return run
}

func recordedLedgers(t *testing.T) []*Ledger {
	t.Helper()
	ls, err := LoadAll(filepath.Join(recorded, "interop"))
	if err != nil {
		t.Fatal(err)
	}
	return ls
}

func TestReadRun(t *testing.T) {
	run := recordedRun(t, "shard-1.txt", "shard-2.txt", "ethernet.txt")
	for name, want := range map[string]Result{
		"TestAsyncuaServer_WriteEncodingMask":               {Skip, 2810 * time.Millisecond},
		"TestCodec_Open62541Encodes_GoDecodes/Scalar.Int32": {Pass, 0},
		// Skipped in the shard, passed in the job that has root.
		"TestPubSubEth_GoPublishes_Open62541Subscribes": {Pass, 3410 * time.Millisecond},
	} {
		if got := run[name]; got != want {
			t.Errorf("%s = %+v, want %+v", name, got, want)
		}
	}

	run, err := ReadRun(strings.NewReader("--- PASS: TestA (0.10s)\n--- FAIL: TestA (0.20s)\n--- PASS: TestA (0.30s)\n"))
	if err != nil || run["TestA"] != (Result{Fail, 200 * time.Millisecond}) {
		t.Errorf("a test that failed once = %+v, %v; want the failure", run["TestA"], err)
	}
	if _, err := ReadRun(strings.NewReader("no tests\n")); err == nil {
		t.Error("input without a result: no error")
	}
	if _, err := ReadRun(strings.NewReader("--- PASS: TestA (1.2.3s)\n")); err == nil {
		t.Error("a malformed duration: no error")
	}
	if _, err := ReadRun(strings.NewReader(strings.Repeat("x", 1<<26+1))); err == nil {
		t.Error("a line longer than the buffer: no error")
	}
}

func TestCompare(t *testing.T) {
	ls := recordedLedgers(t)
	rep := Compare(ls, recordedRun(t, "shard-1.txt", "shard-2.txt", "ethernet.txt"))
	if len(rep.Contradicted) > 0 {
		t.Errorf("contradicted: %+v", rep.Contradicted)
	}
	if len(rep.Confirmed) != 1 || rep.Confirmed[0].Row.Capability != "subscription.server.transfer" {
		t.Errorf("confirmed: %+v, want the row that waits for a run", rep.Confirmed)
	}
	if len(rep.Open) > 0 || len(rep.UnrecordedSkips) > 0 {
		t.Errorf("open %+v, unrecorded skips %v; want none", rep.Open, rep.UnrecordedSkips)
	}

	changed := rep.Promote()
	if len(changed) != 1 || filepath.Base(changed[0].Path) != "ledger-node-opcua.json" {
		t.Fatalf("changed ledgers: %v", changed)
	}
	r := changed[0].Entries[0]
	if r.Status != Verified || r.Reason != "" || r.NextAction != "" {
		t.Errorf("promoted row: %+v", r)
	}
	if err := r.Validate(); err != nil {
		t.Error(err)
	}
}

// What the ledgers claim and the run does not show: each of these passed a run
// before the comparison.
func TestCheck(t *testing.T) {
	run := Run{
		"TestA":                               {Pass, time.Second},
		"TestA/coverage/x.a/one":              {Pass, 2 * time.Second},
		"TestA/coverage/x.a/one/inner":        {Skip, 0},
		"TestA/coverage/x.b/one":              {Skip, 0},
		"TestA/coverage/x.c/one":              {Fail, 0},
		"TestB":                               {Skip, 0},
		"TestC":                               {Pass, 0},
		"TestC/binary/int":                    {Pass, 0},
		"TestC/json/int":                      {Skip, 0},
		"TestP":                               {Pass, 0},
		"TestP/milo/coverage/x.d/two":         {Pass, 0},
		"TestP/dotnet/coverage/x.d/three":     {Skip, 0},
		"TestAB":                              {Fail, 0}, // another test, not a subtest of TestA
		"TestOnlyOthers":                      {Pass, 0},
		"TestOnlyOthers/coverage/x.z/one":     {Fail, 0},
		"TestOnlyOthers/coverage/x.z/one/sub": {Fail, 0},
	}
	row := func(capability, dir, test, cas string, skips ...string) *Row {
		return &Row{Capability: capability, Direction: dir, Test: test, Case: cas, Skips: skips}
	}
	for name, tc := range map[string]struct {
		row  *Row
		want []string
	}{
		"no test":                      {row("x.a", "one", "", ""), nil},
		"part of it skipped":           {row("x.a", "one", "TestA", ""), []string{"TestA/coverage/x.a/one/inner skipped"}},
		"the skip is recorded":         {row("x.a", "one", "TestA", "", "coverage/x.a/one/inner"), nil},
		"skipped":                      {row("x.b", "one", "TestA", ""), []string{"TestA/coverage/x.b/one skipped"}},
		"failed":                       {row("x.c", "one", "TestA", ""), []string{"TestA/coverage/x.c/one failed"}},
		"skipped as a whole":           {row("x.a", "one", "TestB", ""), []string{"TestB skipped"}},
		"recorded as a whole":          {row("x.a", "one", "TestB", "", "."), nil},
		"gone":                         {row("x.a", "one", "TestZ", ""), []string{"TestZ did not run"}},
		"case gone":                    {row("x.a", "one", "TestC", "{binary,xml}/*"), []string{"TestC/xml/* did not run"}},
		"case":                         {row("x.a", "one", "TestC", "binary/*"), nil},
		"case skipped":                 {row("x.a", "one", "TestC", "*/int"), []string{"TestC/json/int skipped"}},
		"deviation gone":               {row("x.d", "two", "TestP", "", "milo/coverage/x.d/two"), []string{"TestP/milo/coverage/x.d/two passed: what the ledger records as skipped is gone"}},
		"recorded skip without a test": {row("x.d", "two", "TestP", "", "milo/other"), []string{`TestP has no subtest "milo/other", which the ledger records as skipped`}},
		"below the name of the peer":   {row("x.d", "three", "TestP", ""), []string{"TestP/dotnet/coverage/x.d/three skipped"}},
		"other capabilities":           {row("x.a", "one", "TestOnlyOthers", ""), nil},
	} {
		if got := tc.row.Check(run); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
	if d := row("x.a", "one", "TestA", "").Duration(run); d != 2*time.Second {
		t.Errorf("duration %v, want that of the subtest", d)
	}
	if d := row("x.a", "one", "", "").Duration(run); d != 0 {
		t.Errorf("duration without a test: %v", d)
	}
}

// The same rows as in TestCompare, in runs in which something is missing.
func TestCompareFindsWhatIsMissing(t *testing.T) {
	names := func(fs []Finding) string {
		var s []string
		for _, f := range fs {
			s = append(s, f.Row.Key()+": "+strings.Join(f.Problems, "; "))
		}
		return strings.Join(s, "\n")
	}
	// Without the job that has root, its tests are skipped.
	rep := Compare(recordedLedgers(t), recordedRun(t, "shard-1.txt", "shard-2.txt"))
	if got, want := names(rep.Contradicted), "pubsub.uadp.eth/go-client-to-open62541-server: TestPubSubEth_GoPublishes_Open62541Subscribes skipped"; got != want {
		t.Errorf("without the Ethernet job:\n%s\nwant\n%s", got, want)
	}
	if want := []string{"TestPubSubEth_Open62541Publishes_GoSubscribes"}; !reflect.DeepEqual(rep.UnrecordedSkips, want) {
		t.Errorf("unrecorded skips %v, want %v", rep.UnrecordedSkips, want)
	}
	// Without a shard, its tests did not run.
	rep = Compare(recordedLedgers(t), recordedRun(t, "shard-1.txt", "ethernet.txt"))
	if got, want := names(rep.Contradicted), "write.encoding-mask/go-client-to-asyncua-server: "+
		"TestAsyncuaServer_WriteEncodingMask did not run; TestAsyncuaServer_WriteEncodingMask has no subtest \".\", which the ledger records as skipped"; got != want {
		t.Errorf("without shard 2:\n%s\nwant\n%s", got, want)
	}
	if got, want := names(rep.Open), "subscription.server.transfer/node-opcua-client-to-go-server: TestGoServer_NodeOpcuaClient_TransferSubscriptions did not run"; got != want {
		t.Errorf("open:\n%s\nwant\n%s", got, want)
	}
	// The peer no longer deviates.
	run := recordedRun(t, "shard-1.txt", "shard-2.txt", "ethernet.txt")
	run["TestAsyncuaServer_WriteEncodingMask"] = Result{Outcome: Pass}
	rep = Compare(recordedLedgers(t), run)
	if got := names(rep.Contradicted); !strings.Contains(got, "is gone") {
		t.Errorf("a deviation that is gone: %q", got)
	}
}

func TestRowValidate(t *testing.T) {
	ok := Row{Capability: "x.a", Direction: "one"}
	with := func(f func(*Row)) *Row { r := ok; f(&r); return &r }
	for name, tc := range map[string]struct {
		row  *Row
		want string // part of the error; "" for none
	}{
		"verified":              {with(func(r *Row) { r.Status, r.Test = Verified, "TestA" }), ""},
		"verified, no test":     {with(func(r *Row) { r.Status = Verified }), "without a test"},
		"verified, reason":      {with(func(r *Row) { r.Status, r.Test, r.Reason = Verified, "TestA", "test-missing" }), "use note"},
		"blocked":               {with(func(r *Row) { r.Status, r.Test, r.Issue, r.Reason = Blocked, "TestA", "#1", "r" }), ""},
		"blocked, no issue":     {with(func(r *Row) { r.Status, r.Test, r.Reason = Blocked, "TestA", "r" }), "requires test, issue and reason"},
		"not applicable":        {with(func(r *Row) { r.Status = NotApplicable }), ""},
		"deferred, no reason":   {with(func(r *Row) { r.Status = Deferred }), "controlled reason"},
		"reason of another":     {with(func(r *Row) { r.Status, r.Reason = Unsupported, "test-missing" }), "controlled reason"},
		"unsupported, no next":  {with(func(r *Row) { r.Status, r.Reason = Unsupported, "peer-deviation" }), "nextAction"},
		"unverified":            {with(func(r *Row) { r.Status, r.Reason = Unverified, TestNotRun }), ""},
		"unknown status":        {with(func(r *Row) { r.Status = "tested" }), "invalid status"},
		"case, no test":         {with(func(r *Row) { r.Status, r.Case = NotApplicable, "a" }), "without a test"},
		"prose in case":         {with(func(r *Row) { r.Status, r.Test, r.Case = Verified, "TestA", "xml (a gap)" }), "use note for text"},
		"unbalanced case":       {with(func(r *Row) { r.Status, r.Test, r.Case = Verified, "TestA", "{a,b" }), "unbalanced"},
		"malformed skips":       {with(func(r *Row) { r.Status, r.Test, r.Skips = Verified, "TestA", []string{"[a"} }), "syntax error"},
		"alternatives in skips": {with(func(r *Row) { r.Status, r.Test, r.Skips = Verified, "TestA", []string{"{a,b}/{c,d}"} }), ""},
	} {
		err := tc.row.Validate()
		if (tc.want == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
}

func TestExpand(t *testing.T) {
	if got, want := expand("{a,b}/x/{c,d}"), []string{"a/x/c", "a/x/d", "b/x/c", "b/x/d"}; !reflect.DeepEqual(got, want) {
		t.Errorf("expand = %v, want %v", got, want)
	}
}

func TestLoadAndSave(t *testing.T) {
	for _, l := range recordedLedgers(t) {
		before, err := os.ReadFile(l.Path)
		if err != nil {
			t.Fatal(err)
		}
		l.Path = filepath.Join(t.TempDir(), "ledger.json")
		if err := l.Save(); err != nil {
			t.Fatal(err)
		}
		after, err := os.ReadFile(l.Path)
		if err != nil {
			t.Fatal(err)
		}
		if string(before) != string(after) {
			t.Errorf("a ledger changes when it is loaded and saved:\n%s\nwant\n%s", after, before)
		}
	}

	dir := t.TempDir()
	if _, err := LoadAll(dir); err == nil {
		t.Error("no coverage.json: no error")
	}
	if _, err := LoadAll("["); err == nil {
		t.Error("a directory that is no pattern: no error")
	}
	if err := os.WriteFile(filepath.Join(dir, "coverage.json"), []byte(`{"entries":[{"capabilty":"x"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAll(dir); err == nil || !strings.Contains(err.Error(), "capabilty") {
		t.Errorf("a field that does not exist: %v", err)
	}
}
