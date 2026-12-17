// SPDX-License-Identifier: MIT

package fxserver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx/fxstore"
	"github.com/otfabric/go-opcua/uafx/fxstore/storetest"
)

// storeLog is a log with a Store, in a server of its own.
type storeLog struct {
	*Log
	s  *logStore
	mu sync.Mutex
	// errs are the errors OnStoreError got.
	errs []error
	once sync.Once
}

func (l *storeLog) errors() []error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]error(nil), l.errs...)
}

func (l *storeLog) stop() { l.once.Do(l.s.close) }

// logServer is the server of the logs, never started: its address space is
// built once.
var logServer = sync.OnceValues(func() (*server.Server, error) {
	return server.New(server.EndPoint("localhost", 0), server.InsecureNoSecurity(), server.ApplicationURI("urn:test:log"))
})

// openLog opens a log on store, not started.
func openLog(t *testing.T, store fxstore.Store, o LogOptions) *storeLog {
	t.Helper()
	srv, err := logServer()
	require.NoError(t, err)
	l := &storeLog{}
	o.Store = store
	o.OnStoreError = func(err error) {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.errs = append(l.errs, err)
	}
	l.s, err = openLogStore(&o, "aclog", srv, callback.NewLogger(slog.New(slog.DiscardHandler)), nil)
	require.NoError(t, err)
	l.s.retry = time.Millisecond
	l.Log = newLog(o)
	l.s.attach(l.Log, ua.NewStringNodeID(0, "ac"))
	return l
}

func startLog(t *testing.T, store fxstore.Store, o LogOptions) *storeLog {
	t.Helper()
	l := openLog(t, store, o)
	l.s.start()
	cleanup.Register(t, l.stop)
	return l
}

func (l *storeLog) flush(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	require.NoError(t, l.Flush(ctx))
}

func (l *storeLog) messages() []string {
	var out []string
	for _, r := range l.Records() {
		out = append(out, r.Message.Text)
	}
	return out
}

// records returns how many records store has.
func records(t *testing.T, store fxstore.Store) int {
	t.Helper()
	st, err := store.Load(context.Background())
	require.NoError(t, err)
	n := 0
	for k := range st {
		if strings.HasPrefix(k, "aclog/r/") {
			n++
		}
	}
	return n
}

func note(l *storeLog, at time.Duration, msg string) { addAt(l.Log, at, 100, msg) }

// TestLogStoreRestart: the records are retained following a restart (OPC
// 10000-26 §5.1), with every field, their Times and their order, also that
// of records with the same Time; a record below a raised MinimumSeverity
// stays ("a change to the value shall not affect the LogRecords that are
// already associated", §5.2), and new records follow.
func TestLogStoreRestart(t *testing.T) {
	t.Parallel()
	store := new(fxstore.MemoryStore)
	l := startLog(t, store, LogOptions{})
	full := ua.LogRecord{Time: logT0.Add(2*time.Second + 300), Severity: 250, EventType: ua.NewNumericNodeID(0, 2041), SourceNode: ua.NewStringNodeID(0, "src"),
		SourceName: "source", Message: ua.NewLocalizedText("full"),
		TraceContext:   &ua.TraceContextDataType{TraceID: ua.NewGUID("72962B91-FA75-4AE6-8D28-B404DC7DAF63"), SpanID: 7, ParentSpanID: 8, ParentIdentifier: "urn:client"},
		AdditionalData: []*ua.NameValuePair{nv("ErrorCode", ua.StatusBadTimeout), nv("Values", []float64{1, 2}), {Name: "none", Value: &ua.Variant{}}}}
	note(l, time.Second, "b")
	note(l, time.Second, "c") // the same Time
	l.Add(full)
	note(l, 0, "a") // an older Time
	l.flush(t)
	assert.Equal(t, LogStoreStatus{}, l.StoreStatus())
	assert.Empty(t, l.errors())
	_, cp, _ := page(t, l.Log, logArgs(logT0, logT0.Add(time.Hour), 1, 1, 0, nil))
	require.NotNil(t, cp)
	l.stop()

	l2 := startLog(t, store, LogOptions{MinimumSeverity: 200})
	require.Equal(t, []string{"a", "b", "c", "full"}, l2.messages())
	got := l2.Records()[3]
	assert.Equal(t, &full, got)
	assert.Equal(t, logT0.Add(time.Second), l2.Records()[1].Time)
	// A continuation point of before the restart is not valid any more (§5.3).
	_, _, sc := page(t, l2.Log, logArgs(logT0, logT0.Add(time.Hour), 1, 1, 0, cp))
	assert.Equal(t, ua.StatusBadContinuationPointInvalid, sc)
	addAt(l2.Log, 3*time.Second, 200, "d")
	l2.flush(t)
	l2.stop()
	assert.Equal(t, []string{"a", "b", "c", "full", "d"}, startLog(t, store, LogOptions{}).messages())
}

// TestLogStoreBounds: MaxRecords and MaxStorageDuration bound the Store as
// they bound the log; a start with smaller ones deletes what is over them
// ("on startup a number of LogRecords may be deleted", OPC 10000-26 §5.2).
func TestLogStoreBounds(t *testing.T) {
	t.Parallel()
	store := new(fxstore.MemoryStore)
	l := startLog(t, store, LogOptions{MaxRecords: 4})
	for i := range 10 {
		note(l, time.Duration(i)*time.Second, fmt.Sprint(i))
	}
	l.flush(t)
	assert.Equal(t, 4, records(t, store))
	note(l, 10*time.Second, "10")
	l.flush(t)
	assert.Equal(t, 4, records(t, store))
	l.stop()

	l = startLog(t, store, LogOptions{MaxRecords: 2})
	assert.Equal(t, []string{"9", "10"}, l.messages())
	l.stop()
	assert.Equal(t, 2, records(t, store))

	// All are older than the MaxStorageDuration.
	l = startLog(t, store, LogOptions{MaxStorageDuration: time.Hour})
	assert.Empty(t, l.messages())
	l.stop()
	assert.Equal(t, 0, records(t, store))
}

// TestLogStoreFailures: a write that fails fails no Add; it is reported,
// shown and made again, whether nothing was written, the outcome is unknown
// and it was not, or it was; the Store then has what the log has.
func TestLogStoreFailures(t *testing.T) {
	t.Parallel()
	for name, f := range map[string]struct {
		faults []storetest.Fault
		loads  int
	}{
		"not committed":     {faults: []storetest.Fault{storetest.FailNotCommitted, storetest.FailNotCommitted}},
		"lost":              {faults: []storetest.Fault{storetest.FailLost}},
		"applied":           {faults: []storetest.Fault{storetest.FailApplied}},
		"settle fails":      {faults: []storetest.Fault{storetest.FailApplied}, loads: 1},
		"confirm is lost":   {faults: []storetest.Fault{storetest.FailApplied, storetest.FailLost, storetest.FailApplied}},
		"then not at first": {faults: []storetest.Fault{storetest.FailLost, storetest.FailNotCommitted}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			mem := new(fxstore.MemoryStore)
			store := storetest.NewFaulty(mem)
			l := startLog(t, store, LogOptions{MaxRecords: 3})
			note(l, 0, "0")
			l.flush(t)
			store.FailApply(f.faults...)
			store.FailLoads(f.loads)
			for i := 1; i < 6; i++ {
				note(l, time.Duration(i)*time.Second, fmt.Sprint(i))
			}
			l.flush(t)
			assert.Equal(t, []string{"3", "4", "5"}, l.messages())
			// OnStoreError runs on its own lane: flush does not wait for it.
			require.Eventually(t, func() bool {
				n := uint64(len(l.errors()))
				return n > 0 && n == l.StoreStatus().Failures
			}, 10*time.Second, time.Millisecond)
			for _, err := range l.errors() {
				require.ErrorIs(t, err, ErrLog)
			}
			st := l.StoreStatus()
			assert.Equal(t, uint64(len(l.errors())), st.Failures)
			assert.NoError(t, st.Err)
			assert.Zero(t, st.Lost)
			l.stop()
			assert.Equal(t, 3, records(t, mem))
			assert.Equal(t, []string{"3", "4", "5"}, startLog(t, mem, LogOptions{}).messages())
		})
	}
}

// TestLogStoreDown: while the Store takes nothing, the log goes on; what is
// pending is bounded by the capacity of the log, whatever is added. Flush
// ends with its context and, after the close, with ErrLog.
func TestLogStoreDown(t *testing.T) {
	t.Parallel()
	mem := new(fxstore.MemoryStore)
	down := errors.New("no disk")
	store := &downStore{Store: mem, err: fxstore.AsNotCommitted(down)}
	l := startLog(t, store, LogOptions{MaxRecords: 5})
	for i := range 200 {
		note(l, time.Duration(i)*time.Second, fmt.Sprint(i))
	}
	require.Eventually(t, func() bool { return len(l.errors()) > 2 }, 10*time.Second, time.Millisecond)
	st := l.StoreStatus()
	assert.Equal(t, 5, st.Pending)
	require.ErrorIs(t, st.Err, down)
	assert.Equal(t, []string{"195", "196", "197", "198", "199"}, l.messages())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, l.Flush(ctx), context.DeadlineExceeded)
	flushed := make(chan error, 1)
	go func() { flushed <- l.Flush(context.Background()) }()
	l.stop()
	require.ErrorIs(t, <-flushed, ErrLog)
	require.ErrorIs(t, l.Flush(context.Background()), ErrLog)
	// After the close a record is in memory only.
	note(l, time.Hour, "late")
	assert.Equal(t, 5, l.StoreStatus().Pending)
	assert.Equal(t, 0, records(t, mem))
}

// downStore fails each Apply.
type downStore struct {
	fxstore.Store
	err error
}

func (d *downStore) Apply(context.Context, fxstore.Batch) error { return d.err }

// TestLogStoreDropInFlight: a record that is deleted while its write is in
// progress is deleted from the Store when the write committed, and is not
// written again when it did not.
func TestLogStoreDropInFlight(t *testing.T) {
	t.Parallel()
	for _, fault := range []storetest.Fault{0, storetest.FailNotCommitted, storetest.FailLost, storetest.FailApplied} {
		mem := new(fxstore.MemoryStore)
		store := storetest.NewFaulty(mem)
		if fault != 0 {
			store.FailApply(fault)
		}
		l := openLog(t, store, LogOptions{MaxRecords: 1})
		var once sync.Once
		store.OnApply = func(fxstore.Batch) { once.Do(func() { note(l, time.Second, "second") }) }
		note(l, 0, "first")
		l.s.start()
		cleanup.Register(t, l.stop)
		l.flush(t)
		require.Eventually(t, func() bool { return l.StoreStatus().Pending == 0 }, 10*time.Second, time.Millisecond)
		l.stop()
		assert.Equal(t, 1, records(t, mem), "%d", fault)
		assert.Equal(t, []string{"second"}, startLog(t, mem, LogOptions{}).messages(), "%d", fault)
	}
}

// TestLogStoreDropNotCommitted: a record that is deleted while its write is
// in progress, of which nothing was written, needs no delete.
func TestLogStoreDropNotCommitted(t *testing.T) {
	t.Parallel()
	mem := new(fxstore.MemoryStore)
	var l *storeLog
	n := -10 // not while it is opened
	l = openLog(t, applyFunc{Store: mem, apply: func(ctx context.Context, b fxstore.Batch) error {
		if n++; n == 1 { // the first write
			note(l, time.Second, "second")
			return fxstore.AsNotCommitted(storetest.ErrInjected)
		}
		assert.Empty(t, b.Deletes)
		return mem.Apply(ctx, b)
	}}, LogOptions{MaxRecords: 1})
	n = 0
	note(l, 0, "first")
	l.s.start()
	cleanup.Register(t, l.stop)
	l.flush(t)
	assert.Equal(t, LogStoreStatus{Failures: 1}, l.StoreStatus())
	l.stop()
	assert.Equal(t, 1, records(t, mem))
}

// applyFunc is a Store with another Apply.
type applyFunc struct {
	fxstore.Store
	apply func(context.Context, fxstore.Batch) error
}

func (a applyFunc) Apply(ctx context.Context, b fxstore.Batch) error { return a.apply(ctx, b) }

// TestLogStoreLimits: a batch over the limits of the Store is split; the
// record that is over them on its own is lost and reported, the others are
// written. A record that does not encode is lost as well.
func TestLogStoreLimits(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store, err := fxstore.OpenFile(dir, fxstore.Limits{MaxValue: 4096})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = store.Close() })
	l := openLog(t, store, LogOptions{MaxRecords: 4})
	note(l, 0, "dropped") // put and dropped before the first write
	note(l, time.Second, "1")
	note(l, 2*time.Second, strings.Repeat("x", 5000))
	note(l, 3*time.Second, "3")
	bad := ua.LogRecord{Time: logT0.Add(4 * time.Second), Severity: 1, Message: ua.NewLocalizedText("no"),
		AdditionalData: []*ua.NameValuePair{{Name: "x", Value: ua.MustVariant(ua.NewExtensionObject(&unencodable{}))}}}
	l.Add(bad)
	l.s.start()
	cleanup.Register(t, l.stop)
	l.flush(t)
	st := l.StoreStatus()
	assert.Equal(t, uint64(2), st.Lost)
	assert.NoError(t, st.Err)
	assert.Zero(t, st.Pending)
	// OnStoreError runs on its own lane: Flush does not wait for it.
	require.Eventually(t, func() bool {
		errs := l.errors()
		return len(errs) > 0 && errors.Is(errs[len(errs)-1], fxstore.ErrLimit)
	}, 10*time.Second, time.Millisecond)
	// With a record of the Store that is deleted: the delete goes first.
	note(l, 5*time.Second, strings.Repeat("y", 5000))
	note(l, 6*time.Second, "6")
	l.flush(t)
	assert.Equal(t, uint64(3), l.StoreStatus().Lost)
	// One that does not encode on its own: nothing to write.
	l3 := openLog(t, new(fxstore.MemoryStore), LogOptions{})
	l3.Add(bad)
	l3.s.start()
	cleanup.Register(t, l3.stop)
	l3.flush(t)
	assert.Equal(t, uint64(1), l3.StoreStatus().Lost)
	l.stop()
	l2 := startLog(t, store, LogOptions{})
	assert.Equal(t, []string{"3", "6"}, l2.messages())
	l2.stop()
}

// unencodable is a structure that does not encode.
type unencodable struct{}

func (*unencodable) Encode() ([]byte, error) { return nil, errors.New("no encoding") }

// TestLogStoreFull: deletes a Store refuses for its limits are tried again,
// after a wait.
func TestLogStoreFull(t *testing.T) {
	t.Parallel()
	mem := new(fxstore.MemoryStore)
	l := startLog(t, mem, LogOptions{})
	note(l, 0, "a")
	l.stop()
	store := &downStore{Store: mem, err: fxstore.AsNotCommitted(fxstore.ErrLimit)}
	l = startLog(t, store, LogOptions{MaxStorageDuration: time.Hour})
	require.Eventually(t, func() bool { return len(l.errors()) > 3 }, 10*time.Second, time.Millisecond)
	st := l.StoreStatus()
	assert.Equal(t, 1, st.Pending)
	assert.Zero(t, st.Lost)
	l.stop()
}

// TestLogStoreConcurrent: records added from several goroutines, while the
// Store fails now and then, are all in the Store in the end.
func TestLogStoreConcurrent(t *testing.T) {
	t.Parallel()
	mem := new(fxstore.MemoryStore)
	store := storetest.NewFaulty(mem)
	l := startLog(t, store, LogOptions{MaxRecords: 300})
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() {
			for i := range 50 {
				note(l, time.Duration(i)*time.Second, fmt.Sprintf("%d.%d", g, i))
				_ = l.StoreStatus()
				if g < 4 && i == 10*g+5 {
					store.FailApply(storetest.FailNotCommitted, storetest.FailApplied)
					_ = l.Records()
				}
				if i%20 == g {
					l.flush(t)
				}
			}
		})
	}
	wg.Wait()
	l.flush(t)
	want := l.messages()
	assert.Len(t, want, 300)
	l.stop()
	assert.Equal(t, 300, records(t, mem))
	assert.Equal(t, want, startLog(t, mem, LogOptions{}).messages())
}

// TestLogStoreFileCrash: a process that dies after the records were written
// finds them again, on the reference backend (fxstore.FileStore, of
// DurabilityPowerLoss): nothing is written at the end.
func TestLogStoreFileCrash(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store, err := fxstore.OpenFile(dir, fxstore.Limits{})
	require.NoError(t, err)
	l := startLog(t, store, LogOptions{})
	note(l, 0, "a")
	note(l, time.Second, "b")
	l.flush(t)
	require.NoError(t, store.Close()) // the lock of the process is gone
	note(l, 2*time.Second, "not written")
	l.stop()
	store, err = fxstore.OpenFile(dir, fxstore.Limits{})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = store.Close() })
	assert.Equal(t, []string{"a", "b"}, startLog(t, store, LogOptions{}).messages())
}

// TestLogStoreCorrupt: a record that does not decode is reported and
// deleted; a record of another log stays.
func TestLogStoreCorrupt(t *testing.T) {
	t.Parallel()
	mem := new(fxstore.MemoryStore)
	l := startLog(t, mem, LogOptions{})
	note(l, 0, "a")
	l.flush(t)
	l.stop()
	good, err := encodeLogRecord(&ua.LogRecord{Time: logT0, Message: ua.NewLocalizedText("x")}, nil)
	require.NoError(t, err)
	puts := map[string][]byte{"aclog/r/other/0000000000000001": good}
	for k, v := range map[string][]byte{
		"0000000000000100": {},
		"0000000000000101": {recordFormat + 1},
		"0000000000000102": {recordFormat, 1, 2},
		"0000000000000103": append(append([]byte{}, good...), 0),
		"0000000000000104": appendPart([]byte{recordFormat}, []byte{1}),
		"105":              good, // not a key of the log
		"ffffffffffffffff": good,
		"nokey":            good,
	} {
		puts["aclog/"+l.pfx+k] = v
	}
	require.NoError(t, mem.Apply(context.Background(), fxstore.Batch{Puts: puts}))
	require.Equal(t, 10, records(t, mem))
	l2 := startLog(t, mem, LogOptions{})
	assert.Equal(t, []string{"a"}, l2.messages())
	require.Len(t, l2.errors(), 8)
	for _, err := range l2.errors() {
		assert.ErrorIs(t, err, errRecord)
	}
	l2.flush(t)
	assert.Equal(t, 2, records(t, mem))
}

// TestLogStoreNamespaces: the NodeIds of a record follow the NamespaceUris;
// in a namespace the server lost, EventType and SourceNode are null and an
// element of the AdditionalData is left out.
func TestLogStoreNamespaces(t *testing.T) {
	t.Parallel()
	from := []string{"http://opcfoundation.org/UA/", "urn:a", "urn:b"}
	v, err := encodeLogRecord(&ua.LogRecord{Time: logT0, Severity: 1, EventType: ua.NewNumericNodeID(1, 5), SourceNode: ua.NewStringNodeID(2, "s"),
		Message: ua.NewLocalizedText("m"), AdditionalData: []*ua.NameValuePair{nv("A", ua.NewNumericNodeID(1, 6)), nv("B", ua.NewNumericNodeID(2, 7)), nv("N", int32(1))}}, from)
	require.NoError(t, err)
	r, err := decodeLogRecord(v, []string{"http://opcfoundation.org/UA/", "urn:new", "urn:a", "urn:b"})
	require.NoError(t, err)
	assert.Equal(t, "ns=2;i=5", r.EventType.String())
	assert.Equal(t, "ns=3;s=s", r.SourceNode.String())
	require.Len(t, r.AdditionalData, 3)
	assert.Equal(t, "ns=2;i=6", r.AdditionalData[0].Value.Value().(*ua.NodeID).String())

	r, err = decodeLogRecord(v, []string{"http://opcfoundation.org/UA/", "urn:b"})
	require.NoError(t, err)
	assert.Nil(t, r.EventType)
	assert.Equal(t, "ns=1;s=s", r.SourceNode.String())
	require.Len(t, r.AdditionalData, 2)
	assert.Equal(t, "B", r.AdditionalData[0].Name)
	assert.Equal(t, "ns=1;i=7", r.AdditionalData[0].Value.Value().(*ua.NodeID).String())
	assert.Equal(t, "N", r.AdditionalData[1].Name)
}

// TestLogStoreOpen: a Store that cannot be used is an error; without a Store
// there is nothing to flush and no status.
func TestLogStoreOpen(t *testing.T) {
	t.Parallel()
	srv, err := logServer()
	require.NoError(t, err)
	log := slog.New(slog.DiscardHandler)
	s, err := openLogStore(&LogOptions{}, "aclog", srv, callback.NewLogger(log), nil)
	require.NoError(t, err)
	assert.Nil(t, s)
	s.attach(nil, nil)
	s.start()
	s.close()
	l := newLog(LogOptions{})
	require.NoError(t, l.Flush(context.Background()))
	assert.Equal(t, LogStoreStatus{}, l.StoreStatus())

	mem := new(fxstore.MemoryStore)
	_, err = openLogStore(&LogOptions{Store: mem}, "aclog", srv, callback.NewLogger(log), mem)
	require.ErrorIs(t, err, ErrLog)
	require.NoError(t, mem.Apply(context.Background(), fxstore.Batch{Puts: map[string][]byte{"ac/x": nil}}))
	_, err = openLogStore(&LogOptions{Store: mem}, "aclog", srv, callback.NewLogger(log), nil)
	require.ErrorIs(t, err, ErrLog)
	// A Store that is not comparable is not compared.
	_, err = openLogStore(&LogOptions{Store: plainStore{Store: new(fxstore.MemoryStore)}, StoreTimeout: time.Second}, "aclog", srv, callback.NewLogger(log), plainStore{})
	require.NoError(t, err)
}

// plainStore is a Store that is not comparable.
type plainStore struct {
	fxstore.Store
	_ []int
}

// FuzzDecodeLogRecord: a record from the store is untrusted: it decodes or
// fails with errRecord, never panics, and what decodes encodes again; the
// harness frames the mutated part with its length and CRC-32C.
func FuzzDecodeLogRecord(f *testing.F) {
	ns := []string{"http://opcfoundation.org/UA/", "urn:a"}
	b, err := ua.Encode(&storedLogRecord{Namespaces: ns, Record: &ua.LogRecord{Time: logT0, Severity: 1, EventType: ua.NewNumericNodeID(1, 5),
		Message: ua.NewLocalizedText("m"), AdditionalData: []*ua.NameValuePair{nv("A", ua.NewNumericNodeID(1, 6)), nv("N", math.MaxFloat64)}}})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b)
	f.Add(b[:len(b)-3])
	f.Fuzz(func(t *testing.T, part []byte) {
		for _, v := range [][]byte{appendPart([]byte{recordFormat}, part), part} {
			r, err := decodeLogRecord(v, ns)
			if err != nil {
				require.ErrorIs(t, err, errRecord)
				continue
			}
			_, err = encodeLogRecord(r, ns)
			require.NoError(t, err)
		}
	})
}

// TestLogStoreRestoreWithoutObserver: a record that cannot be restored is
// logged when no OnStoreError is set.
func TestLogStoreRestoreWithoutObserver(t *testing.T) {
	t.Parallel()
	mem := new(fxstore.MemoryStore)
	first := startLog(t, mem, LogOptions{})
	note(first, 0, "a")
	first.flush(t)
	first.stop()
	require.NoError(t, mem.Apply(context.Background(), fxstore.Batch{Puts: map[string][]byte{"aclog/" + first.pfx + "0000000000000100": {}}}))
	srv, err := logServer()
	require.NoError(t, err)
	o := LogOptions{Store: mem}
	s, err := openLogStore(&o, "aclog", srv, callback.NewLogger(slog.New(slog.DiscardHandler)), nil)
	require.NoError(t, err)
	l := newLog(o)
	s.attach(l, ua.NewStringNodeID(0, "ac"))
	require.Len(t, l.Records(), 1, "the good record is restored")
}

// TestLogStoreObserverPanics: a panic of OnStoreError is logged, and the
// next error is reported.
func TestLogStoreObserverPanics(t *testing.T) {
	t.Parallel()
	srv, err := logServer()
	require.NoError(t, err)
	var buf exitLogBuffer
	got := make(chan error, 2)
	o := LogOptions{Store: new(fxstore.MemoryStore), OnStoreError: func(err error) {
		got <- err
		if err.Error() == "first" {
			panic("observer")
		}
	}}
	s, err := openLogStore(&o, "aclog", srv, callback.NewLogger(slog.New(slog.NewTextHandler(&buf, nil))), nil)
	require.NoError(t, err)
	s.start()
	defer s.close()
	s.fail("store failed", errors.New("first"))
	s.fail("store failed", errors.New("second"))
	require.Equal(t, "first", (<-got).Error())
	require.Equal(t, "second", (<-got).Error())
	require.Eventually(t, func() bool { return strings.Contains(buf.String(), "recovered from a panic of OnStoreError") }, 5*time.Second, time.Millisecond)
}

// exitLogBuffer is a log that goroutines write to.
type exitLogBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *exitLogBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *exitLogBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}
