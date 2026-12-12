// SPDX-License-Identifier: MIT

package callback

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
)

// recHandler records what reaches it; block, when not nil, blocks every
// method until it is closed.
type recHandler struct {
	mu      sync.Mutex
	recs    []slog.Record
	attrs   []slog.Attr
	groups  []string
	min     slog.Level
	block   chan struct{}
	enabled atomic.Int32
	fail    func(string)
}

func (h *recHandler) wait(what string) {
	if h.fail != nil {
		h.fail(what)
	}
	if h.block != nil {
		<-h.block
	}
}

func (h *recHandler) Enabled(_ context.Context, l slog.Level) bool {
	h.enabled.Add(1)
	h.wait("Enabled")
	return l >= h.min
}

func (h *recHandler) Handle(_ context.Context, r slog.Record) error {
	h.wait("Handle")
	h.mu.Lock()
	defer h.mu.Unlock()
	h.recs = append(h.recs, r.Clone())
	return nil
}

func (h *recHandler) WithAttrs(a []slog.Attr) slog.Handler {
	h.wait("WithAttrs")
	h.mu.Lock()
	defer h.mu.Unlock()
	h.attrs = append(h.attrs, a...)
	return h
}

func (h *recHandler) WithGroup(g string) slog.Handler {
	h.wait("WithGroup")
	h.mu.Lock()
	defer h.mu.Unlock()
	h.groups = append(h.groups, g)
	return h
}

func (h *recHandler) records() []slog.Record {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]slog.Record(nil), h.recs...)
}

func attrsOf(r slog.Record) map[string]slog.Value {
	m := map[string]slog.Value{}
	r.Attrs(func(a slog.Attr) bool { m[a.Key] = a.Value; return true })
	return m
}

func flush(t *testing.T, l *Logger) {
	t.Helper()
	require.NoError(t, l.Flush(context.Background()))
}

// blockingValue blocks in every formatting method until release is closed.
type blockingValue struct{ release chan struct{} }

func (b blockingValue) String() string               { <-b.release; return "b" }
func (b blockingValue) Error() string                { <-b.release; return "b" }
func (b blockingValue) LogValue() slog.Value         { <-b.release; return slog.StringValue("b") }
func (b blockingValue) MarshalText() ([]byte, error) { <-b.release; return []byte("b"), nil }

// TestLoggerBlockedHandler: a handler that blocks in Enabled, Handle,
// WithAttrs or WithGroup, or attribute values that block when formatted, do
// not hold up the log calls (design §14.2, §4.3); the records that do not
// fit are dropped and counted.
func TestLoggerBlockedHandler(t *testing.T) {
	release := make(chan struct{})
	h := &recHandler{block: release}
	l := NewLogger(slog.New(h))
	d := l.With("k", "v").WithGroup("g")
	bv := blockingValue{release}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range LogLaneItems + 10 {
			d.Info("m", "i", i, "v", bv, "e", error(bv))
			_ = l.Enabled(context.Background(), slog.LevelDebug)
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a log call waited for the handler")
	}
	require.NotZero(t, l.Stats().Dropped)
	close(release)
	flush(t, l)
	st := l.Stats()
	require.Equal(t, st.Handled+st.Dropped, uint64(LogLaneItems+10))
	require.Equal(t, []string{"g"}, h.groups)
	require.Equal(t, "k", h.attrs[0].Key)
}

// TestLoggerFailures: a panic, a runtime.Goexit or an error of the handler is
// counted and the lane goes on; nothing is logged about it.
func TestLoggerFailures(t *testing.T) {
	var n atomic.Int32
	h := &recHandler{}
	h.fail = func(what string) {
		if what != "Handle" {
			return
		}
		switch n.Add(1) {
		case 1:
			panic("handler")
		case 2:
			runtime.Goexit()
		}
	}
	l := NewLogger(slog.New(errHandler{h}))
	for range 4 {
		l.Error("x")
	}
	flush(t, l)
	st := l.Stats()
	require.Equal(t, uint64(1), st.Panics)
	require.Equal(t, uint64(1), st.Exits)
	require.Equal(t, uint64(2), st.Handled)
	require.Equal(t, uint64(2), st.Failures)
	require.Len(t, h.records(), 2)
}

// errHandler returns an error from each Handle that returns.
type errHandler struct{ *recHandler }

func (e errHandler) Handle(ctx context.Context, r slog.Record) error {
	_ = e.recHandler.Handle(ctx, r)
	return errors.New("handler")
}

// TestLoggerLevelSnapshot: the log calls decide from a snapshot of the
// handler's levels that the lane refreshes, never calling Enabled themselves.
func TestLoggerLevelSnapshot(t *testing.T) {
	h := &recHandler{min: slog.LevelWarn}
	l := NewLogger(slog.New(h))
	// The first call asks the lane for the snapshot, which it may take before
	// the next call: Debug is off either way.
	require.True(t, l.Enabled(context.Background(), slog.LevelInfo), "unknown: the lane decides")
	require.False(t, l.Enabled(context.Background(), slog.LevelDebug), "Debug is off")
	flush(t, l)
	require.False(t, l.Enabled(context.Background(), slog.LevelDebug))
	require.False(t, l.Enabled(context.Background(), slog.LevelInfo))
	require.True(t, l.Enabled(context.Background(), slog.LevelWarn))
	require.True(t, l.Enabled(context.Background(), slog.LevelError+4))
	calls := h.enabled.Load()
	l.Debug("off")
	l.Info("off")
	require.Equal(t, calls, h.enabled.Load(), "no Enabled call on the caller")
	flush(t, l)

	h.mu.Lock()
	h.min = slog.LevelDebug
	h.mu.Unlock()
	l.lane.checked.Store(time.Now().Add(-2 * logLevelRefresh).UnixNano())
	l.Debug("a disabled level reads no clock")
	l.Warn("an enabled one asks for a refresh")
	flush(t, l)
	require.True(t, l.Enabled(context.Background(), slog.LevelDebug))
	l.Debug("on")
	flush(t, l)
	require.Equal(t, "on", h.records()[len(h.records())-1].Message)
}

// TestLoggerOwnership: the record holds copies of byte slices and string
// slices, no context, certificate, key or redacted value, and no string or
// byte slice above the limits.
func TestLoggerOwnership(t *testing.T) {
	h := &recHandler{}
	l := NewLogger(slog.New(h))
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	type token struct{ secret string }
	Redact(func(v any) bool { _, ok := v.(*token); return ok })
	b := []byte("abc")
	ss := []string{"x"}
	l.Warn("m", "b", b, "ss", ss, "ctx", context.Background(), "key", key, "cert", &x509.Certificate{},
		"tok", &token{"s"}, "long", strings.Repeat("a", LogMaxString+1), "big", bytes.Repeat([]byte{1}, LogMaxBytes+1),
		slog.Group("grp", slog.Any("key", key)), "odd")
	b[0], ss[0] = 'z', "y"
	flush(t, l)
	a := attrsOf(h.records()[0])
	require.Equal(t, []byte("abc"), a["b"].Any())
	require.Equal(t, []string{"x"}, a["ss"].Any())
	for _, k := range []string{"ctx", "key", "cert", "tok"} {
		require.Equal(t, Redacted, a[k].String(), k)
	}
	require.Equal(t, Redacted, a["grp"].Group()[0].Value.String())
	require.True(t, strings.HasSuffix(a["long"].String(), "…[cut]"))
	require.Equal(t, int64(LogMaxBytes+1), a["big"].Group()[0].Value.Int64())
	require.Equal(t, "odd", a["!BADKEY"].String())
}

// TestLoggerSlog: a Logger as a slog.Logger, and back, keeps its lane; its
// records are owned too.
func TestLoggerSlog(t *testing.T) {
	h := &recHandler{}
	l := NewLogger(slog.New(h))
	s := l.Slog()
	require.Same(t, l, NewLogger(s))
	b := []byte("abc")
	s.With("w", 1).WithGroup("g").Info("m", "b", b, "n", 1, slog.Any("x", slog.IntValue(2)))
	s.Debug("level from the snapshot")
	require.NoError(t, s.Handler().Handle(context.Background(), slog.NewRecord(time.Now(), slog.LevelInfo, "direct", 0)))
	require.Equal(t, s.Handler(), s.Handler().WithAttrs(nil))
	require.Equal(t, s.Handler(), s.Handler().WithGroup(""))
	b[0] = 'z'
	flush(t, l)
	recs := h.records()
	require.Len(t, recs, 2, "the lane drops the Debug record: the handler is at Info")
	require.Equal(t, []byte("abc"), attrsOf(recs[0])["b"].Any())
	require.Equal(t, int64(2), attrsOf(recs[0])["x"].Int64())
	require.Equal(t, "direct", recs[1].Message)
}

// TestLoggerDiscard: the nil Logger, a nil slog.Logger and
// slog.DiscardHandler discard without a lane.
func TestLoggerDiscard(t *testing.T) {
	var l *Logger
	require.Nil(t, NewLogger(nil))
	require.Nil(t, NewLogger(slog.New(slog.DiscardHandler)))
	l.Info("x")
	l.Log(context.Background(), slog.LevelError, "x")
	require.False(t, l.Enabled(context.Background(), slog.LevelError))
	require.Nil(t, l.With("a", 1))
	require.Nil(t, l.WithGroup("g"))
	require.Equal(t, LogStats{}, l.Stats())
	require.NoError(t, l.Flush(context.Background()))
	require.Nil(t, NewLogger(l.Slog()))
	require.Equal(t, slog.DiscardHandler, l.Handler())
	ok := NewLogger(slog.New(&recHandler{}))
	require.Same(t, ok, ok.With())
	require.Same(t, ok, ok.WithGroup(""))
}

// TestDefaultLogger: DefaultLogger follows slog.Default at each record.
func TestDefaultLogger(t *testing.T) {
	old := slog.Default()
	cleanup.Register(t, func() { slog.SetDefault(old) })
	h := &recHandler{}
	slog.SetDefault(slog.New(h))
	l := DefaultLogger()
	l.lane.checked.Store(0)
	l.lane.levels.Store(0)
	l.With("a", 1).Info("first")
	l.Log(context.Background(), slog.LevelError, "second")
	flush(t, l)
	recs := h.records()
	require.Len(t, recs, 2)
	require.Equal(t, "a", h.attrs[0].Key)
}

// TestLoggerFlushBound: Flush returns the error of its context while the
// handler blocks.
func TestLoggerFlushBound(t *testing.T) {
	release := make(chan struct{})
	l := NewLogger(slog.New(&recHandler{block: release}))
	l.Error("x")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, l.Flush(ctx), context.DeadlineExceeded)
	close(release)
	flush(t, l)
}

// TestLoggerBytesBound: the records are bounded by their bytes too.
func TestLoggerBytesBound(t *testing.T) {
	release := make(chan struct{})
	l := NewLogger(slog.New(&recHandler{block: release}))
	big := strings.Repeat("a", LogMaxString)
	for range LogLaneBytes/LogMaxString + 10 {
		l.Error("x", "s", big)
	}
	require.NotZero(t, l.Stats().Dropped)
	require.Less(t, l.Stats().Queued, LogLaneItems)
	close(release)
	flush(t, l)
}

// TestLoggerEdges: a flush that reaches its bound, Settle, records of a
// level the snapshot turned off, arguments without attributes, and values
// that need no copy.
func TestLoggerEdges(t *testing.T) {
	release := make(chan struct{})
	l := NewLogger(slog.New(&recHandler{block: release}))
	l.Error("x")
	old := logFlushBound
	logFlushBound = 10 * time.Millisecond
	require.ErrorIs(t, l.Flush(context.Background()), ErrLaneBusy)
	logFlushBound = old
	start := time.Now()
	ctxSettle := LogSettleBound
	require.Equal(t, time.Second, ctxSettle)
	close(release)
	l.Settle()
	require.Less(t, time.Since(start), 5*time.Second)
	var nl *Logger
	nl.Settle()

	h := &recHandler{min: slog.LevelError}
	l = NewLogger(slog.New(h))
	l.Error("e")
	flush(t, l)
	require.NoError(t, l.Handler().Handle(context.Background(), slog.NewRecord(time.Now(), slog.LevelInfo, "off", 0)))
	type point struct{ X int }
	saved := redactors.Load()
	cleanup.Register(t, func() { redactors.Store(saved) })
	Redact(func(any) bool { return false })
	l.Error("nil", "v", nil, "val", slog.StringValue("s"), "n", 3, 42, slog.Int("attr", 1), "p", point{1})
	flush(t, l)
	recs := h.records()
	require.Len(t, recs, 2)
	require.Equal(t, "e", recs[0].Message)
	a := attrsOf(recs[1])
	require.Nil(t, a["v"].Any())
	require.Equal(t, "s", a["val"].String())
	require.Equal(t, int64(42), a["!BADKEY"].Int64())
	require.Equal(t, int64(1), a["attr"].Int64())
	require.Equal(t, point{1}, a["p"].Any())
}

// TestLoggerSync: a log call of a SyncHandler waits until its record was
// handled; the handler runs on the lane.
func TestLoggerSync(t *testing.T) {
	h := &recHandler{}
	l := NewLogger(slog.New(SyncHandler{h}))
	l.Info("now")
	require.Len(t, h.records(), 1)
}

// TestLoggerBlockedEnabled: with the handler blocked in Enabled the snapshot
// stays unknown: Debug costs nothing, and once the lane is full a log call
// drops its record before building it, without allocating.
func TestLoggerBlockedEnabled(t *testing.T) {
	release := make(chan struct{})
	l := NewLogger(slog.New(&recHandler{block: release}))
	for range 10 * LogLaneItems {
		l.Debug("off")
		l.Info("x")
	}
	require.True(t, l.lane.full.Load())
	require.Zero(t, testing.AllocsPerRun(100, func() { l.Info("x"); l.Debug("off") }))
	before := l.Stats().Dropped
	l.Slog().Info("through the slog.Logger")
	require.Equal(t, before+1, l.Stats().Dropped)
	st := l.Stats()
	require.Equal(t, LogLaneItems, st.Queued)
	require.GreaterOrEqual(t, st.Dropped, uint64(9*LogLaneItems))
	close(release)
	flush(t, l)
	require.False(t, l.lane.full.Load())
}

// TestLoggerDisabledNoAlloc: a disabled level costs a snapshot check.
func TestLoggerDisabledNoAlloc(t *testing.T) {
	l := NewLogger(slog.New(&recHandler{min: slog.LevelWarn}))
	l.Warn("first")
	flush(t, l)
	require.Zero(t, testing.AllocsPerRun(1000, func() { l.Debug("off"); l.Info("off") }))
}

func BenchmarkLoggerDisabled(b *testing.B) {
	l := NewLogger(slog.New(&recHandler{min: slog.LevelWarn}))
	l.Warn("first")
	_ = l.Flush(context.Background())
	b.ReportAllocs()
	for b.Loop() {
		l.Debug("off")
	}
}

// TestLoggerStress: concurrent log calls, derivations, flushes and Settle.
func TestLoggerStress(t *testing.T) {
	h := &recHandler{}
	l := NewLogger(slog.New(h))
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			d := l.With("g", i)
			for j := range 200 {
				d.WithGroup("x").Info("m", "j", j)
				if j%50 == 0 {
					_ = l.Flush(context.Background())
				}
			}
		})
	}
	wg.Wait()
	l.Settle()
	st := l.Stats()
	require.Equal(t, uint64(8*200), st.Handled+st.Dropped)
}

// TestLoggerSettleFromHandler: Settle called by the handler itself (a Close
// in the handler) waits at most LogSettleBound.
func TestLoggerSettleFromHandler(t *testing.T) {
	var l *Logger
	var took atomic.Int64
	h := &recHandler{}
	h.fail = func(what string) {
		if what == "Handle" && took.Load() == 0 {
			start := time.Now()
			l.Settle()
			took.Store(int64(time.Since(start)) + 1)
		}
	}
	l = NewLogger(slog.New(h))
	l.Error("close from the handler")
	require.Eventually(t, func() bool { return took.Load() != 0 }, 5*time.Second, time.Millisecond)
	require.Less(t, time.Duration(took.Load()), LogSettleBound+time.Second)
	flush(t, l)
}

// TestLoggerGoroutineEnds: the goroutine of the lane ends when it is idle.
func TestLoggerGoroutineEnds(t *testing.T) {
	l := NewLogger(slog.New(&recHandler{}))
	for range 100 {
		l.Info("x")
	}
	flush(t, l)
	loops := func() int {
		buf := make([]byte, 1<<20)
		return strings.Count(string(buf[:runtime.Stack(buf, true)]), "(*logLane).loop")
	}
	require.Eventually(t, func() bool { return loops() == 0 }, 5*time.Second, time.Millisecond)
	l.lane.mu.Lock()
	require.False(t, l.lane.running)
	l.lane.mu.Unlock()
}

// TestLoggerRedactsTLSAndCopiesBytes: TLS certificates and configurations
// are never retained; named byte types are copied or cut like []byte.
func TestLoggerRedactsTLSAndCopiesBytes(t *testing.T) {
	h := &recHandler{}
	l := NewLogger(slog.New(h))
	ip := net.IP{10, 0, 0, 1}
	type blob []byte
	l.Info("m", "cert", tls.Certificate{}, "pcert", &tls.Certificate{}, "certs", []tls.Certificate{{}},
		"conf", &tls.Config{}, "ip", ip, "big", make(blob, LogMaxBytes+1), "msgcut", strings.Repeat("s", LogMaxString+1))
	ip[0] = 99
	l.Info(strings.Repeat("m", LogMaxString+1))
	flush(t, l)
	recs := h.records()
	a := attrsOf(recs[0])
	for _, k := range []string{"cert", "pcert", "certs", "conf"} {
		require.Equal(t, Redacted, a[k].String(), k)
	}
	require.Equal(t, net.IP{10, 0, 0, 1}, a["ip"].Any())
	require.Equal(t, int64(LogMaxBytes+1), a["big"].Group()[0].Value.Int64())
	require.Len(t, recs[1].Message, LogMaxString+len("…[cut]"))
}

// TestLoggerSyncSelfLog: a SyncHandler whose handler logs through its own
// Logger waits at most the flush bound.
func TestLoggerSyncSelfLog(t *testing.T) {
	old := logFlushBound
	logFlushBound = 50 * time.Millisecond
	cleanup.Register(t, func() { logFlushBound = old })
	var l *Logger
	h := &recHandler{}
	var once sync.Once
	h.fail = func(what string) {
		if what == "Handle" {
			once.Do(func() { l.Info("from the handler") })
		}
	}
	l = NewLogger(slog.New(SyncHandler{h}))
	start := time.Now()
	l.Info("first")
	require.Less(t, time.Since(start), 5*time.Second)
	require.Eventually(t, func() bool { return len(h.records()) == 2 }, 5*time.Second, time.Millisecond)
}

// TestLogLanePop: the queue reuses its array when empty and compacts when
// more than half of it is taken.
func TestLogLanePop(t *testing.T) {
	ln := &logLane{}
	for i := range 130 {
		ln.q = append(ln.q, logItem{size: int64(i)})
		ln.bytes += int64(i)
	}
	for range 65 {
		ln.popLocked()
	}
	require.Zero(t, ln.head, "compacted")
	require.Len(t, ln.q, 65)
	for range 65 {
		ln.popLocked()
	}
	require.Zero(t, ln.head)
	require.Empty(t, ln.q)
	require.Zero(t, ln.bytes)
}

// TestLoggerZero: a Logger without a lane discards.
func TestLoggerZero(t *testing.T) {
	l := &Logger{}
	l.Info("x")
	require.False(t, l.Enabled(context.Background(), slog.LevelError))
	require.Equal(t, LogStats{}, l.Stats())
	require.NoError(t, l.Flush(context.Background()))
	require.NoError(t, l.Handler().Handle(context.Background(), slog.Record{}))
	require.Same(t, l, l.With("a", 1))
}

// TestLoggerUnknownSnapshotHandlerDecides: before the first snapshot an Info
// record is queued, and the handler's Enabled refuses it on the lane.
func TestLoggerUnknownSnapshotHandlerDecides(t *testing.T) {
	h := &recHandler{min: slog.LevelWarn}
	l := NewLogger(slog.New(h))
	l.Info("refused by the handler")
	l.Warn("kept")
	flush(t, l)
	recs := h.records()
	require.Len(t, recs, 1)
	require.Equal(t, "kept", recs[0].Message)
}
