// SPDX-License-Identifier: MIT

package callback

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"log/slog"
	"reflect"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// The limits of the lane of a Logger (design §4.3).
const (
	// LogLaneItems is how many records a Logger holds for its handler.
	LogLaneItems = 1024
	// LogLaneBytes is how many bytes of records a Logger holds, by
	// estimate: the message, the strings and byte slices of the attributes
	// and a fixed cost for each attribute.
	LogLaneBytes = 1 << 20
	// LogMaxString is the longest message or string attribute retained; a
	// longer one is cut and marked. It keeps a stack trace or a hex dump
	// of a message whole.
	LogMaxString = 64 << 10
	// LogMaxBytes is the longest byte slice attribute retained; of a
	// longer one only the length is.
	LogMaxBytes = 256
	// logLevelRefresh is how old the level snapshot gets before a log call
	// asks the lane to refresh it.
	logLevelRefresh = time.Second
	// logAttrCost is the estimated size of an attribute besides its data.
	logAttrCost = 32
)

// Redacted replaces the value of an attribute that a Logger never retains.
const Redacted = "[redacted]"

// Logger is the library's logger over the slog.Handler of the application
// (callback isolation, design §4.3). A log call never runs code of the
// application: it decides from a level snapshot, copies the record into
// library-owned data (scalars, copies of strings and byte slices, the other
// values as they are), redacts what is never retained (contexts,
// certificates, private keys, signers and what Redact marks), and queues it
// on the lane of the Logger: one goroutine, started when a record is queued
// and ended when the queue is empty, that calls the handler's Enabled,
// WithAttrs, WithGroup and Handle and resolves and formats the attribute
// values. A full lane drops the record and counts it. A panic or a
// runtime.Goexit of the handler is counted, never logged; the lane goes on
// with the next record. The loggers derived with With and WithGroup share
// the lane of their parent.
//
// The values a Logger keeps as they are (errors, addresses, NodeIds and the
// other values the library logs) are immutable once logged.
//
// The nil *Logger discards everything.
type Logger struct {
	lane *logLane
	ops  []logOp // WithAttrs and WithGroup since the lane's handler, in order
	h    atomic.Pointer[slog.Handler]
}

// logOp is a WithGroup (group not "") or a WithAttrs.
type logOp struct {
	group string
	attrs []slog.Attr
}

type logLane struct {
	inner slog.Handler // nil: slog.Default().Handler(), resolved in the lane
	sync  bool         // SyncHandler: the log call waits until the lane is idle
	idle  *sync.Cond   // on mu, with sync: broadcast when the goroutine ends

	levels  atomic.Uint32 // logLevelsKnown and a bit of each level index enabled
	checked atomic.Int64  // when a refresh was asked for, UnixNano

	// full is set while the queue holds LogLaneItems records: a log call
	// then drops its record before it builds it (fastDropped).
	full        atomic.Bool
	fastDropped atomic.Uint64

	mu       sync.Mutex
	q        []logItem // q[head:] are queued
	head     int
	bytes    int64
	running  bool // the goroutine runs
	refresh  bool // a refresh of the snapshot is pending
	dropped  uint64
	handled  uint64
	failures uint64 // records the handler returned an error for
	panics   uint64
	exits    uint64
}

type logItem struct {
	lg   *Logger
	rec  slog.Record
	size int64
}

const logLevelsKnown = 1 << 31

// logLevels are the levels of the snapshot: a level is enabled when the
// highest of these at or below it is.
var logLevels = [...]slog.Level{slog.LevelDebug, slog.LevelInfo, slog.LevelWarn, slog.LevelError}

func levelIndex(l slog.Level) int {
	i := 0
	for j, v := range logLevels {
		if l >= v {
			i = j
		}
	}
	return i
}

// NewLogger returns the Logger of l: nil for a nil l and for one with
// slog.DiscardHandler, the Logger itself for one a Logger made (Slog,
// Handler), and otherwise a new Logger with a lane of its own. It runs no
// code of the application.
func NewLogger(l *slog.Logger) *Logger {
	if l == nil {
		return nil
	}
	switch h := l.Handler().(type) {
	case laneHandler:
		return h.l
	case SyncHandler:
		ln := &logLane{inner: h.Handler, sync: true}
		ln.idle = sync.NewCond(&ln.mu)
		ln.checked.Store(time.Now().UnixNano())
		ln.askRefresh() // the first snapshot, before the first record
		ln.waitIdle()
		return &Logger{lane: ln}
	default:
		if h == slog.DiscardHandler {
			return nil
		}
		return &Logger{lane: &logLane{inner: h}}
	}
}

var defaultLogger = &Logger{lane: &logLane{}}

// DefaultLogger is the Logger of slog.Default(), resolved in its lane at
// each record, for the packages that have no logger of their own.
func DefaultLogger() *Logger { return defaultLogger }

// Enabled reports whether level is enabled, from the level snapshot of the
// lane. ctx is not used.
func (l *Logger) Enabled(_ context.Context, level slog.Level) bool {
	if l.off() {
		return false
	}
	return l.lane.enabled(level)
}

// Debug logs at slog.LevelDebug.
func (l *Logger) Debug(msg string, args ...any) { l.log(slog.LevelDebug, msg, args) }

// Info logs at slog.LevelInfo.
func (l *Logger) Info(msg string, args ...any) { l.log(slog.LevelInfo, msg, args) }

// Warn logs at slog.LevelWarn.
func (l *Logger) Warn(msg string, args ...any) { l.log(slog.LevelWarn, msg, args) }

// Error logs at slog.LevelError.
func (l *Logger) Error(msg string, args ...any) { l.log(slog.LevelError, msg, args) }

// Log logs at level. ctx is neither retained nor passed to the handler.
func (l *Logger) Log(_ context.Context, level slog.Level, msg string, args ...any) {
	l.log(level, msg, args)
}

// off reports whether l discards: the nil Logger, or one without a lane.
func (l *Logger) off() bool { return l == nil || l.lane == nil }

func (l *Logger) log(level slog.Level, msg string, args []any) {
	if l.off() || !l.lane.enabled(level) {
		return
	}
	if l.lane.full.Load() {
		l.lane.fastDropped.Add(1)
		return
	}
	var pcs [1]uintptr
	runtime.Callers(3, pcs[:]) // runtime.Callers, log, the exported method
	r := slog.NewRecord(time.Now(), level, ownString(msg), pcs[0])
	attrs := ownArgs(args)
	r.AddAttrs(attrs...)
	l.lane.push(logItem{lg: l, rec: r, size: int64(len(msg)) + attrsSize(attrs)})
}

// With returns a Logger that adds args, as attributes, to each record.
func (l *Logger) With(args ...any) *Logger {
	if l.off() || len(args) == 0 {
		return l
	}
	return l.derive(logOp{attrs: ownArgs(args)})
}

// WithGroup returns a Logger that puts the attributes of each record in the
// group name.
func (l *Logger) WithGroup(name string) *Logger {
	if l.off() || name == "" {
		return l
	}
	return l.derive(logOp{group: name})
}

func (l *Logger) derive(op logOp) *Logger {
	ops := make([]logOp, len(l.ops), len(l.ops)+1)
	copy(ops, l.ops)
	return &Logger{lane: l.lane, ops: append(ops, op)}
}

// Handler returns l as a slog.Handler, for the APIs that take one.
func (l *Logger) Handler() slog.Handler {
	if l.off() {
		return slog.DiscardHandler
	}
	return laneHandler{l}
}

// Slog returns l as a *slog.Logger, for the APIs that take one; NewLogger
// returns l for it.
func (l *Logger) Slog() *slog.Logger { return slog.New(l.Handler()) }

// LogStats are the counters of the lane of a Logger.
type LogStats struct {
	Queued   int
	Handled  uint64 // records the handler took
	Dropped  uint64 // records not queued: the lane was full
	Failures uint64 // records the handler returned an error for
	Panics   uint64 // handler calls that panicked
	Exits    uint64 // handler calls that ended the goroutine (runtime.Goexit)
}

// Stats returns the counters of the lane of l, shared by the Loggers
// derived from it.
func (l *Logger) Stats() LogStats {
	if l.off() {
		return LogStats{}
	}
	ln := l.lane
	ln.mu.Lock()
	defer ln.mu.Unlock()
	return LogStats{Queued: len(ln.q) - ln.head, Handled: ln.handled, Dropped: ln.dropped + ln.fastDropped.Load(),
		Failures: ln.failures, Panics: ln.panics, Exits: ln.exits}
}

// Flush waits until the lane of l is idle, for at most the earlier of ctx
// and DefaultShutdownBound, and returns the error of ctx, or
// ErrLaneBusy, when it stopped waiting first.
func (l *Logger) Flush(ctx context.Context) error {
	if l.off() {
		return nil
	}
	bound := time.NewTimer(logFlushBound)
	defer bound.Stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		l.lane.mu.Lock()
		idle := !l.lane.running
		l.lane.mu.Unlock()
		if idle {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-bound.C:
			return ErrLaneBusy
		case <-tick.C:
		}
	}
}

// logFlushBound is the bound of Flush: DefaultShutdownBound, shorter in
// tests.
var logFlushBound = DefaultShutdownBound

// LogSettleBound is how long Settle waits.
const LogSettleBound = time.Second

// Settle waits until the lane of l is idle for at most LogSettleBound: the
// owners call it last in their Close, so that the records of what they did
// reach the handler. A handler that blocks, or a Close called from the
// handler, delays Close by at most the bound.
func (l *Logger) Settle() {
	ctx, cancel := context.WithTimeout(context.Background(), LogSettleBound)
	defer cancel()
	_ = l.Flush(ctx)
}

// enabled is the decision of the snapshot. Until the lane took the first
// snapshot, which the first call asks for, Info and above are enabled (the
// lane checks the handler before each record) and Debug is not. A call of
// an enabled level asks for a refresh of a snapshot older than
// logLevelRefresh; a call of a disabled level reads no clock.
func (ln *logLane) enabled(level slog.Level) bool {
	v := ln.levels.Load()
	if v&logLevelsKnown == 0 {
		if ln.checked.Load() == 0 && ln.checked.CompareAndSwap(0, time.Now().UnixNano()) {
			ln.askRefresh()
		}
		return level >= slog.LevelInfo
	}
	if v&(1<<levelIndex(level)) == 0 {
		return false
	}
	now := time.Now().UnixNano()
	if c := ln.checked.Load(); now-c > int64(logLevelRefresh) && ln.checked.CompareAndSwap(c, now) {
		ln.askRefresh()
	}
	return true
}

func (ln *logLane) askRefresh() {
	ln.mu.Lock()
	ln.refresh = true
	start := !ln.running
	ln.running = true
	ln.mu.Unlock()
	if start {
		go ln.loop()
	}
}

func (ln *logLane) push(it logItem) {
	ln.mu.Lock()
	n := len(ln.q) - ln.head
	if n >= LogLaneItems || ln.bytes+it.size > LogLaneBytes {
		ln.dropped++
		ln.mu.Unlock()
		return
	}
	ln.q = append(ln.q, it)
	ln.bytes += it.size
	if n+1 >= LogLaneItems {
		ln.full.Store(true)
	}
	start := !ln.running
	ln.running = true
	ln.mu.Unlock()
	if start {
		go ln.loop()
	}
	if ln.sync {
		ln.waitIdle()
	}
}

// waitIdle waits until the goroutine of the lane ended (SyncHandler), for
// at most logFlushBound: a handler that logs through its own Logger, or
// another goroutine that keeps logging, does not hold the call forever.
func (ln *logLane) waitIdle() {
	deadline := time.Now().Add(logFlushBound)
	t := time.AfterFunc(logFlushBound, func() {
		ln.mu.Lock()
		ln.idle.Broadcast()
		ln.mu.Unlock()
	})
	defer t.Stop()
	ln.mu.Lock()
	for ln.running && time.Now().Before(deadline) {
		ln.idle.Wait()
	}
	ln.mu.Unlock()
}

// loop runs the handler until the queue is empty. A runtime.Goexit of the
// handler is counted and another goroutine goes on.
func (ln *logLane) loop() {
	returned := false
	defer func() {
		if !returned {
			ln.mu.Lock()
			ln.exits++
			ln.mu.Unlock()
			go ln.loop()
		}
	}()
	for {
		ln.mu.Lock()
		if ln.refresh {
			ln.refresh = false
			ln.mu.Unlock()
			ln.call(nil)
			continue
		}
		if ln.head == len(ln.q) {
			ln.running = false
			if ln.idle != nil {
				ln.idle.Broadcast()
			}
			ln.mu.Unlock()
			returned = true
			return
		}
		it := ln.popLocked()
		ln.mu.Unlock()
		ln.call(&it)
	}
}

// popLocked takes the first queued record. The array is reused when the
// queue is empty, and compacted when more than half of it is taken. mu is
// held.
func (ln *logLane) popLocked() logItem {
	it := ln.q[ln.head]
	ln.q[ln.head] = logItem{}
	ln.head++
	switch {
	case ln.head == len(ln.q):
		ln.q, ln.head = ln.q[:0], 0
	case ln.head >= 64 && 2*ln.head >= len(ln.q):
		ln.q, ln.head = ln.q[:copy(ln.q, ln.q[ln.head:])], 0
	}
	ln.full.Store(false)
	ln.bytes -= it.size
	return it
}

// call refreshes the snapshot (it nil) or hands it to the handler,
// recovering a panic.
func (ln *logLane) call(it *logItem) {
	defer func() {
		if recover() != nil {
			ln.mu.Lock()
			ln.panics++
			ln.mu.Unlock()
		}
	}()
	base := ln.inner
	if base == nil {
		base = slog.Default().Handler()
	}
	ctx := context.Background()
	if it == nil {
		v := uint32(logLevelsKnown)
		for i, lv := range logLevels {
			if base.Enabled(ctx, lv) {
				v |= 1 << i
			}
		}
		ln.levels.Store(v)
		return
	}
	h := it.lg.handler(base, ln.inner == nil)
	if !h.Enabled(ctx, it.rec.Level) {
		return
	}
	err := h.Handle(ctx, it.rec)
	ln.mu.Lock()
	ln.handled++
	if err != nil {
		ln.failures++
	}
	ln.mu.Unlock()
}

// handler returns the handler of l: base with the ops of l, derived in the
// lane and kept, but derived each time over slog.Default(), which can change.
func (l *Logger) handler(base slog.Handler, each bool) slog.Handler {
	if len(l.ops) == 0 {
		return base
	}
	if !each {
		if h := l.h.Load(); h != nil {
			return *h
		}
	}
	h := base
	for _, op := range l.ops {
		if op.group != "" {
			h = h.WithGroup(op.group)
		} else {
			h = h.WithAttrs(op.attrs)
		}
	}
	if !each {
		l.h.Store(&h)
	}
	return h
}

// SyncHandler marks a handler of the tests of the library that read what
// was logged right after the log call: a log call of its Logger waits until
// the lane handed the record to the handler. The handler still runs on the
// lane only. Applications cannot reach it: it is internal.
type SyncHandler struct{ slog.Handler }

// laneHandler is a Logger as a slog.Handler.
type laneHandler struct{ l *Logger }

func (h laneHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.l.Enabled(ctx, level)
}

func (h laneHandler) Handle(_ context.Context, r slog.Record) error {
	if h.l.off() || !h.l.lane.enabled(r.Level) {
		return nil
	}
	o := slog.NewRecord(r.Time, r.Level, ownString(r.Message), r.PC)
	attrs := make([]slog.Attr, 0, r.NumAttrs())
	r.Attrs(func(a slog.Attr) bool {
		attrs = append(attrs, ownAttr(a))
		return true
	})
	o.AddAttrs(attrs...)
	if h.l.lane.full.Load() {
		h.l.lane.fastDropped.Add(1)
		return nil
	}
	h.l.lane.push(logItem{lg: h.l, rec: o, size: int64(len(r.Message)) + attrsSize(attrs)})
	return nil
}

func (h laneHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 {
		return h
	}
	owned := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		owned[i] = ownAttr(a)
	}
	return laneHandler{h.l.derive(logOp{attrs: owned})}
}

func (h laneHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	return laneHandler{h.l.derive(logOp{group: name})}
}

// ownArgs turns the arguments of a log call into owned attributes, as
// slog.Logger does: a string followed by a value, an Attr, or a value
// without a key (!BADKEY).
func ownArgs(args []any) []slog.Attr {
	if len(args) == 0 {
		return nil
	}
	attrs := make([]slog.Attr, 0, len(args)/2+1)
	for len(args) > 0 {
		var a slog.Attr
		switch x := args[0].(type) {
		case string:
			if len(args) == 1 {
				a, args = slog.String("!BADKEY", x), nil
			} else {
				a, args = slog.Any(x, args[1]), args[2:]
			}
		case slog.Attr:
			a, args = x, args[1:]
		default:
			a, args = slog.Any("!BADKEY", x), args[1:]
		}
		attrs = append(attrs, ownAttr(a))
	}
	return attrs
}

// ownAttr returns a with a value the lane may retain. It calls no method of
// the value.
func ownAttr(a slog.Attr) slog.Attr {
	return slog.Attr{Key: a.Key, Value: ownValue(a.Value)}
}

func ownValue(v slog.Value) slog.Value {
	switch v.Kind() {
	case slog.KindString:
		if s := v.String(); len(s) > LogMaxString {
			return slog.StringValue(ownString(s))
		}
		return v
	case slog.KindGroup:
		g := v.Group()
		owned := make([]slog.Attr, len(g))
		for i, a := range g {
			owned[i] = ownAttr(a)
		}
		return slog.GroupValue(owned...)
	case slog.KindAny:
		return ownAny(v.Any())
	default: // scalars, times and durations are values; a LogValuer is resolved in the lane
		return v
	}
}

// redactors are the checks of Redact; redactMu serialises Redact.
var (
	redactors atomic.Pointer[[]func(any) bool]
	redactMu  sync.Mutex
)

// Redact marks the values for which f returns true as never retained by a
// Logger: their attributes get the value Redacted. It is for the packages
// whose types hold credentials (identity tokens) and that this package
// cannot import; they call it from init.
func Redact(f func(any) bool) {
	redactMu.Lock()
	defer redactMu.Unlock()
	var fs []func(any) bool
	if old := redactors.Load(); old != nil {
		fs = slices.Clone(*old)
	}
	fs = append(fs, f)
	redactors.Store(&fs)
}

// ownString cuts s to LogMaxString.
func ownString(s string) string {
	if len(s) > LogMaxString {
		return s[:LogMaxString] + "…[cut]"
	}
	return s
}

// ownAny returns x as a value the lane may retain: redacted, a copy of a
// byte slice (also of a named byte type: ua.ByteString, net.IP,
// json.RawMessage) or string slice, or x itself. A Redact check sees the
// value itself, not what it holds: a struct that holds a secret is the
// caller's to leave out.
func ownAny(x any) slog.Value {
	switch t := x.(type) {
	case nil:
		return slog.AnyValue(nil)
	case context.Context, *x509.Certificate, x509.Certificate, *rsa.PrivateKey, *ecdsa.PrivateKey,
		ed25519.PrivateKey, *ecdh.PrivateKey, crypto.Signer, crypto.Decrypter,
		tls.Certificate, *tls.Certificate, []tls.Certificate, *tls.Config:
		return slog.StringValue(Redacted)
	case []byte:
		return ownBytes(t)
	case []string:
		return slog.AnyValue(slices.Clone(t))
	}
	if v := reflect.ValueOf(x); v.Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.Uint8 {
		if v.Len() > LogMaxBytes {
			return slog.GroupValue(slog.Int("bytes", v.Len()))
		}
		c := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		reflect.Copy(c, v)
		return slog.AnyValue(c.Interface())
	}
	if fs := redactors.Load(); fs != nil {
		for _, f := range *fs {
			if f(x) {
				return slog.StringValue(Redacted)
			}
		}
	}
	return slog.AnyValue(x)
}

// ownBytes is ownAny of a []byte.
func ownBytes(b []byte) slog.Value {
	if len(b) > LogMaxBytes {
		return slog.GroupValue(slog.Int("bytes", len(b)))
	}
	return slog.AnyValue(slices.Clone(b))
}

func attrsSize(attrs []slog.Attr) int64 {
	var n int64
	for _, a := range attrs {
		n += logAttrCost + int64(len(a.Key))
		switch a.Value.Kind() {
		case slog.KindString:
			n += int64(len(a.Value.String()))
		case slog.KindGroup:
			n += attrsSize(a.Value.Group())
		case slog.KindAny:
			switch x := a.Value.Any().(type) {
			case []byte:
				n += int64(len(x))
			case []string:
				for _, s := range x {
					n += int64(len(s))
				}
			default:
				if v := reflect.ValueOf(x); v.Kind() == reflect.Slice {
					n += int64(v.Len())
				}
			}
		default: // the fixed cost of a scalar, a time, a duration or a LogValuer
		}
	}
	return n
}
