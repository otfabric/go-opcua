// SPDX-License-Identifier: MIT

package fxserver

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx/fxstore"
)

// The persistent storage of the records of a log: "Although this
// specification does not define how data is stored, a requirement to persist
// LogRecords (i.e. LogRecords will be retained following a restart) is
// defined in a ConformanceUnit" (OPC 10000-26 §5.1), LogObject Persistent
// Storage: "Support persisting LogRecords through a power outage".
//
// Keys, below the namespace "aclog" or "cmlog" of the Store:
//
//	r/<log>/<seq>  a record
//
// <log> is a hash of the URI-qualified NodeId of the AutomationComponent or
// ConnectionManager, <seq> the sequence number of the record, 16 hex digits,
// which orders the records of one Time. LogRecords have no identifier (§5.5 Table 8): their Time and
// their order are what a restart keeps. A record of a log the server no
// longer has stays in the Store.

// logSchema is the schema of the records.
const logSchema = 1

// The bounds of the wait between the attempts of a write that failed.
const (
	logRetryMin = 100 * time.Millisecond
	logRetryMax = 30 * time.Second
)

// storedLogRecord is the value of a record: the NodeIds of Record are in the
// namespaces Namespaces, the NamespaceArray it was written with.
type storedLogRecord struct {
	Namespaces []string
	Record     *ua.LogRecord
}

// LogStoreStatus is the state of the Store of a log (LogOptions.Store), which
// the logs of the same LogOptions share.
type LogStoreStatus struct {
	// Pending is the number of records to write or to delete.
	Pending int
	// Failures counts the writes of the Store that failed.
	Failures uint64
	// Lost counts the records that are not in the Store and never will be:
	// those that do not encode, and those the limits of the Store refuse.
	Lost uint64
	// Err is the error of the last write, nil when it succeeded.
	Err error
}

// errLogClosed is the error of a Flush that can never end.
var errLogClosed = fmt.Errorf("%w: closed", ErrLog)

// logStore writes the records of the logs of one LogOptions to their Store.
// A record is put and dropped without waiting for the Store; one goroutine
// writes what is pending. pending is bounded by the capacity of the logs: a
// record that is dropped before it was written is never written.
type logStore struct {
	d          *fxstore.Domain
	timeout    time.Duration
	retry      time.Duration // the first wait after a failure
	namespaces func() []string
	onError    func(error)
	log        *callback.Logger
	// obs calls onError off the writer, from start to close (§4.3).
	obs *callback.Lane[error]

	mu sync.Mutex
	// pending are the records to write, nil to delete, by key.
	pending map[string]*ua.LogRecord
	// have are the keys the Store has, or may have.
	have map[string]bool
	// single: a batch was over the limits of the Store, the pending changes
	// are written one by one to find which.
	single bool
	// taken is the number of changes the write in progress took.
	taken int
	// puts counts the changes, written is the count up to which they are in
	// the Store.
	puts, written uint64
	status        LogStoreStatus
	closed        bool
	// changed is closed, and replaced, after each write.
	changed chan struct{}

	wake, stop, done chan struct{}
}

// logWrite is a write of the Store: the records to write, nil to delete, by
// key.
type logWrite struct {
	recs map[string]*ua.LogRecord
	// fresh are the keys the Store cannot have from an earlier write.
	fresh map[string]bool
	// upTo is the count of changes that are in the Store once it committed.
	upTo uint64
}

// openLogStore opens the Store of o, nil without one. other is a Store it
// must not be.
func openLogStore(o *LogOptions, namespace string, srv *server.Server, log *callback.Logger, other fxstore.Store) (*logStore, error) {
	if o.Store == nil {
		return nil, nil
	}
	if reflect.TypeOf(o.Store).Comparable() && o.Store == other {
		return nil, fmt.Errorf("%w: the Store is also that of the connections", ErrLog)
	}
	s := &logStore{timeout: o.StoreTimeout, retry: logRetryMin, namespaces: func() []string { return namespaceArray(srv) }, onError: o.OnStoreError, log: log,
		pending: map[string]*ua.LogRecord{}, have: map[string]bool{}, changed: make(chan struct{}),
		wake: make(chan struct{}, 1), stop: make(chan struct{}), done: make(chan struct{})}
	if s.timeout <= 0 {
		s.timeout = defaultStoreTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()
	d, err := fxstore.OpenDomain(ctx, o.Store, fxstore.DomainOptions{Namespace: namespace, Owner: srv.ApplicationURI(), Schema: logSchema})
	if err != nil {
		return nil, fmt.Errorf("%w: the Store: %w", ErrLog, err)
	}
	s.d = d
	return s, nil
}

// namespaceArray returns the NamespaceArray of srv.
func namespaceArray(srv *server.Server) []string {
	return srv.NamespaceURIs()
}

// storeKey is the key of the record seq of l.
func (l *Log) storeKey(seq uint64) string { return fmt.Sprintf("%s%016x", l.pfx, seq) }

// attach gives l, the log of the Object node, the Store s and restores its
// records: those younger than the MaxStorageDuration ("In the case of
// persistent storage, on startup a number of LogRecords may be deleted,
// depending on the duration of the downtime", OPC 10000-26 §5.2), and the
// newest MaxRecords of them. The MinimumSeverity is not applied: it "is only
// checked when a LogRecord is being generated" (§5.2). Records with the same
// Time keep the order they were added in.
func (s *logStore) attach(l *Log, node *ua.NodeID) {
	if s == nil {
		return
	}
	for _, err := range s.restore(l, node) {
		// On the goroutine of the application that sets the log up.
		s.log.Warn("uafx: a stored LogRecord cannot be restored", "error", err)
		if s.onError != nil {
			s.onError(err)
		}
	}
}

// restore is attach; it returns the errors of the records it cannot restore.
func (s *logStore) restore(l *Log, node *ua.NodeID) (bad []error) {
	cur := s.namespaces()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.st, l.pfx = s, "r/"+hashKey(qualified(node, cur))+"/"
	for k, v := range s.d.State() {
		hex, ok := strings.CutPrefix(k, l.pfx)
		if !ok {
			continue
		}
		s.have[k] = true
		seq, err := strconv.ParseUint(hex, 16, 63)
		var r *ua.LogRecord
		if err == nil {
			r, err = decodeLogRecord(v, cur)
		}
		if err != nil || l.storeKey(seq) != k {
			// Not a record, and never one again: it is deleted.
			bad = append(bad, fmt.Errorf("%w: the stored record %q: %w", ErrLog, k, errors.Join(err, errRecord)))
			s.drop(k)
			continue
		}
		l.recs = append(l.recs, logEntry{key: logKey{r.Time, seq}, rec: *r})
		l.seq = max(l.seq, seq)
	}
	slices.SortFunc(l.recs, func(a, b logEntry) int { return a.key.compare(b.key) })
	l.expireLocked()
	for len(l.recs) > l.max {
		l.dropLocked()
	}
	return bad
}

// put keeps r, which is not changed any more, under key.
func (s *logStore) put(key string, r *ua.LogRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.changeLocked(key, r)
}

// drop deletes the record under key.
func (s *logStore) drop(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.changeLocked(key, nil)
}

func (s *logStore) changeLocked(key string, r *ua.LogRecord) {
	if s.closed {
		return
	}
	if r == nil && !s.have[key] {
		// Its put has woken the writer.
		delete(s.pending, key)
		return
	}
	s.puts++
	s.pending[key] = r
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// start starts the goroutine that writes the Store.
func (s *logStore) start() {
	if s == nil {
		return
	}
	if s.onError != nil {
		report := func(r any) { s.log.Error("fxserver: recovered from a panic of OnStoreError", "panic", r) }
		s.obs = callback.NewLane(logObserverQueue, 0, callback.Logged(report, s.onError))
	}
	go s.run()
}

// logObserverQueue is the number of OnStoreError calls a log holds.
const logObserverQueue = 64

// close writes what is pending, unless a write fails, and ends the goroutine
// of start.
func (s *logStore) close() {
	if s == nil {
		return
	}
	close(s.stop)
	<-s.done
	_ = s.obs.Close(context.Background()) // at most callback.DefaultShutdownBound
}

func (s *logStore) run() {
	defer close(s.done)
	defer s.end()
	wait := s.retry
	var retry <-chan time.Time
	for {
		select {
		case <-s.stop:
			for more := true; more; {
				more = s.unwritten() && s.write()
			}
			return
		case <-s.wake:
			if retry != nil {
				continue // the store is failing: not before its turn
			}
		case <-retry:
		}
		retry = nil
		for s.unwritten() {
			if !s.write() {
				retry, wait = time.After(wait), min(2*wait, logRetryMax)
				break
			}
			wait = s.retry
		}
	}
}

// end refuses later changes and wakes the Flushes.
func (s *logStore) end() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	s.wakeLocked()
}

func (s *logStore) wakeLocked() {
	close(s.changed)
	s.changed = make(chan struct{})
}

func (s *logStore) unwritten() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.written != s.puts || len(s.pending) > 0
}

// write makes one write of what is pending, after settling an earlier one
// whose outcome is unknown. It reports whether the next one can follow: it
// committed, or was over the limits of the Store and the next one is another.
func (s *logStore) write() bool {
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()
	// Before mu is taken: the server has its own lock.
	ns := s.namespaces()
	w := s.take()
	b := fxstore.Batch{Puts: map[string][]byte{}}
	for _, k := range slices.Sorted(maps.Keys(w.recs)) {
		if w.recs[k] == nil {
			b.Deletes = append(b.Deletes, k)
			continue
		}
		v, err := encodeLogRecord(w.recs[k], ns)
		if err != nil {
			delete(w.recs, k)
			s.lose(fmt.Errorf("%w: a LogRecord does not encode: %w", ErrLog, err))
			continue
		}
		b.Puts[k] = v
	}
	if b.Empty() {
		s.wrote(w)
		return true
	}
	if s.d.Status().Fenced {
		if _, err := s.d.Settle(ctx); err != nil {
			return s.failed(w, fxstore.NotCommitted, err, false)
		}
	}
	o, err := s.d.Apply(ctx, b)
	if o == fxstore.Committed {
		s.wrote(w)
		return true
	}
	return s.failed(w, o, err, o == fxstore.NotCommitted && errors.Is(err, fxstore.ErrLimit))
}

// take takes the changes of the next write.
func (s *logStore) take() logWrite {
	s.mu.Lock()
	defer s.mu.Unlock()
	w := logWrite{recs: s.pending, fresh: map[string]bool{}, upTo: s.puts}
	s.pending = map[string]*ua.LogRecord{}
	if s.single && len(w.recs) > 0 {
		// The deletes first, which make room, then one record.
		all := w.recs
		w.recs = map[string]*ua.LogRecord{}
		for k, r := range all {
			if r == nil {
				w.recs[k] = nil
			}
		}
		if len(w.recs) == 0 {
			k := slices.Min(slices.Collect(maps.Keys(all)))
			w.recs[k] = all[k]
		}
		maps.DeleteFunc(all, func(k string, _ *ua.LogRecord) bool { _, ok := w.recs[k]; return ok })
		s.pending = all
		if len(all) > 0 {
			w.upTo = s.written
		}
	}
	for k := range w.recs {
		w.fresh[k] = !s.have[k]
		// Until the outcome is known the Store may have it.
		s.have[k] = true
	}
	s.taken = len(w.recs)
	return w
}

// wrote ends a write that committed.
func (s *logStore) wrote(w logWrite) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, r := range w.recs {
		if r == nil {
			delete(s.have, k)
		}
	}
	s.written, s.taken = w.upTo, 0
	s.single = s.single && len(s.pending) > 0
	s.status.Err = nil
	s.wakeLocked()
}

// failed ends a write that did not commit: its changes are pending again. A
// write over the limits of the Store is split, and the record that is over
// them on its own is lost.
func (s *logStore) failed(w logWrite, o fxstore.Outcome, err error, limit bool) (next bool) {
	err = fmt.Errorf("%w: the Store: %w", ErrLog, err)
	s.mu.Lock()
	s.status.Failures++
	s.status.Err = err
	lost := false
	for k, r := range w.recs {
		if w.fresh[k] && o == fxstore.NotCommitted {
			delete(s.have, k)
		}
		if _, ok := s.pending[k]; ok {
			// Dropped meanwhile, when the Store could have it.
			if !s.have[k] {
				delete(s.pending, k)
			}
			continue
		}
		if lost = limit && r != nil && len(w.recs) == 1; !lost {
			s.pending[k] = r
		}
	}
	if lost {
		s.status.Lost++
	}
	next = limit && (lost || !s.single)
	s.single, s.taken = limit, 0
	s.wakeLocked()
	s.mu.Unlock()
	s.fail("uafx: the LogRecords were not written to their Store", err)
	return next
}

// lose counts a record that is never in the Store.
func (s *logStore) lose(err error) {
	s.mu.Lock()
	s.status.Lost++
	s.mu.Unlock()
	s.fail("uafx: a LogRecord is not in its Store", err)
}

// fail reports err: OnStoreError is called on its lane. The caller holds
// no lock.
func (s *logStore) fail(msg string, err error) {
	s.log.Warn(msg, "error", err)
	s.obs.Push(err, 0)
}

// StoreStatus returns the state of the Store of the log, the zero
// LogStoreStatus without LogOptions.Store.
func (l *Log) StoreStatus() LogStoreStatus {
	s := l.st
	if s == nil {
		return LogStoreStatus{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.status
	st.Pending = len(s.pending) + s.taken
	return st
}

// Flush waits until the records added before it are in the Store, and those
// deleted before it are not: the records it lost (LogStoreStatus.Lost)
// excepted. It returns the error of ctx when ctx ends before, and an ErrLog
// after Close when records are left. Without LogOptions.Store it returns nil
// at once.
func (l *Log) Flush(ctx context.Context) error {
	s := l.st
	if s == nil {
		return nil
	}
	s.mu.Lock()
	want := s.puts
	for {
		done, closed, changed := s.written >= want, s.closed, s.changed
		s.mu.Unlock()
		switch {
		case done:
			return nil
		case closed:
			return errLogClosed
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		}
		s.mu.Lock()
	}
}

// --- the records --------------------------------------------------------------

func encodeLogRecord(r *ua.LogRecord, namespaces []string) ([]byte, error) {
	b, err := ua.Encode(&storedLogRecord{Namespaces: namespaces, Record: r})
	if err != nil {
		return nil, err
	}
	return appendPart([]byte{recordFormat}, b), nil
}

// decodeLogRecord decodes a record and maps its NodeIds to the NamespaceArray
// cur. An EventType or SourceNode in a namespace cur does not have is null,
// and an element of the AdditionalData with such a NodeId is left out: the
// rest of the record is still true.
func decodeLogRecord(v []byte, cur []string) (*ua.LogRecord, error) {
	if len(v) < 1 || v[0] != recordFormat {
		return nil, fmt.Errorf("%w: format", errRecord)
	}
	b, rest, err := readPart(v[1:])
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("%w: trailing data", errRecord)
	}
	s := new(storedLogRecord)
	if err := decodeExact(b, s); err != nil {
		return nil, err
	}
	r := s.Record
	m := newRemapper(s.Namespaces, cur)
	for _, n := range []**ua.NodeID{&r.EventType, &r.SourceNode} {
		if m.remap(n) != nil {
			*n = nil
		}
	}
	r.AdditionalData = slices.DeleteFunc(r.AdditionalData, func(d *ua.NameValuePair) bool { return m.remap(d) != nil })
	r.Time = r.Time.UTC()
	return r, nil
}
