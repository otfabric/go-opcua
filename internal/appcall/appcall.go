// SPDX-License-Identifier: MIT

// Package appcall runs codec code of the application (a BinaryEncoder of a
// registered type, DataTypeEncodings, the function of WithDynamicTypes) with
// a deadline, on a goroutine of its own: the encoders and decoders of the
// library run under the locks of their callers, which must not wait for
// the application without a bound (callback isolation §5: data providers).
// Other code of the application (the value functions of a server) runs the
// same way in a Pool of its own (CallIn).
package appcall

import (
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// defaultLimit is how long a call waits for the application.
const defaultLimit = time.Second

// limit is how long a call waits for the application, a time.Duration. A call
// that a test left behind may read it while the next test sets it.
var limit atomic.Int64

func init() { limit.Store(int64(defaultLimit)) }

// Limit is how long a call waits for the application.
func Limit() time.Duration { return time.Duration(limit.Load()) }

// SetLimit makes calls that begin from now on wait d for the application, for
// tests, until restore is called. Not for parallel tests.
func SetLimit(d time.Duration) (restore func()) {
	old := limit.Swap(int64(d))
	return func() { limit.Store(old) }
}

// maxRunning is the number of calls of the application that may run at a
// time, late ones included; a call beyond them fails at once.
const maxRunning = 64

var running = make(chan struct{}, maxRunning)

// Pool is a number of calls of the application that may run at a time, for
// code of the application other than codec code (a value function of a
// server), so that it does not take the slots of the codecs.
type Pool struct{ running chan struct{} }

// NewPool returns a Pool of n calls (at least one).
func NewPool(n int) *Pool { return &Pool{running: make(chan struct{}, max(n, 1))} }

// CallIn is Call with the slots of p.
func CallIn[T any](p *Pool, f func() (T, error)) (T, error) { return call(p.running, f) }

// The errors of a call that did not return in time, found no free slot,
// panicked or ended its goroutine (runtime.Goexit). Errors of the
// application are returned as they are.
var (
	ErrTimeout = errors.New("code of the application did not return in time")
	ErrBusy    = errors.New("too many calls of code of the application are running")
	ErrPanic   = errors.New("code of the application panicked")
	ErrExited  = errors.New("code of the application ended its goroutine")
)

// PanicError is the error of a call that panicked, with what it panicked
// with and the stack of its goroutine; it is ErrPanic (errors.Is).
type PanicError struct {
	Value any
	Stack []byte
}

func (e *PanicError) Error() string { return ErrPanic.Error() + ": " + fmt.Sprint(e.Value) }

// Is reports whether target is ErrPanic.
func (e *PanicError) Is(target error) bool { return target == ErrPanic }

var late atomic.Uint64

// Late is the number of calls that did not return within Limit.
func Late() uint64 { return late.Load() }

// Call runs f with the deadline Limit and returns what it returned.
func Call[T any](f func() (T, error)) (T, error) { return call(running, f) }

func call[T any](running chan struct{}, f func() (T, error)) (T, error) {
	var zero T
	select {
	case running <- struct{}{}:
	default:
		return zero, ErrBusy
	}
	type result struct {
		v   T
		err error
	}
	ch := make(chan result, 1)
	go func() {
		defer func() { <-running }()
		returned := false
		defer func() {
			switch r := recover(); {
			case r != nil:
				ch <- result{err: &PanicError{Value: r, Stack: debug.Stack()}}
			case !returned:
				ch <- result{err: ErrExited}
			}
		}()
		v, err := f()
		returned = true
		ch <- result{v, err}
	}()
	t := time.NewTimer(Limit())
	defer t.Stop()
	select {
	case r := <-ch:
		return r.v, r.err
	case <-t.C:
		late.Add(1)
		return zero, ErrTimeout
	}
}

const module = "github.com/otfabric/go-opcua"

// asApplication is set by AsApplication.
var asApplication atomic.Bool

// AsApplication makes every type and function count as the application's,
// for tests of the deadline, until restore is called. Not for parallel
// tests.
func AsApplication() (restore func()) {
	asApplication.Store(true)
	return func() { asApplication.Store(false) }
}

func inModule(path string) bool {
	return path == module || strings.HasPrefix(path, module+"/") || strings.HasPrefix(path, module+".")
}

// Library reports whether v is a value of a type of this module (its
// methods run library code), or a function of it. A function literal of the
// module counts as the library's even when it calls application code: the
// code that makes it isolates what it calls (uasc's JSONTypes, for
// example, runs on the goroutine of its own request with the request's
// context, under no lock). A generic type of the module counts as the
// library's whatever its type arguments; none with Encode or Decode takes
// an application type. Unnamed types, slices and maps count as the
// application's.
func Library(v any) bool {
	if v == nil {
		return true
	}
	if asApplication.Load() {
		return false
	}
	t := reflect.TypeOf(v)
	if t.Kind() == reflect.Func {
		fn := runtime.FuncForPC(reflect.ValueOf(v).Pointer())
		return fn != nil && inModule(fn.Name())
	}
	if lib, ok := types.Load(t); ok {
		return lib.(bool)
	}
	e := t
	for e.Kind() == reflect.Pointer {
		e = e.Elem()
	}
	lib := inModule(e.PkgPath())
	types.Store(t, lib)
	return lib
}

var types sync.Map // reflect.Type -> bool

// Decode is x.Decode(b), with the deadline if x is of the application. The
// application decodes a copy of b: the caller may reuse b once Decode
// returns, also when the call is late. A late call goes on writing into x,
// which the caller discards with the error.
func Decode(x interface{ Decode([]byte) (int, error) }, b []byte) (int, error) {
	if Library(x) {
		return x.Decode(b)
	}
	b = slices.Clone(b)
	return Call(func() (int, error) { return x.Decode(b) })
}

// Encode is x.Encode, with the deadline if x is of the application. A late
// call goes on reading the value of x: the application must not change a
// value it handed to the library while it is encoded.
func Encode(x interface{ Encode() ([]byte, error) }) ([]byte, error) {
	if Library(x) {
		return x.Encode()
	}
	return Call(x.Encode)
}
