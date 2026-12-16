// SPDX-License-Identifier: MIT

// Package appcall runs codec code of the application (a BinaryEncoder of a
// registered type, DataTypeEncodings, the function of WithDynamicTypes) with
// a deadline, on a goroutine of its own: the encoders and decoders of the
// library run under the locks of their callers, which must not wait for
// the application without a bound (callback isolation §5: data providers).
package appcall

import (
	"errors"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Limit is how long a call waits for the application.
var Limit = time.Second

// maxRunning is the number of calls of the application that may run at a
// time, late ones included; a call beyond them fails at once.
const maxRunning = 64

var running = make(chan struct{}, maxRunning)

// The errors of a call that did not return in time, found no free slot,
// panicked or ended its goroutine (runtime.Goexit). Errors of the
// application are returned as they are.
var (
	ErrTimeout = errors.New("codec code of the application did not return in time")
	ErrBusy    = errors.New("too many calls of codec code of the application are running")
	ErrPanic   = errors.New("codec code of the application panicked")
	ErrExited  = errors.New("codec code of the application ended its goroutine")
)

var late atomic.Uint64

// Late is the number of calls that did not return within Limit.
func Late() uint64 { return late.Load() }

// Call runs f with the deadline Limit and returns what it returned.
func Call[T any](f func() (T, error)) (T, error) {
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
				ch <- result{err: ErrPanic}
			case !returned:
				ch <- result{err: ErrExited}
			}
		}()
		v, err := f()
		returned = true
		ch <- result{v, err}
	}()
	t := time.NewTimer(Limit)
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
// methods run library code), or a function of it.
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

// Encode is x.Encode, with the deadline if x is of the application.
func Encode(x interface{ Encode() ([]byte, error) }) ([]byte, error) {
	if Library(x) {
		return x.Encode()
	}
	return Call(x.Encode)
}
