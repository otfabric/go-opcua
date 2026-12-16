// SPDX-License-Identifier: MIT

// Package keysrc tells the KeySources of the library from those of the
// application: the PubSub runtime calls the first on its workers and runs
// the others with a deadline, off them (callback isolation §4.1).
package keysrc

import (
	"reflect"
	"sync"
)

var native sync.Map // reflect.Type -> func(any) bool

// Register records the type of t as a KeySource of the library: native
// reports whether a value of it runs only library code (no clock, random
// source or policy of the application). Packages call it from init.
func Register[T any](isNative func(T) bool) {
	native.Store(reflect.TypeFor[T](), func(v any) bool { return isNative(v.(T)) })
}

// Native reports whether ks is a KeySource of the library that runs only
// library code. An application type, also one that embeds a KeySource of
// the library, is not.
func Native(ks any) bool {
	if ks == nil {
		return true
	}
	f, ok := native.Load(reflect.TypeOf(ks))
	return ok && f.(func(any) bool)(ks)
}
