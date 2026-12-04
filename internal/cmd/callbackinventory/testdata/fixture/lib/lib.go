// SPDX-License-Identifier: MIT

// Package lib is a synthetic library for the analyzer fixtures of
// callbackinventory (TestAnalyzerFixtures). Each call of application code
// carries a comment with what the analysis must report at that line:
//
//	// site: V... locks=L,...	a site with exactly these violations and locks
//	// site: clean			a site without violations or locks
//	// nosite			no site (a documented blind spot)
//
// A site without such a comment fails the test, as does a comment
// without a site.
package lib

import (
	"fmt"
	"sync"
)

// Handler is implemented by the application.
type Handler interface{ Handle() }

// Server is the library's state.
type Server struct {
	mu, other sync.Mutex
	rw        sync.RWMutex
	h         Handler
	fn        func()
	inner     func()
	n         int
}

// SetHandler stores application code.
func (s *Server) SetHandler(h Handler) { s.h = h }

// SetFunc stores an application function value.
func (s *Server) SetFunc(f func()) { s.fn = f }

// Direct is the negative baseline: no lock, no worker.
func (s *Server) Direct() {
	s.h.Handle() // site: clean
}

// OuterLock: the lock is taken by the caller of the function that calls
// the application.
func (s *Server) OuterLock() {
	s.mu.Lock()
	s.outerCallee()
	s.mu.Unlock()
}

func (s *Server) outerCallee() {
	s.h.Handle() // site: R1 R2 locks=lib.Server.mu
}

// DeferredHeld: a deferred unlock holds the lock to the end of the function.
func (s *Server) DeferredHeld() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.h.Handle() // site: R1 R2 locks=lib.Server.mu
}

// DeferredReleased: the lock and its deferred unlock are in a callee that
// has returned.
func (s *Server) DeferredReleased() {
	s.count()
	s.h.Handle() // site: clean
}

func (s *Server) count() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n++
}

// lockMu returns holding s.mu, and the function that releases it.
func (s *Server) lockMu() func() {
	s.mu.Lock()
	return func() { s.mu.Unlock() }
}

// UnlockFuncHeld: the returned unlock function runs after the callback.
func (s *Server) UnlockFuncHeld() {
	unlock := s.lockMu()
	s.h.Handle() // site: R1 R2 locks=lib.Server.mu
	unlock()
}

// UnlockFuncReleased: the returned unlock function runs first.
func (s *Server) UnlockFuncReleased() {
	unlock := s.lockMu()
	unlock()
	s.h.Handle() // site: clean
}

// UnlockFuncDeferred: defer s.lockMu()() holds the lock to the end.
func (s *Server) UnlockFuncDeferred() {
	defer s.lockMu()()
	s.h.Handle() // site: R1 R2 locks=lib.Server.mu
}

type step interface{ do() }

type handlerStep struct{ s *Server }

func (h handlerStep) do() {
	h.s.h.Handle() // site: R1 R2 locks=lib.Server.rw
}

// Dispatch: the application is reached through an interface method call
// of library code, made under a read lock.
func (s *Server) Dispatch() {
	var st step = handlerStep{s}
	s.rw.RLock()
	st.do()
	s.rw.RUnlock()
}

// FuncValueHeld: an application function value called under a lock.
func (s *Server) FuncValueHeld() {
	s.mu.Lock()
	s.fn() // site: R1 R2 locks=lib.Server.mu
	s.mu.Unlock()
}

// SetInner stores a library closure that calls the application.
func (s *Server) SetInner() {
	s.inner = func() {
		s.h.Handle() // site: R1? locks=lib.Server.other
	}
}

// LibraryValue: a library function value called under a lock reaches the
// application; the path is resolved field-based, so it is R1?, not R1.
func (s *Server) LibraryValue() {
	s.other.Lock()
	s.inner()
	s.other.Unlock()
}

// Value is formatted by the library.
type Value interface{ String() string }

// Format: String, Error and Format methods, and fmt, are not followed
// (blind spot; reviewed by hand, design document §2.1).
func (s *Server) Format(v Value, e error) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return v.String() + e.Error() + fmt.Sprint(v) // nosite
}

// Spawn: a goroutine started under a lock does not hold it.
func (s *Server) Spawn() {
	s.mu.Lock()
	go s.background()
	s.mu.Unlock()
}

func (s *Server) background() {
	s.h.Handle() // site: clean
}

// Start runs the essential worker loop (the test classifies it).
func (s *Server) Start() { go s.loop() }

func (s *Server) loop() {
	s.h.Handle() // site: R2
}

// Nested: an inner lock released before the callback, the outer still held.
func (s *Server) Nested() {
	s.mu.Lock()
	s.other.Lock()
	s.n++
	s.other.Unlock()
	s.h.Handle() // site: R1 R2 locks=lib.Server.mu
	s.mu.Unlock()
}

// NestedBoth: both held.
func (s *Server) NestedBoth() {
	s.mu.Lock()
	s.other.Lock()
	s.fn() // site: R1 R2 locks=lib.Server.mu,lib.Server.other
	s.other.Unlock()
	s.mu.Unlock()
}

// Sequential: scopes closed before the callback.
func (s *Server) Sequential() {
	s.mu.Lock()
	s.mu.Unlock()
	s.other.Lock()
	s.other.Unlock()
	s.fn() // site: clean
}

// Try: TryLock holds the lock on its true edge only.
func (s *Server) Try() {
	if s.mu.TryLock() {
		s.h.Handle() // site: R1 R2 locks=lib.Server.mu
		s.mu.Unlock()
		return
	}
	s.fn() // site: clean
}

// Outside releases the caller's lock while f runs and takes it again.
func (s *Server) outside(f func()) {
	s.mu.Unlock()
	defer s.mu.Lock()
	f()
}

// Released: application code inside outside runs without the lock.
func (s *Server) Released() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.outside(func() {
		s.h.Handle() // site: clean
	})
}
