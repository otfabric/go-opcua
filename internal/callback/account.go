// SPDX-License-Identifier: MIT

package callback

import (
	"sync"
	"time"
)

// Category is a kind of application code with a budget of its own: a
// blocked historian (Data) never takes the reservations of an access
// controller (Authorization).
type Category uint8

// The categories of the design (§4).
const (
	Authorization Category = iota
	Data
	Persistence
	Transport
	numCategories
)

var categoryNames = [numCategories]string{"authorization", "data", "persistence", "transport"}

// String names the category.
func (c Category) String() string {
	if c < numCategories {
		return categoryNames[c]
	}
	return "unknown"
}

// Budget bounds the executions of one category of an Account.
type Budget struct {
	// Workers is the number of executions of the category that may hold a
	// reservation at a time, those still running after their caller stopped
	// waiting (abandoned) included. It is also the most goroutines the
	// category ever runs.
	Workers int
	// PerResource is the number of reservations one resource (a historian,
	// a Method, a file backend) may hold in the category, so that one
	// provider cannot take the whole category. Zero means Workers.
	PerResource int
	// PerSession is the number of reservations one session may hold in the
	// category. Zero means no limit per session.
	PerSession int
	// Limit is the execution limit of one call of Executor.Do and of one
	// item of a Stage, a documented policy of the owner. Zero means no
	// limit beyond the caller's context.
	Limit time.Duration
}

// DefaultBudgets returns the development values of the design (§5.3). They
// are not production defaults: those come from workload and saturation
// benchmarks.
func DefaultBudgets() map[Category]Budget {
	return map[Category]Budget{
		Authorization: {Workers: 16, PerResource: 8, PerSession: 4, Limit: 5 * time.Second},
		Data:          {Workers: 64, PerResource: 16, PerSession: 8, Limit: 60 * time.Second},
		Persistence:   {Workers: 4, PerResource: 1, Limit: 30 * time.Second},
		Transport:     {Workers: 64, PerResource: 4, PerSession: 4, Limit: 30 * time.Second},
	}
}

// Stats are the counters of one category of an Account. The counters only
// grow; Reserved and Abandoned are the current values.
type Stats struct {
	Reserved  int // reservations held: executions admitted and not terminated
	Abandoned int // reserved executions whose caller no longer waits for them
	Admitted  uint64
	Rejected  uint64 // refused for lack of a reservation (ErrRejected)
	Completed uint64 // returned, with or without an error
	Skipped   uint64 // cancelled before they started: the application code never ran
	Panicked  uint64
	Exited    uint64 // ended their goroutine (runtime.Goexit)
	TimedOut  uint64 // the caller stopped waiting at the execution limit
	Cancelled uint64 // the caller stopped waiting because its context ended or the Executor closed
}

// Account is the long-lived accounting of an owner: the budgets and the
// reservations of every Executor created on it. It is never reset: an
// Executor closed with executions still running leaves their reservations
// here until they terminate.
type Account struct {
	mu      sync.Mutex
	budgets [numCategories]Budget
	cats    [numCategories]catState
	gens    uint64
	// parked are, per category, the Stages that were refused a reservation
	// and wait for one of the category to be released; each is kicked once,
	// at the next release.
	parked [numCategories][]kicker
}

// kicker is a Stage waiting for a reservation. An interface of library
// types, not a func value, so that the call is never application code.
type kicker interface{ kick() }

type catState struct {
	Stats
	byResource map[string]int
	bySession  map[string]int
}

// NewAccount returns an Account with the given budgets. A category without
// a budget, or with no Workers, admits nothing.
func NewAccount(budgets map[Category]Budget) *Account {
	a := &Account{}
	for c, b := range budgets {
		if c < numCategories {
			a.budgets[c] = b
		}
	}
	for c := range a.cats {
		a.cats[c].byResource = map[string]int{}
		a.cats[c].bySession = map[string]int{}
	}
	return a
}

// Stats returns the counters of category c.
func (a *Account) Stats(c Category) Stats {
	if c >= numCategories {
		return Stats{}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cats[c].Stats
}

// Budget returns the budget of category c.
func (a *Account) Budget(c Category) Budget {
	if c >= numCategories {
		return Budget{}
	}
	return a.budgets[c]
}

// reserve takes a reservation of category c for resource r and session s,
// or counts a refusal. On a refusal, park (when not nil) is registered to be
// called at the next release of the category, under the same lock, so that
// no release between the refusal and the registration is missed.
func (a *Account) reserve(c Category, r, s string, park kicker) bool {
	if c >= numCategories {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	b, st := a.budgets[c], &a.cats[c]
	perRes := b.PerResource
	if perRes <= 0 {
		perRes = b.Workers
	}
	if st.Reserved >= b.Workers || st.byResource[r] >= perRes || (b.PerSession > 0 && s != "" && st.bySession[s] >= b.PerSession) {
		st.Rejected++
		if park != nil {
			a.parked[c] = append(a.parked[c], park)
		}
		return false
	}
	st.Reserved++
	st.Admitted++
	st.byResource[r]++
	if s != "" {
		st.bySession[s]++
	}
	return true
}

// abandon counts a reserved execution whose caller stopped waiting.
func (a *Account) abandon(c Category, timedOut bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	st := &a.cats[c]
	st.Abandoned++
	if timedOut {
		st.TimedOut++
	} else {
		st.Cancelled++
	}
}

// release ends a reservation with its outcome and returns the Stages of the
// category to kick, to be called without locks.
func (a *Account) release(c Category, r, s string, abandoned bool, k Kind) []kicker {
	a.mu.Lock()
	defer a.mu.Unlock()
	st := &a.cats[c]
	st.Reserved--
	if abandoned {
		st.Abandoned--
	}
	if st.byResource[r]--; st.byResource[r] == 0 {
		delete(st.byResource, r)
	}
	if s != "" {
		if st.bySession[s]--; st.bySession[s] == 0 {
			delete(st.bySession, s)
		}
	}
	// TimedOut is counted by abandon; Rejected and Closed hold no
	// reservation.
	//exhaustive:ignore
	switch k {
	case Panicked:
		st.Panicked++
	case Exited:
		st.Exited++
	case Done:
		st.Completed++
	case Cancelled:
		st.Skipped++
	}
	kick := a.parked[c]
	a.parked[c] = nil
	return kick
}

// park registers k to be kicked once at the next release of category c.
func (a *Account) park(c Category, k kicker) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.parked[c] = append(a.parked[c], k)
}

// generation returns the next generation number.
func (a *Account) generation() uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.gens++
	return a.gens
}
