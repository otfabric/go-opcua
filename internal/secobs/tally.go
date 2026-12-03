// SPDX-License-Identifier: MIT

package secobs

import "sync"

// Tally counts what happened by key, for a path that reports nothing but
// counters: the receive path of PubSub, say, whose drops are reported
// periodically from the counts. It holds at most a given number of keys;
// what happens for a key beyond them is counted apart.
type Tally[K comparable] struct {
	mu       sync.Mutex
	max      int
	counts   map[K]uint64
	overflow uint64
}

// NewTally returns a Tally of at most maxKeys keys (DefaultCapacity when
// maxKeys is not positive).
func NewTally[K comparable](maxKeys int) *Tally[K] {
	if maxKeys <= 0 {
		maxKeys = DefaultCapacity
	}
	return &Tally[K]{max: maxKeys}
}

// Add counts one for k. It allocates only for a key it has not counted since
// the last Take. A nil Tally counts nothing.
func (t *Tally[K]) Add(k K) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.counts[k]; !ok && len(t.counts) >= t.max {
		t.overflow++
		return
	}
	if t.counts == nil {
		t.counts = make(map[K]uint64)
	}
	t.counts[k]++
}

// Take returns the counts since the last Take, and how many were not
// counted by key because there were too many keys, and starts again from
// zero. It returns nil and 0 when nothing was counted.
func (t *Tally[K]) Take() (map[K]uint64, uint64) {
	if t == nil {
		return nil, 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	counts, overflow := t.counts, t.overflow
	t.counts, t.overflow = nil, 0
	return counts, overflow
}
