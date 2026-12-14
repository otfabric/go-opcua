package pubsub

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/pubsub/security"
)

// tokenSource holds no token; touch is called, without the lock of the
// tracker, with each token it is asked about.
type tokenSource struct {
	security.KeySource
	touch func(token uint32)
}

func (s *tokenSource) KeysForToken(token uint32) (*security.Keys, error) {
	if s.touch != nil {
		s.touch(token)
	}
	return nil, nil
}

// fullTable is a tracker with a full table of single records, one token each,
// that took their first message at now.
func fullTable(t *testing.T, ks security.KeySource, now time.Time) (*nonceTracker, func(i int) nonceKey) {
	t.Helper()
	tr := newNonceTracker(nil)
	key := func(i int) nonceKey { return nonceKey{kind: nonceDataSet, single: true, token: uint32(i)} }
	tr.lastSweep = now
	for i := range maxSingleRecords {
		require.True(t, tr.accept(key(i), ks, 1, 0, now))
	}
	return tr, key
}

// The KeySource of the oldest record of a full table is asked without the lock
// of the tracker: it may take messages. A record that took one meanwhile
// counts; after a few such records the message is ignored, after one the next
// oldest record is dropped for it.
func TestNonceRoomOffLock(t *testing.T) {
	t.Parallel()
	now := time.Now()
	t.Run("always taken", func(t *testing.T) {
		ks := &tokenSource{KeySource: newFakeKeys(1)}
		tr, key := fullTable(t, ks, now)
		later := now.Add(time.Millisecond)
		ks.touch = func(token uint32) { require.True(t, tr.accept(key(int(token)), ks, 2, 0, later)) }
		require.False(t, tr.accept(key(maxSingleRecords), ks, 1, 0, later))
		require.Equal(t, maxSingleRecords, tr.len())
		for i := range nonceRoomTries {
			require.Equal(t, uint32(2), tr.records[key(i)].last, i)
		}
	})
	t.Run("taken once", func(t *testing.T) {
		ks := &tokenSource{KeySource: newFakeKeys(1)}
		tr, key := fullTable(t, ks, now)
		later := now.Add(time.Millisecond)
		once := true
		ks.touch = func(token uint32) {
			if once {
				once = false
				require.True(t, tr.accept(key(int(token)), ks, 2, 0, later))
			}
		}
		require.True(t, tr.accept(key(maxSingleRecords), ks, 1, 0, later))
		require.Equal(t, maxSingleRecords, tr.len())
		require.NotNil(t, tr.records[key(0)], "it took a message")
		require.Nil(t, tr.records[key(1)], "dropped")
	})
}

// The sweep asks the KeySources without the lock of the tracker; a record that
// took a message meanwhile stays, the others whose token is gone are dropped.
func TestNonceSweepOffLock(t *testing.T) {
	t.Parallel()
	now := time.Now()
	ks := &tokenSource{KeySource: newFakeKeys(1)}
	tr := newNonceTracker(func(string) security.KeySource { return ks })
	key := func(i int) nonceKey { return nonceKey{kind: nonceDataSet, sender: "s", token: uint32(i)} }
	tr.lastSweep = now
	require.True(t, tr.accept(key(1), ks, 1, 0, now))
	require.True(t, tr.accept(key(2), ks, 1, 0, now))
	later := now.Add(nonceTokenCheck)
	ks.touch = func(token uint32) {
		if token == 1 {
			require.True(t, tr.accept(key(1), ks, 2, 0, later))
		}
	}
	require.True(t, tr.accept(key(3), ks, 1, 0, later))
	require.NotNil(t, tr.records[key(1)], "it took a message")
	require.Nil(t, tr.records[key(2)], "its token is gone")
}

// heldSource holds every token; touch is called as by tokenSource.
type heldSource struct{ tokenSource }

func (s *heldSource) KeysForToken(token uint32) (*security.Keys, error) {
	_, _ = s.tokenSource.KeysForToken(token)
	return &security.Keys{}, nil
}

// While the oldest record of a full table is checked: a first message of the
// same sender is taken and the second one is checked against it; a record
// that leaves the table makes room although the oldest one counts; a
// KeySource that panics leaves the tracker usable.
func TestNonceRoomChangedMeanwhile(t *testing.T) {
	t.Parallel()
	now := time.Now()
	t.Run("same sender", func(t *testing.T) {
		ks := &heldSource{tokenSource{KeySource: newFakeKeys(1)}}
		tr, key := fullTable(t, ks, now)
		k := key(maxSingleRecords)
		ks.touch = func(uint32) {
			ks.touch = nil
			tr.mu.Lock()
			tr.removeLocked(key(maxSingleRecords - 1))
			tr.mu.Unlock()
			require.True(t, tr.accept(k, ks, 1, 0, now))
		}
		require.False(t, tr.accept(k, ks, 1, 0, now), "a copy of the message taken meanwhile")
		require.True(t, tr.accept(k, ks, 2, 0, now))
	})
	t.Run("room made", func(t *testing.T) {
		ks := &heldSource{tokenSource{KeySource: newFakeKeys(1)}}
		tr, key := fullTable(t, ks, now)
		ks.touch = func(uint32) {
			ks.touch = nil
			tr.mu.Lock()
			tr.removeLocked(key(maxSingleRecords - 1))
			tr.mu.Unlock()
		}
		require.True(t, tr.accept(key(maxSingleRecords), ks, 1, 0, now))
		require.NotNil(t, tr.records[key(0)], "it counts")
	})
	t.Run("panic", func(t *testing.T) {
		ks := &heldSource{tokenSource{KeySource: newFakeKeys(1)}}
		tr, key := fullTable(t, ks, now)
		ks.touch = func(uint32) { panic("bug") }
		require.Panics(t, func() { tr.accept(key(maxSingleRecords), ks, 1, 0, now) })
		require.Equal(t, maxSingleRecords, tr.len())
	})
}

// A table over its limit (mergedNonces) whose oldest record expired drops it
// and stays full: the message of a new sender is ignored.
func TestNonceMergedExpired(t *testing.T) {
	t.Parallel()
	now := time.Now()
	ks := newFakeKeys(1)
	key := func(i int) nonceKey { return nonceKey{kind: nonceDataSet, sender: fmt.Sprint(i), token: 1} }
	a, b := newNonceTracker(nil), newNonceTracker(nil)
	require.True(t, b.accept(key(-1), ks, 1, time.Minute, now))
	for i := range maxNonceRecords {
		require.True(t, a.accept(key(i), ks, 1, 0, now.Add(time.Second)))
	}
	m := mergedNonces(nil, []*nonceTracker{a, b})
	later := now.Add(2 * time.Minute)
	m.lastSweep = later
	require.False(t, m.accept(key(maxNonceRecords), ks, 1, 0, later))
	require.Equal(t, maxNonceRecords, m.len())
	require.Nil(t, m.records[key(-1)])
}
