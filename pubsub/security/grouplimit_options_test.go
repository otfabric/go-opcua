// SPDX-License-Identifier: MIT

package security

import (
	"errors"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// TestWithMaxSecurityGroups: the limit of the SecurityGroups is an option;
// refusals are ErrSecurityGroupLimit and are counted.
func TestWithMaxSecurityGroups(t *testing.T) {
	ks := NewKeyService(WithMaxSecurityGroups(2))
	fillGroups(t, ks, 2)
	err := ks.AddSecurityGroup(limitGroup("c"))
	require.ErrorIs(t, err, ErrSecurityGroupLimit)
	require.ErrorIs(t, err, ua.StatusBadResourceUnavailable)
	require.Equal(t, uint64(1), ks.LimitRefusals())
	_, err = ks.UpdateConfiguration(nil, ConfigurationUpdate{AddGroups: []SecurityGroupConfig{limitGroup("c")}})
	require.ErrorIs(t, err, ErrSecurityGroupLimit)
	require.Equal(t, uint64(2), ks.LimitRefusals())

	for _, tt := range []struct {
		opt  Option
		want usage
	}{
		{nil, usage{DefaultMaxSecurityGroups, DefaultMaxKeyBytes}},
		{WithMaxSecurityGroups(0), usage{DefaultMaxSecurityGroups, DefaultMaxKeyBytes}},
		{WithMaxSecurityGroups(-1), usage{DefaultMaxSecurityGroups, DefaultMaxKeyBytes}},
		{WithMaxSecurityGroups(math.MaxInt), usage{math.MaxInt, DefaultMaxKeyBytes}},
		{WithMaxKeyBytes(0), usage{DefaultMaxSecurityGroups, DefaultMaxKeyBytes}},
		{WithMaxKeyBytes(math.MaxInt64), usage{DefaultMaxSecurityGroups, math.MaxInt64}},
	} {
		require.Equal(t, tt.want, NewKeyService(tt.opt).limit)
	}
}

// TestWithMaxKeyBytes: a SecurityGroup counts for the most keys it keeps,
// and for the future keys a smaller MaxFutureKeyCount left; a modification
// that makes more of them is refused as well.
func TestWithMaxKeyBytes(t *testing.T) {
	const key = 52 // PubSub-Aes128-CTR
	future := func(id string, n uint32) SecurityGroupConfig {
		cfg := limitGroup(id)
		cfg.MaxFutureKeyCount = n
		return cfg
	}
	ks := NewKeyService(WithMaxKeyBytes(10 * key))
	require.NoError(t, ks.AddSecurityGroup(future("a", 4))) // 5 keys
	require.NoError(t, ks.AddSecurityGroup(future("b", 4))) // 10 keys
	require.ErrorIs(t, ks.AddSecurityGroup(future("c", 0)), ErrSecurityGroupLimit)

	// a keeps its 4 future keys.
	_, err := ks.UpdateConfiguration(nil, ConfigurationUpdate{ModifyGroups: []SecurityGroupConfig{future("a", 2)}})
	require.NoError(t, err)
	require.NoError(t, ks.RemoveSecurityGroup("b"))
	require.NoError(t, ks.AddSecurityGroup(future("c", 4)))
	require.ErrorIs(t, ks.AddSecurityGroup(future("d", 0)), ErrSecurityGroupLimit)
	_, err = ks.UpdateConfiguration(nil, ConfigurationUpdate{ModifyGroups: []SecurityGroupConfig{future("c", 5)}})
	require.ErrorIs(t, err, ErrSecurityGroupLimit)
	g, _ := ks.SecurityGroup("c")
	require.Equal(t, uint32(4), g.MaxFutureKeyCount, "not modified")
	require.Equal(t, uint64(3), ks.LimitRefusals())

	// Above the limit, a change that makes no more is made.
	ks.limit.bytes = 5 * key
	_, err = ks.UpdateConfiguration(nil, ConfigurationUpdate{RemoveGroups: []string{"c"}, AddGroups: []SecurityGroupConfig{future("c", 4)}})
	require.NoError(t, err)
	ks.limit.groups = 1
	_, err = ks.UpdateConfiguration(nil, ConfigurationUpdate{ModifyGroups: []SecurityGroupConfig{future("c", 3)}})
	require.NoError(t, err)
}

// slowRandom is a random source that takes its time and fails while fail is
// set.
type slowRandom struct{ fail atomic.Bool }

func (r *slowRandom) Read(p []byte) (int, error) {
	if r.fail.Load() {
		return 0, errors.New("no randomness")
	}
	time.Sleep(time.Millisecond)
	clear(p)
	return len(p), nil
}

// TestAddSecurityGroupLimitConcurrent: the place of a SecurityGroup is held
// while its keys are generated, and given back when that fails.
func TestAddSecurityGroupLimitConcurrent(t *testing.T) {
	r := &slowRandom{}
	ks := NewKeyService(WithMaxSecurityGroups(3), WithRandom(r))
	var wg sync.WaitGroup
	var added, refused atomic.Int32
	for i := range 16 {
		wg.Go(func() {
			err := ks.AddSecurityGroup(limitGroup(fmt.Sprintf("g%d", i)))
			switch {
			case err == nil:
				added.Add(1)
			case errors.Is(err, ErrSecurityGroupLimit):
				refused.Add(1)
			default:
				t.Error(err)
			}
		})
	}
	wg.Wait()
	require.Equal(t, int32(3), added.Load())
	require.Equal(t, int32(13), refused.Load())
	require.Len(t, ks.SecurityGroups(), 3)

	ks = NewKeyService(WithMaxSecurityGroups(1), WithRandom(r))
	r.fail.Store(true)
	require.Equal(t, ua.StatusBadInternalError, StatusCode(ks.AddSecurityGroup(limitGroup("a"))))
	r.fail.Store(false)
	require.NoError(t, ks.AddSecurityGroup(limitGroup("a")))
	require.Equal(t, usage{}, ks.pending)
}
