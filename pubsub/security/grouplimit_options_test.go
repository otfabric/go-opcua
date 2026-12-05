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
	// With the bytes of the SecurityGroupIds, one each.
	ks := NewKeyService(WithMaxKeyBytes(10*key + 2))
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
	ks.limit.bytes = 5*key + 1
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

// TestWithMaxKeyBytesConfiguration: the configuration of a SecurityGroup, its
// names, RolePermissions and GroupProperties, counts against the budget, so
// that large ones do not get past it.
func TestWithMaxKeyBytesConfiguration(t *testing.T) {
	const budget = 64 << 10
	ks := NewKeyService(WithMaxKeyBytes(budget))
	perms := make([]*ua.RolePermissionType, 0, budget/4)
	for i := range budget / 4 {
		perms = append(perms, &ua.RolePermissionType{RoleID: ua.NewNumericNodeID(1, uint32(i+1)), Permissions: ua.PermissionTypeCall})
	}
	big := limitGroup("perms")
	big.RolePermissions = perms
	require.ErrorIs(t, ks.AddSecurityGroup(big), ErrSecurityGroupLimit)
	props := limitGroup("props")
	props.GroupProperties = []*ua.KeyValuePair{{Key: &ua.QualifiedName{Name: "k"}, Value: ua.MustVariant(string(make([]byte, budget)))}}
	require.ErrorIs(t, ks.AddSecurityGroup(props), ErrSecurityGroupLimit)
	folder := limitGroup("folder")
	folder.SecurityGroupFolder = []string{string(make([]byte, budget/2)), "x" + string(make([]byte, budget/2))}
	require.ErrorIs(t, ks.AddSecurityGroup(folder), ErrSecurityGroupLimit)
	_, err := ks.UpdateConfiguration(nil, ConfigurationUpdate{AddGroups: []SecurityGroupConfig{big}})
	require.ErrorIs(t, err, ErrSecurityGroupLimit)

	small := limitGroup("small")
	require.NoError(t, ks.AddSecurityGroup(small))
	small.RolePermissions = perms
	_, err = ks.UpdateConfiguration(nil, ConfigurationUpdate{ModifyGroups: []SecurityGroupConfig{small}})
	require.ErrorIs(t, err, ErrSecurityGroupLimit, "a modification counts its configuration")
	small.RolePermissions = perms[:100]
	_, err = ks.UpdateConfiguration(nil, ConfigurationUpdate{ModifyGroups: []SecurityGroupConfig{small}})
	require.NoError(t, err)
	require.Equal(t, uint64(5), ks.LimitRefusals())
}

// TestWithMaxKeyBytesKeyCounts: the key counts of a SecurityGroup stay
// bounded before keys are generated (Bad_InvalidArgument above 65534 past
// and future keys), and one SecurityGroup with the most keys fits the
// default budget: the budget does not refuse what that bound allows alone.
func TestWithMaxKeyBytesKeyCounts(t *testing.T) {
	ks := NewKeyService(WithRandom(zeroRandom{}))
	over := limitGroup("over")
	over.MaxFutureKeyCount, over.MaxPastKeyCount = maxGroupKeys-1, 1
	require.Equal(t, ua.StatusBadInvalidArgument, StatusCode(ks.AddSecurityGroup(over)))
	require.Zero(t, ks.LimitRefusals())
	most := limitGroup("most")
	most.SecurityPolicyURI = PolicyURIAes256CTR
	most.MaxFutureKeyCount = maxGroupKeys - 1
	require.NoError(t, ks.AddSecurityGroup(most))
	g, _ := ks.SecurityGroup("most")
	require.Equal(t, uint32(maxGroupKeys-1), g.MaxFutureKeyCount)
}

// zeroRandom is a random source of zeros.
type zeroRandom struct{}

func (zeroRandom) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// TestWithMaxPushTargets: the limits of the push targets and their folders
// are options of the KeyService; refusals are ErrPushTargetLimit and are
// counted; concurrent additions take no more places than there are.
func TestWithMaxPushTargets(t *testing.T) {
	ks := NewKeyService(WithMaxPushTargets(3), WithMaxPushTargetFolders(2))
	require.Equal(t, Limits{SecurityGroups: DefaultMaxSecurityGroups, KeyBytes: DefaultMaxKeyBytes,
		SecurityGroupFolders: DefaultMaxSecurityGroupFolders, PushTargets: 3, PushTargetFolders: 2}, ks.Limits())
	p := limitPusher(t, ks)
	var wg sync.WaitGroup
	var added, refused atomic.Int32
	for i := range 16 {
		wg.Go(func() {
			err := p.AddPushTarget(pushTestTarget(fmt.Sprintf("urn:c%d", i)))
			switch {
			case err == nil:
				added.Add(1)
			case errors.Is(err, ErrPushTargetLimit):
				refused.Add(1)
			default:
				t.Error(err)
			}
		})
	}
	wg.Wait()
	require.Equal(t, int32(3), added.Load())
	require.Equal(t, int32(13), refused.Load())
	require.Equal(t, uint64(13), ks.LimitRefusals())

	require.NoError(t, p.AddFolder("a", "b"))
	require.ErrorIs(t, p.AddFolder("c"), ErrPushTargetLimit)
	require.Equal(t, uint64(14), ks.LimitRefusals())
	for _, tt := range []struct {
		opt  Option
		want Limits
	}{
		{WithMaxSecurityGroupFolders(0), Limits{DefaultMaxSecurityGroups, DefaultMaxKeyBytes, DefaultMaxSecurityGroupFolders, DefaultMaxPushTargets, DefaultMaxPushTargetFolders}},
		{WithMaxSecurityGroupFolders(math.MaxInt), Limits{DefaultMaxSecurityGroups, DefaultMaxKeyBytes, math.MaxInt, DefaultMaxPushTargets, DefaultMaxPushTargetFolders}},
		{WithMaxPushTargets(-1), Limits{DefaultMaxSecurityGroups, DefaultMaxKeyBytes, DefaultMaxSecurityGroupFolders, DefaultMaxPushTargets, DefaultMaxPushTargetFolders}},
		{WithMaxPushTargetFolders(math.MaxInt), Limits{DefaultMaxSecurityGroups, DefaultMaxKeyBytes, DefaultMaxSecurityGroupFolders, DefaultMaxPushTargets, math.MaxInt}},
	} {
		require.Equal(t, tt.want, NewKeyService(tt.opt).Limits())
	}
}

// TestPushTargetPropertiesBounded: the PushTargetProperties of a push target
// take at most 64 KiB encoded.
func TestPushTargetPropertiesBounded(t *testing.T) {
	p := limitPusher(t, NewKeyService())
	tgt := pushTestTarget("urn:props")
	tgt.Properties = []*ua.KeyValuePair{{Key: &ua.QualifiedName{Name: "k"}, Value: ua.MustVariant(string(make([]byte, maxPushTargetProperties)))}}
	require.Equal(t, ua.StatusBadInvalidArgument, StatusCode(p.AddPushTarget(tgt)))
	tgt.Properties[0].Value = ua.MustVariant(string(make([]byte, maxPushTargetProperties-64)))
	require.NoError(t, p.AddPushTarget(tgt))
}
