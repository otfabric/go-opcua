// SPDX-License-Identifier: MIT

package sksstore

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx/fxstore"
	"github.com/otfabric/go-opcua/uafx/fxstore/storetest"
)

const owner = "urn:otfabric:test:sks"

var (
	ctx   = context.Background()
	since = time.Date(2026, 11, 29, 12, 0, 0, 5, time.UTC)
)

func groups(ids ...string) []security.StoredGroup {
	var out []security.StoredGroup
	for i, id := range ids {
		out = append(out, security.StoredGroup{
			Config: security.SecurityGroupConfig{
				SecurityGroupID: id, SecurityPolicyURI: security.PolicyURIAes256CTR, KeyLifetime: time.Hour + time.Nanosecond,
				MaxFutureKeyCount: uint32(i), MaxPastKeyCount: 3, SecurityGroupFolder: []string{"plant", "line/1"},
			},
			LastTokenID: 7, Since: since,
		})
	}
	return out
}

func target(uri string, gs ...string) security.StoredTarget {
	return security.StoredTarget{
		PushTarget: security.PushTarget{
			ApplicationURI: uri, EndpointURL: "opc.tcp://h:4840", SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256,
			UserTokenType: &ua.UserTokenPolicy{TokenType: ua.UserTokenTypeUserName}, RequestedKeyCount: 3,
			RetryInterval: time.Second + time.Nanosecond, Folder: []string{"f", "g"},
		},
		SecurityGroups: gs,
	}
}

var folders = [][]string{{"f"}, {"f", "g"}}

// content is what a Store has.
type content struct {
	groups  []security.StoredGroup
	targets []security.StoredTarget
	folders [][]string
}

func load(t *testing.T, s *Store) content {
	t.Helper()
	g, err := s.LoadSecurityGroups(ctx)
	require.NoError(t, err)
	ts, f, err := s.LoadPushTargets(ctx)
	require.NoError(t, err)
	return content{g, ts, f}
}

func openMem(t *testing.T, b fxstore.Store) *Store {
	t.Helper()
	s, err := Open(ctx, b, Options{Owner: owner})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = s.Close() })
	return s
}

// TestRoundTrip: the SecurityGroups and the push targets survive a reopen
// of the directory, each changes without the other, and there is no more in
// the directory than the configuration.
func TestRoundTrip(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sks")
	s, err := OpenDir(ctx, dir, Options{Owner: owner})
	require.NoError(t, err)
	require.Equal(t, content{}, load(t, s))

	// Sorted by id in the store.
	require.NoError(t, s.StoreSecurityGroups(ctx, groups("a")))
	require.Equal(t, content{groups: groups("a")}, load(t, s))
	targets := []security.StoredTarget{target("urn:t", "a", "b")}
	require.NoError(t, s.StorePushTargets(ctx, targets, folders))
	want := content{groups("a"), targets, folders}
	require.Equal(t, want, load(t, s))

	rev := s.Status().Revision
	require.NoError(t, s.StoreSecurityGroups(ctx, groups("a")))
	require.NoError(t, s.StorePushTargets(ctx, targets, folders))
	require.Equal(t, rev, s.Status().Revision)
	require.NoError(t, s.Close())
	require.NoError(t, s.Close())

	fi, err := os.Stat(dir)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o700), fi.Mode().Perm())

	s, err = OpenDir(ctx, dir, Options{Owner: owner})
	require.NoError(t, err)
	require.Equal(t, want, load(t, s))
	require.NoError(t, s.StoreSecurityGroups(ctx, nil))
	require.Equal(t, content{targets: targets, folders: folders}, load(t, s))
	require.NoError(t, s.StorePushTargets(ctx, nil, folders[:1]))
	require.Equal(t, content{folders: folders[:1]}, load(t, s))
	require.NoError(t, s.StorePushTargets(ctx, nil, nil))
	require.Equal(t, content{}, load(t, s))
	require.NoError(t, s.Close())
	require.ErrorIs(t, s.StoreSecurityGroups(ctx, nil), ErrClosed)
	_, err = s.Settle(ctx)
	require.ErrorIs(t, err, ErrClosed)
}

// TestOutcomes: a write that fails leaves what the store had, at once or
// after Settle, and the store refuses writes until then.
func TestOutcomes(t *testing.T) {
	for _, fault := range []storetest.Fault{storetest.FailNotCommitted, storetest.FailLost, storetest.FailApplied} {
		f := storetest.NewFaulty(&fxstore.MemoryStore{})
		s := openMem(t, f)
		require.NoError(t, s.StoreSecurityGroups(ctx, groups("a")))
		require.NoError(t, s.StorePushTargets(ctx, []security.StoredTarget{target("urn:t", "a")}, folders))
		want := load(t, s)

		f.FailApply(fault)
		err := s.StoreSecurityGroups(ctx, groups("a", "b"))
		require.ErrorIs(t, err, storetest.ErrInjected)
		unknown := fault != storetest.FailNotCommitted
		require.Equal(t, unknown, fxstore.OutcomeOf(err) == fxstore.Unknown)
		require.Equal(t, unknown, s.Status().Fenced)
		if unknown {
			f.FailLoads(2)
			ok, err := s.Settle(ctx)
			require.False(t, ok)
			require.Error(t, err)
			require.Equal(t, fxstore.NotCommitted, fxstore.OutcomeOf(s.StorePushTargets(ctx, nil, nil)))
		}
		if fault == storetest.FailApplied { // the write back is unknown too
			f.FailApply(0, storetest.FailLost)
			_, err := s.Settle(ctx)
			require.Error(t, err)
		}
		ok, err := s.Settle(ctx)
		require.NoError(t, err)
		require.True(t, ok)
		require.False(t, s.Status().Fenced)
		require.Equal(t, want, load(t, s))
		require.NoError(t, s.StoreSecurityGroups(ctx, groups("a", "b")))
		require.Len(t, load(t, s).groups, 2)
	}
}

// TestRecordErrors: records that do not encode or decode.
func TestRecordErrors(t *testing.T) {
	b := &fxstore.MemoryStore{}
	s := openMem(t, b)
	require.NoError(t, s.StoreSecurityGroups(ctx, groups("a")))
	require.NoError(t, s.StorePushTargets(ctx, []security.StoredTarget{target("urn:t", "a")}, folders))
	st, err := b.Load(ctx)
	require.NoError(t, err)

	k := func(rel string) string { return Namespace + "/" + rel }
	g, tg := key(groupPrefix, "a"), key(targetPrefix, "urn:t")
	rec := func(body any) []byte {
		v, err := ua.Encode(body)
		require.NoError(t, err)
		return append([]byte{recordFormat}, v...)
	}
	for name, edit := range map[string]func(map[string][]byte){
		"unknown key":    func(m map[string][]byte) { m[k("zz")] = []byte{1} },
		"empty":          func(m map[string][]byte) { m[k(g)] = nil },
		"format":         func(m map[string][]byte) { m[k(g)][0] = 2 },
		"short":          func(m map[string][]byte) { m[k(g)] = m[k(g)][:5] },
		"long":           func(m map[string][]byte) { m[k(tg)] = append(m[k(tg)], 0) },
		"short target":   func(m map[string][]byte) { m[k(tg)] = m[k(tg)][:5] },
		"short folders":  func(m map[string][]byte) { m[k(foldersKey)] = []byte{1, 2} },
		"other group":    func(m map[string][]byte) { m[k(key(groupPrefix, "b"))] = m[k(g)] },
		"other target":   func(m map[string][]byte) { m[k(key(targetPrefix, "urn:u"))] = m[k(tg)] },
		"no LastTokenID": func(m map[string][]byte) { m[k(g)] = rec(&groupBody{SecurityGroupID: "a"}) },
	} {
		cp := map[string][]byte{}
		for k, v := range st {
			cp[k] = bytes.Clone(v)
		}
		edit(cp)
		m := &fxstore.MemoryStore{}
		require.NoError(t, m.Apply(ctx, fxstore.Batch{Puts: cp}))
		_, err := Open(ctx, m, Options{Owner: owner})
		require.ErrorIs(t, err, fxstore.ErrCorrupt, name)
	}

	// The same after it was opened.
	require.NoError(t, b.Apply(ctx, fxstore.Batch{Puts: map[string][]byte{k(g): {9}}}))
	_, err = Open(ctx, b, Options{Owner: owner})
	require.ErrorIs(t, err, fxstore.ErrCorrupt)

	err = s.StoreSecurityGroups(ctx, groups("x", "x"))
	require.ErrorContains(t, err, "twice")
	require.Equal(t, fxstore.NotCommitted, fxstore.OutcomeOf(err))
	defer func(e func(any) ([]byte, error)) { encode = e }(encode)
	encode = func(any) ([]byte, error) { return nil, errors.New("no") }
	require.Error(t, s.StoreSecurityGroups(ctx, groups("x")))
	require.Error(t, s.StorePushTargets(ctx, []security.StoredTarget{target("urn:t")}, nil))
	require.Error(t, s.StorePushTargets(ctx, nil, folders))
}

// TestOpenErrors: a backend that does not load, a store of another owner
// and a directory that cannot be one.
func TestOpenErrors(t *testing.T) {
	f := storetest.NewFaulty(&fxstore.MemoryStore{})
	f.FailLoads(1)
	_, err := Open(ctx, f, Options{Owner: owner})
	require.ErrorIs(t, err, storetest.ErrInjected)

	file := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	_, err = OpenDir(ctx, file, Options{Owner: owner})
	require.Error(t, err)

	dir := t.TempDir()
	s, err := OpenDir(ctx, dir, Options{Owner: owner})
	require.NoError(t, err)
	require.NoError(t, s.StoreSecurityGroups(ctx, groups("a")))
	require.NoError(t, s.Close())
	_, err = OpenDir(ctx, dir, Options{Owner: "urn:other"})
	require.ErrorIs(t, err, fxstore.ErrForeignOwner)
}

// FuzzRecords decodes a record of each kind as Open does with the bytes of
// a file: nothing panics, and what decodes encodes to records that decode
// to the same.
func FuzzRecords(f *testing.F) {
	for _, seed := range []func() (map[string][]byte, error){
		func() (map[string][]byte, error) { return groupRecords(groups("a")) },
		func() (map[string][]byte, error) {
			return targetRecords([]security.StoredTarget{target("urn:t", "a")}, folders)
		},
	} {
		recs, err := seed()
		if err != nil {
			f.Fatal(err)
		}
		for _, v := range recs {
			f.Add(v)
		}
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, k := range []string{foldersKey, "", groupPrefix, targetPrefix} {
			var g groupBody
			var tb targetBody
			switch {
			case k == groupPrefix && get(k, b, &g) == nil:
				k = key(k, g.SecurityGroupID)
			case k == targetPrefix && get(k, b, &tb) == nil:
				k = key(k, tb.ApplicationURI)
			}
			s, err := decodeState(map[string][]byte{k: b})
			if err != nil {
				continue
			}
			again, err := groupRecords(s.groups)
			require.NoError(t, err)
			more, err := targetRecords(s.targets, s.folders)
			require.NoError(t, err)
			for k, v := range more {
				again[k] = v
			}
			s2, err := decodeState(again)
			require.NoError(t, err)
			require.Equal(t, len(s.groups), len(s2.groups))
			require.Equal(t, len(s.targets), len(s2.targets))
			require.Equal(t, len(s.folders), len(s2.folders))
		}
	})
}
