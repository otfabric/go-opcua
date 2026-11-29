// SPDX-License-Identifier: MIT

package sksstore

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx/fxstore"
)

// encode is ua.Encode, replaced by the tests to inject a failure.
var encode = ua.Encode

// recordFormat is the format byte of the records.
const recordFormat = 1

// Record keys.
const (
	groupPrefix  = "group/"
	targetPrefix = "target/"
	foldersKey   = "folders"
)

// groupBody is the record of a SecurityGroup. KeyLifetime and Since (after
// the Unix epoch) are nanoseconds.
type groupBody struct {
	SecurityGroupID     string
	SecurityPolicyURI   string
	KeyLifetime         int64
	MaxFutureKeyCount   uint32
	MaxPastKeyCount     uint32
	SecurityGroupFolder []string
	LastTokenID         uint32
	Since               int64
}

// targetBody is the record of a push target. RetryInterval is nanoseconds.
type targetBody struct {
	ApplicationURI    string
	EndpointURL       string
	SecurityPolicyURI string
	UserTokenType     *ua.UserTokenPolicy
	RequestedKeyCount uint16
	RetryInterval     int64
	Folder            []string
	SecurityGroups    []string
}

// foldersBody is the record of the folders of push targets.
type foldersBody struct {
	Folders []*folder
}

type folder struct {
	Path []string
}

func corrupt(k string) error {
	return fmt.Errorf("%w: sksstore: the record %q", fxstore.ErrCorrupt, k)
}

// key returns the key of a record: the first 16 bytes of the SHA-256 of
// name, in hexadecimal, so that a key has a fixed length.
func key(prefix, name string) string {
	h := sha256.Sum256([]byte(name))
	return prefix + hex.EncodeToString(h[:16])
}

// put adds the record k with body to m.
func put(m map[string][]byte, k string, body any) error {
	b, err := encode(body)
	if err != nil {
		return fmt.Errorf("sksstore: encode the record %q: %w", k, err)
	}
	if _, ok := m[k]; ok {
		return fmt.Errorf("sksstore: the record %q twice", k)
	}
	m[k] = append([]byte{recordFormat}, b...)
	return nil
}

// get decodes a record into body, exactly. The record is untrusted: the
// bytes of a file.
func get(k string, b []byte, body any) error {
	if len(b) < 1 || b[0] != recordFormat {
		return corrupt(k)
	}
	if n, err := ua.Decode(b[1:], body); err != nil || n != len(b)-1 {
		return corrupt(k)
	}
	return nil
}

func groupRecords(groups []security.StoredGroup) (map[string][]byte, error) {
	m := map[string][]byte{}
	for _, g := range groups {
		c := g.Config
		if err := put(m, key(groupPrefix, c.SecurityGroupID), &groupBody{
			SecurityGroupID: c.SecurityGroupID, SecurityPolicyURI: c.SecurityPolicyURI, KeyLifetime: int64(c.KeyLifetime),
			MaxFutureKeyCount: c.MaxFutureKeyCount, MaxPastKeyCount: c.MaxPastKeyCount, SecurityGroupFolder: c.SecurityGroupFolder,
			LastTokenID: g.LastTokenID, Since: g.Since.UnixNano(),
		}); err != nil {
			return nil, err
		}
	}
	return m, nil
}

func targetRecords(targets []security.StoredTarget, folders [][]string) (map[string][]byte, error) {
	m := map[string][]byte{}
	for _, t := range targets {
		if err := put(m, key(targetPrefix, t.ApplicationURI), &targetBody{
			ApplicationURI: t.ApplicationURI, EndpointURL: t.EndpointURL, SecurityPolicyURI: t.SecurityPolicyURI,
			UserTokenType: t.UserTokenType, RequestedKeyCount: t.RequestedKeyCount, RetryInterval: int64(t.RetryInterval),
			Folder: t.Folder, SecurityGroups: t.SecurityGroups,
		}); err != nil {
			return nil, err
		}
	}
	if len(folders) == 0 {
		return m, nil
	}
	var f foldersBody
	for _, p := range folders {
		f.Folders = append(f.Folders, &folder{Path: p})
	}
	return m, put(m, foldersKey, &f)
}

// state is the decoded records.
type state struct {
	groups  []security.StoredGroup
	targets []security.StoredTarget
	folders [][]string
}

// decodeState decodes the records of the domain, the groups by
// SecurityGroupId and the targets by ApplicationUri. A record of an unknown
// key or under a key that is not its own is corrupt.
func decodeState(recs map[string][]byte) (state, error) {
	var s state
	for _, k := range slices.Sorted(maps.Keys(recs)) {
		b := recs[k]
		switch {
		case isGroup(k):
			var x groupBody
			if err := get(k, b, &x); err != nil {
				return state{}, err
			}
			if key(groupPrefix, x.SecurityGroupID) != k || x.LastTokenID == 0 {
				return state{}, corrupt(k)
			}
			s.groups = append(s.groups, security.StoredGroup{
				Config: security.SecurityGroupConfig{
					SecurityGroupID: x.SecurityGroupID, SecurityPolicyURI: x.SecurityPolicyURI, KeyLifetime: time.Duration(x.KeyLifetime),
					MaxFutureKeyCount: x.MaxFutureKeyCount, MaxPastKeyCount: x.MaxPastKeyCount, SecurityGroupFolder: x.SecurityGroupFolder,
				},
				LastTokenID: x.LastTokenID, Since: time.Unix(0, x.Since).UTC(),
			})
		case strings.HasPrefix(k, targetPrefix):
			var x targetBody
			if err := get(k, b, &x); err != nil {
				return state{}, err
			}
			if key(targetPrefix, x.ApplicationURI) != k {
				return state{}, corrupt(k)
			}
			s.targets = append(s.targets, security.StoredTarget{
				PushTarget: security.PushTarget{
					ApplicationURI: x.ApplicationURI, EndpointURL: x.EndpointURL, SecurityPolicyURI: x.SecurityPolicyURI,
					UserTokenType: x.UserTokenType, RequestedKeyCount: x.RequestedKeyCount, RetryInterval: time.Duration(x.RetryInterval),
					Folder: x.Folder,
				},
				SecurityGroups: x.SecurityGroups,
			})
		case k == foldersKey:
			var x foldersBody
			if err := get(k, b, &x); err != nil {
				return state{}, err
			}
			for _, f := range x.Folders {
				s.folders = append(s.folders, f.Path)
			}
		default:
			return state{}, corrupt(k)
		}
	}
	return s, nil
}
