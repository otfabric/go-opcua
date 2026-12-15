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

	"github.com/otfabric/go-opcua/internal/nsindex"
	"github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx/fxstore"
)

// encode is ua.Encode, replaced by the tests to inject a failure.
var encode = ua.Encode

// recordFormat is the format byte of the records. Those of recordFormat1 do not
// have the last field of groupBody and targetBody.
const (
	recordFormat  = 2
	recordFormat1 = 1
)

// null is the binary encoding of a String or an array without value.
var null = []byte{0xff, 0xff, 0xff, 0xff}

// Record keys.
const (
	groupPrefix = "group/"
	// removedPrefix is the key of a removed SecurityGroup (a tombstone,
	// security.StoredGroup.RemovedUntil). The library of v1.83.0 and before
	// does not know it: it does not open a store with one (corrupt data).
	removedPrefix = "removed/"
	targetPrefix  = "target/"
	foldersKey    = "folders"
)

// groupBody is the record of a SecurityGroup. KeyLifetime and Since (after
// the Unix epoch) are nanoseconds. The namespace indexes of the RolePermissions
// and GroupProperties are those of Namespaces, which is empty without any.
type groupBody struct {
	SecurityGroupID     string
	SecurityPolicyURI   string
	KeyLifetime         int64
	MaxFutureKeyCount   uint32
	MaxPastKeyCount     uint32
	SecurityGroupFolder []string
	LastTokenID         uint32
	Since               int64
	Namespaces          []string
	RolePermissions     []*ua.RolePermissionType
	GroupProperties     []*ua.KeyValuePair
	Instance            string
}

// removedBody is the record of a removed SecurityGroup. Until is
// nanoseconds after the Unix epoch.
type removedBody struct {
	SecurityGroupID string
	LastTokenID     uint32
	Until           int64
}

// targetBody is the record of a push target. RetryInterval is nanoseconds;
// Namespaces as in groupBody. Instances are those of SecurityGroups, in their
// order.
type targetBody struct {
	ApplicationURI    string
	EndpointURL       string
	SecurityPolicyURI string
	UserTokenType     *ua.UserTokenPolicy
	RequestedKeyCount uint16
	RetryInterval     int64
	Folder            []string
	SecurityGroups    []string
	Namespaces        []string
	Properties        []*ua.KeyValuePair
	Instances         []string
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

// get decodes a record into body, exactly; missing is the field that one of
// recordFormat1 does not have. The record is untrusted: the bytes of a file.
func get(k string, b []byte, body any, missing []byte) error {
	if len(b) < 1 {
		return corrupt(k)
	}
	v := b[1:]
	switch b[0] {
	case recordFormat:
	case recordFormat1:
		v = slices.Concat(v, missing)
	default:
		return corrupt(k)
	}
	if n, err := ua.Decode(v, body); err != nil || n != len(v) {
		return corrupt(k)
	}
	return nil
}

// mapped returns perms and props with the namespace indexes of m.
func mapped(m *nsindex.Map, perms []*ua.RolePermissionType, props []*ua.KeyValuePair) ([]*ua.RolePermissionType, []*ua.KeyValuePair, error) {
	outPerms, outProps := slices.Clone(perms), slices.Clone(props)
	for i, p := range perms {
		role := m.NodeID(p.RoleID)
		if role == nil {
			return nil, nil, fmt.Errorf("%w: RoleId %v", ErrNamespace, p.RoleID)
		}
		outPerms[i] = &ua.RolePermissionType{RoleID: role, Permissions: p.Permissions}
	}
	for i, p := range props {
		key, err := m.Sent(&ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(p.Key)})
		if err != nil {
			return nil, nil, err
		}
		v, err := m.Sent(&ua.DataValue{EncodingMask: ua.DataValueValue, Value: p.Value})
		if err != nil {
			return nil, nil, fmt.Errorf("property %q: %w", p.Key.Name, err)
		}
		outProps[i] = &ua.KeyValuePair{Key: key.Value.Value().(*ua.QualifiedName), Value: v.Value}
	}
	return outPerms, outProps, nil
}

// named returns namespaces, nil when there is nothing with an index of them,
// and the error of an index that is not in them.
func named(namespaces []string, k string, perms []*ua.RolePermissionType, props []*ua.KeyValuePair) ([]string, error) {
	if len(perms)+len(props) == 0 {
		return nil, nil
	}
	if _, _, err := mapped(nsindex.New(namespaces, namespaces), perms, props); err != nil {
		return nil, fmt.Errorf("sksstore: the record %q: %w", k, err)
	}
	return namespaces, nil
}

// restored is mapped for what a record k has.
func restored(k string, from, to []string, perms []*ua.RolePermissionType, props []*ua.KeyValuePair) ([]*ua.RolePermissionType, []*ua.KeyValuePair, error) {
	perms, props, err := mapped(nsindex.New(from, to), perms, props)
	if err != nil {
		return nil, nil, fmt.Errorf("sksstore: the record %q: %w", k, err)
	}
	return perms, props, nil
}

func groupRecords(groups []security.StoredGroup, namespaces []string) (map[string][]byte, error) {
	m := map[string][]byte{}
	for _, g := range groups {
		c := g.Config
		if !g.RemovedUntil.IsZero() {
			k := key(removedPrefix, c.SecurityGroupID)
			if err := put(m, k, &removedBody{SecurityGroupID: c.SecurityGroupID, LastTokenID: g.LastTokenID, Until: g.RemovedUntil.UnixNano()}); err != nil {
				return nil, err
			}
			continue
		}
		k := key(groupPrefix, c.SecurityGroupID)
		ns, err := named(namespaces, k, c.RolePermissions, c.GroupProperties)
		if err != nil {
			return nil, err
		}
		if err := put(m, k, &groupBody{
			SecurityGroupID: c.SecurityGroupID, SecurityPolicyURI: c.SecurityPolicyURI, KeyLifetime: int64(c.KeyLifetime),
			MaxFutureKeyCount: c.MaxFutureKeyCount, MaxPastKeyCount: c.MaxPastKeyCount, SecurityGroupFolder: c.SecurityGroupFolder,
			LastTokenID: g.LastTokenID, Since: g.Since.UnixNano(),
			Namespaces: ns, RolePermissions: c.RolePermissions, GroupProperties: c.GroupProperties,
			Instance: g.Instance,
		}); err != nil {
			return nil, err
		}
	}
	return m, nil
}

func targetRecords(targets []security.StoredTarget, folders [][]string, namespaces []string) (map[string][]byte, error) {
	m := map[string][]byte{}
	for _, t := range targets {
		k := key(targetPrefix, t.ApplicationURI)
		ns, err := named(namespaces, k, nil, t.Properties)
		if err != nil {
			return nil, err
		}
		var instances []string
		for _, id := range t.SecurityGroups {
			instances = append(instances, t.Instances[id])
		}
		if err := put(m, k, &targetBody{
			ApplicationURI: t.ApplicationURI, EndpointURL: t.EndpointURL, SecurityPolicyURI: t.SecurityPolicyURI,
			UserTokenType: t.UserTokenType, RequestedKeyCount: t.RequestedKeyCount, RetryInterval: int64(t.RetryInterval),
			Folder: t.Folder, SecurityGroups: t.SecurityGroups, Namespaces: ns, Properties: t.Properties,
			Instances: instances,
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
// key or under a key that is not its own is corrupt. The namespace indexes are those of
// namespaces.
func decodeState(recs map[string][]byte, namespaces []string) (state, error) {
	var s state
	for _, k := range slices.Sorted(maps.Keys(recs)) {
		b := recs[k]
		switch {
		case strings.HasPrefix(k, groupPrefix):
			var x groupBody
			if err := get(k, b, &x, null); err != nil {
				return state{}, err
			}
			if key(groupPrefix, x.SecurityGroupID) != k || x.LastTokenID == 0 {
				return state{}, corrupt(k)
			}
			perms, props, err := restored(k, x.Namespaces, namespaces, x.RolePermissions, x.GroupProperties)
			if err != nil {
				return state{}, err
			}
			s.groups = append(s.groups, security.StoredGroup{
				Config: security.SecurityGroupConfig{
					SecurityGroupID: x.SecurityGroupID, SecurityPolicyURI: x.SecurityPolicyURI, KeyLifetime: time.Duration(x.KeyLifetime),
					MaxFutureKeyCount: x.MaxFutureKeyCount, MaxPastKeyCount: x.MaxPastKeyCount, SecurityGroupFolder: x.SecurityGroupFolder,
					RolePermissions: perms, GroupProperties: props,
				},
				LastTokenID: x.LastTokenID, Since: time.Unix(0, x.Since).UTC(), Instance: x.Instance,
			})
		case strings.HasPrefix(k, removedPrefix):
			var x removedBody
			if err := get(k, b, &x, nil); err != nil {
				return state{}, err
			}
			if key(removedPrefix, x.SecurityGroupID) != k || x.LastTokenID == 0 || x.Until == 0 {
				return state{}, corrupt(k)
			}
			s.groups = append(s.groups, security.StoredGroup{
				Config:      security.SecurityGroupConfig{SecurityGroupID: x.SecurityGroupID},
				LastTokenID: x.LastTokenID, RemovedUntil: time.Unix(0, x.Until).UTC(),
			})
		case strings.HasPrefix(k, targetPrefix):
			var x targetBody
			if err := get(k, b, &x, null); err != nil {
				return state{}, err
			}
			if key(targetPrefix, x.ApplicationURI) != k || x.Instances != nil && len(x.Instances) != len(x.SecurityGroups) {
				return state{}, corrupt(k)
			}
			// Those of recordFormat1 are of SecurityGroups without instances.
			instances := make(map[string]string, len(x.SecurityGroups))
			for i, id := range x.SecurityGroups {
				instances[id] = ""
				if x.Instances != nil {
					instances[id] = x.Instances[i]
				}
			}
			_, props, err := restored(k, x.Namespaces, namespaces, nil, x.Properties)
			if err != nil {
				return state{}, err
			}
			s.targets = append(s.targets, security.StoredTarget{
				PushTarget: security.PushTarget{
					ApplicationURI: x.ApplicationURI, EndpointURL: x.EndpointURL, SecurityPolicyURI: x.SecurityPolicyURI,
					UserTokenType: x.UserTokenType, RequestedKeyCount: x.RequestedKeyCount, RetryInterval: time.Duration(x.RetryInterval),
					Folder: x.Folder, Properties: props,
				},
				SecurityGroups: x.SecurityGroups, Instances: instances,
			})
		case k == foldersKey:
			var x foldersBody
			if err := get(k, b, &x, nil); err != nil {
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
