// SPDX-License-Identifier: MIT

package security

import (
	"context"
	"fmt"
	"io"
	"maps"
	"math"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-opcua/ua"
)

// MaxSecurityGroupIDLength is the longest SecurityGroupId a KeyService
// accepts (open62541 ua_pubsub_securitygroup.c).
const MaxSecurityGroupIDLength = 512

// maxGroupKeys is the largest number of keys a SecurityGroup of a
// KeyService keeps: its past keys, the current key and its future keys,
// MaxPastKeyCount + 1 + MaxFutureKeyCount. GetSecurityKeys returns at most
// all of them, as the Keys array of one result, and the UA Binary decoder
// takes an array of at most 65535 elements (the default of
// ua.MaxVariantArrayLength).
const maxGroupKeys = 0xffff

// DefaultMaxSecurityGroups is the number of SecurityGroups a KeyService keeps
// at most by default (WithMaxSecurityGroups). A SecurityGroup is the key
// domain of the Publishers and Subscribers that share its keys, a few per
// application or ConnectionConfigurationSet: 256 leaves room for the
// deployments of a site, and bounds the SecurityGroups and the nodes of them
// a server publishes.
const DefaultMaxSecurityGroups = 256

// DefaultMaxKeyBytes is the key material, in bytes, the SecurityGroups of a
// KeyService keep at most together by default (WithMaxKeyBytes): 64 MiB. 256
// SecurityGroups of PubSub-Aes256-CTR with 10 past and 10 future keys take
// 357 KiB; it is room for 256 SecurityGroups of 3855 keys, or 15 of the 65535
// keys a SecurityGroup keeps at most.
const DefaultMaxKeyBytes = 64 << 20

// DefaultMaxSecurityGroupFolders, DefaultMaxPushTargets and
// DefaultMaxPushTargetFolders are the numbers of SecurityGroupFolders, push
// targets and push target folders a KeyService and each of its KeyPushers
// keep at most by default (WithMaxSecurityGroupFolders, WithMaxPushTargets,
// WithMaxPushTargetFolders). Folders organize the SecurityGroups and push
// targets, of which there are at most 256 by default; a push target is a
// Publisher or Subscriber the SKS pushes keys to, with a goroutine of its
// own, and a site has a few per application.
const (
	DefaultMaxSecurityGroupFolders = 256
	DefaultMaxPushTargets          = 256
	DefaultMaxPushTargetFolders    = 256
)

// Limits are the limits of a KeyService and its KeyPushers, the values of
// WithMaxSecurityGroups, WithMaxKeyBytes, WithMaxSecurityGroupFolders,
// WithMaxPushTargets and WithMaxPushTargetFolders.
type Limits struct {
	SecurityGroups       int
	KeyBytes             int64
	SecurityGroupFolders int
	PushTargets          int
	PushTargetFolders    int
}

// ErrSecurityGroupLimit refuses a SecurityGroup, or a modification of one,
// above the number of SecurityGroups or the key material of a KeyService
// (WithMaxSecurityGroups, WithMaxKeyBytes). It wraps Bad_ResourceUnavailable:
// "The operation could not be processed because all resources were in use"
// (OPC 10000-4 §7.38.2).
var ErrSecurityGroupLimit = fmt.Errorf("pubsub/security: the SecurityGroups of the KeyService are at its limit: %w", ua.StatusBadResourceUnavailable)

// ErrStoreBusy refuses a change of the SecurityGroups of a KeyService, or of
// the push targets of a KeyPusher, while another change writes the same store
// for longer than WithStoreWait, or a change the store makes while it
// writes; and a key the KeyService cannot hand out until a write of its store
// returns (the current key is past its KeyLifetime, or no SecurityTokenId is
// reserved for the next). It wraps Bad_ServerTooBusy: the change may be
// repeated.
var ErrStoreBusy = fmt.Errorf("pubsub/security: a write of a store of the KeyService is in progress: %w", ua.StatusBadServerTooBusy)

// ErrKeysWithdrawn is the error of the keys of a SecurityGroup that
// InvalidateKeys or RemoveSecurityGroup withdrew before writing the store:
// none is handed out until such a write returns nil, also after a write
// that failed or whose outcome is not known (fail closed; repeat the
// change). It wraps ErrNoKeys and Bad_InvalidState.
var ErrKeysWithdrawn = fmt.Errorf("pubsub/security: the keys of the SecurityGroup are withdrawn: %w: %w", ErrNoKeys, ua.StatusBadInvalidState)

// ErrPushTargetLimit refuses a push target, or a push target folder, above
// the limits of a KeyPusher (WithMaxPushTargets, WithMaxPushTargetFolders of
// its KeyService). It wraps Bad_ResourceUnavailable.
var ErrPushTargetLimit = fmt.Errorf("pubsub/security: the push targets of the KeyPusher are at its limit: %w", ua.StatusBadResourceUnavailable)

// SecurityGroupConfig configures a SecurityGroup of a KeyService
// (SecurityGroupType, Part 14 §9.1.5.3; AddSecurityGroup arguments).
type SecurityGroupConfig struct {
	// SecurityGroupID identifies the group; it is also its name (the
	// SecurityGroupName argument of AddSecurityGroup and the BrowseName of
	// its node), as in open62541.
	SecurityGroupID string
	// SecurityPolicyURI is the PubSub security policy of the keys.
	SecurityPolicyURI string
	// KeyLifetime is the time a key is current. It must be positive.
	KeyLifetime time.Duration
	// MaxFutureKeyCount is the number of keys after the current one the
	// SKS generates ahead and returns at most.
	MaxFutureKeyCount uint32
	// MaxPastKeyCount is the number of keys before the current one the
	// SKS keeps.
	//
	// MaxPastKeyCount + MaxFutureKeyCount is at most 65534: with the
	// current key, the keys of a group fit the Keys array of one
	// GetSecurityKeys result.
	MaxPastKeyCount uint32
	// SecurityGroupFolder is the path of SecurityGroupFolder names below
	// PublishSubscribe.SecurityGroups the group is listed in; empty for
	// the SecurityGroups folder itself.
	SecurityGroupFolder []string
	// RolePermissions control "the access to the security keys for the
	// SecurityGroup through the Method GetSecurityKeys" (§8.4.1): next to the
	// Authorizer, the caller needs a role with the Call Permission. Without
	// any the Authorizer alone decides. They are not changed.
	RolePermissions []*ua.RolePermissionType
	// GroupProperties are "additional properties for the security group"
	// (§6.2.12.2), which have no meaning here. They are not changed.
	GroupProperties []*ua.KeyValuePair
}

// SecurityKeys is the result of GetSecurityKeys and the input of
// SetSecurityKeys (Part 14 §8.3.2, §9.1.3.3).
type SecurityKeys struct {
	SecurityPolicyURI string
	// FirstTokenID is the token id of Keys[0]; Keys[i] has token id
	// FirstTokenID+i, wrapping around to 1.
	FirstTokenID uint32
	Keys         [][]byte
	// TimeToNextKey is the time until the current key changes.
	TimeToNextKey time.Duration
	// KeyLifetime is the lifetime of a key.
	KeyLifetime time.Duration
}

// GroupEvent tells a KeyService listener that a SecurityGroup was added,
// modified (UpdateConfiguration) or removed.
type GroupEvent struct {
	Added bool
	// Modified is set, beside Added, for a SecurityGroup that was there before
	// and has the configuration Config now.
	Modified bool
	Config   SecurityGroupConfig

	// by is the KeyPusher of an update, which has disconnected the group.
	by *KeyPusher
}

// KeyService is the key management of a Security Key Service (Part 14 §8):
// it keeps SecurityGroups, generates random keys for them, rotates them
// every KeyLifetime and answers GetSecurityKeys. It does not depend on a
// server: package server publishes it in the address space
// (server.WithSecurityKeyService) and in-process publishers can use
// KeySource directly. Key changes are computed from the clock when the keys
// are read, so the KeyService needs no goroutine. It is safe for concurrent
// use.
type KeyService struct {
	// native: neither a clock nor a random source of the application
	// (keysrc).
	native bool
	now    func() time.Time
	// src is the random source of the application (WithRandom), read
	// without locks to seed rand, the source of the keys under mu.
	src        io.Reader
	rand       *keyDRBG
	authorizer Authorizer
	limit      usage // WithMaxSecurityGroups, WithMaxKeyBytes
	limits     Limits
	refused    atomic.Uint64 // refusals at limits, see LimitRefusals
	reserve    uint64        // WithReservedTokenIDs
	// attempted is the latest reservation of a write of a SecurityGroup,
	// by id, whatever its outcome: a later one starts after it, also when
	// the write may have been made.
	attempted map[string]uint32
	// removed are the tombstones of removed SecurityGroups, by id.
	removed map[string]tombstone

	// gate is held by the one change that may write a store (cap 1); it is
	// taken before ks.mu and the mu of a KeyPusher. storeWait is
	// WithStoreWait.
	gate      chan struct{}
	storeWait time.Duration
	// frozen are the SecurityGroups whose change is being written: they do
	// not rotate until it returns (their current key is served within its
	// KeyLifetime). heldP is the KeyPusher lockWith locked with ks.mu: a
	// write releases both.
	frozen    map[string]bool
	freezeAll bool // a key change on time of a change is written
	heldP     *KeyPusher
	// reserveTry is when a write of the reservations was last started for
	// a key change on time (reserveLaterLocked).
	reserveTry time.Time

	// at is the last time read from the clock (now) by lock, before mu:
	// the code under mu uses it (clockAt), so the clock of the application
	// never runs under a lock of the KeyService (callback isolation §4.2).
	at atomic.Pointer[time.Time]

	mu        sync.Mutex
	store     SecurityGroupStore // nil: the groups are in memory
	behind    bool               // a write of the store did not return nil: it may not hold the groups
	groups    map[string]*sksGroup
	pending   usage // of the SecurityGroups AddSecurityGroup generates keys for
	listeners map[int]func(GroupEvent)
	rekeyed   map[int]func(securityGroupID string)
	nextL     int
}

type sksGroup struct {
	cfg      SecurityGroupConfig
	policy   Policy
	entries  []sksKey // past keys, current key, future keys
	cur      int
	curStart time.Time // when the current key became current
	instance string    // StoredGroup.Instance
	cfgBytes uint64    // configBytes of cfg
	added    *bool     // tells the group from one added later with its id
	// withdrawn: InvalidateKeys or RemoveSecurityGroup withdrew the keys
	// before its write; none is handed out (ErrKeysWithdrawn) until a write
	// of new keys, or of the removal, returns nil.
	withdrawn bool
	// reserved is the last SecurityTokenId the store holds as reserved
	// (StoredGroup.LastTokenID): no key after it is handed out before a
	// write reserves it. 0 without a store.
	reserved uint32
}

// last is the SecurityTokenId of the last key of g.
func (g *sksGroup) last() uint32 { return g.entries[len(g.entries)-1].id }

type sksKey struct {
	id  uint32
	key []byte
}

// NewKeyService returns an empty KeyService. Options: WithClock,
// WithRandom, WithAuthorizer.
func NewKeyService(opts ...Option) *KeyService {
	o := buildOptions(opts)
	ks := &KeyService{
		native:     !o.appClock && !o.appRand,
		now:        o.now,
		src:        orRand(o.rand),
		rand:       newKeyDRBG(),
		authorizer: o.authorizer,
		reserve:    uint64(orDefault(o.reserve, DefaultReservedTokenIDs)),
		limit:      usage{groups: uint64(o.maxGroups), bytes: uint64(o.maxKeyBytes)},
		limits: Limits{SecurityGroups: o.maxGroups, KeyBytes: o.maxKeyBytes, SecurityGroupFolders: o.maxFolders,
			PushTargets: o.maxTargets, PushTargetFolders: o.maxTFolders},
		groups:    make(map[string]*sksGroup),
		attempted: make(map[string]uint32),
		gate:      make(chan struct{}, 1),
		storeWait: o.storeWait,
		frozen:    make(map[string]bool),
		removed:   make(map[string]tombstone),
		listeners: make(map[int]func(GroupEvent)),
		rekeyed:   make(map[int]func(string)),
	}
	ks.at.Store(&time.Time{}) // until the first lock
	return ks
}

// Authorize checks a call of a remote caller with the KeyService's
// Authorizer, see the package function Authorize, and OpGetSecurityKeys with
// the RolePermissions of the SecurityGroup as well: "If the user used to call
// this Method does not have the Call Permission set for the RolePermissions
// parameter for the related SecurityGroupType Object, the Server shall return
// Bad_UserAccessDenied" (Part 14 §8.3.2). OpGetSecurityKeys of an unknown group
// is Bad_NotFound. The decision is about the group as it is at the call: to read
// keys with it, use AuthorizedSecurityKeys.
func (ks *KeyService) Authorize(ctx context.Context, c *Caller, op Operation, securityGroupID string) error {
	if err := Authorize(ctx, ks.authorizer, c, op, securityGroupID); err != nil || op != OpGetSecurityKeys {
		return err
	}
	g, ok := ks.SecurityGroup(securityGroupID)
	if !ok {
		return errGroup(securityGroupID, ua.StatusBadNotFound)
	}
	if !mayCall(g.RolePermissions, c) {
		return ua.StatusBadUserAccessDenied
	}
	return nil
}

// AuthorizedSecurityKeys returns the keys of GetSecurityKeys to a remote caller
// that Authorize allows OpGetSecurityKeys: the decision and the keys are of one
// and the same group. The Authorizer is asked without a lock; a group that was
// removed, added again or modified meanwhile is Bad_UserAccessDenied, since the
// decision was about another one.
func (ks *KeyService) AuthorizedSecurityKeys(ctx context.Context, c *Caller, securityGroupID string, startingTokenID, requestedKeyCount uint32) (*SecurityKeys, error) {
	ks.lock()
	asked, ok := ks.groups[securityGroupID]
	ks.mu.Unlock()
	if err := Authorize(ctx, ks.authorizer, c, OpGetSecurityKeys, securityGroupID); err != nil {
		return nil, err
	}
	if !ok {
		return nil, errGroup(securityGroupID, ua.StatusBadNotFound)
	}
	now := ks.lock()
	defer ks.mu.Unlock()
	g, ok := ks.groups[securityGroupID]
	if !ok {
		return nil, errGroup(securityGroupID, ua.StatusBadNotFound)
	}
	if g.added != asked.added || !sameGroupConfig(g.cfg, asked.cfg) || !mayCall(g.cfg.RolePermissions, c) {
		return nil, errGroup(securityGroupID, ua.StatusBadUserAccessDenied)
	}
	return ks.keysLocked(g, startingTokenID, requestedKeyCount, now)
}

// OnChange registers a function called after a SecurityGroup was added,
// modified or removed; the returned function unregisters it. On a server whose
// CloseAndUpdate changes SecurityGroups the function must not change the
// PubSub configuration of the server.
func (ks *KeyService) OnChange(fn func(GroupEvent)) (cancel func()) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	n := ks.nextL
	ks.nextL++
	ks.listeners[n] = fn
	return func() {
		ks.mu.Lock()
		defer ks.mu.Unlock()
		delete(ks.listeners, n)
	}
}

// onRekey registers a function called after InvalidateKeys or
// ForceKeyRotation changed the keys of a SecurityGroup; the returned
// function unregisters it.
func (ks *KeyService) onRekey(fn func(securityGroupID string)) (cancel func()) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	n := ks.nextL
	ks.nextL++
	ks.rekeyed[n] = fn
	return func() {
		ks.mu.Lock()
		defer ks.mu.Unlock()
		delete(ks.rekeyed, n)
	}
}

func (ks *KeyService) notify(ev GroupEvent) {
	ks.mu.Lock()
	keys := make([]int, 0, len(ks.listeners))
	for k := range ks.listeners {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	fns := make([]func(GroupEvent), 0, len(keys))
	for _, k := range keys {
		fns = append(fns, ks.listeners[k])
	}
	ks.mu.Unlock()
	for _, fn := range fns {
		fn(ev)
	}
}

// AddSecurityGroup creates a SecurityGroup with a current key (token id 1)
// and MaxFutureKeyCount future keys, as open62541 does. Errors carry the
// status codes of AddSecurityGroup: Bad_InvalidArgument for an empty or
// too long id, a non-positive KeyLifetime or a MaxPastKeyCount +
// MaxFutureKeyCount above 65534, Bad_NodeIdExists for an id in use,
// Bad_SecurityPolicyRejected for an unknown policy, ErrSecurityGroupLimit
// (Bad_ResourceUnavailable) above the limits of WithMaxSecurityGroups and
// WithMaxKeyBytes, Bad_InternalError when the store of OpenKeyService
// refuses it. The checks come before a key is generated.
func (ks *KeyService) AddSecurityGroup(cfg SecurityGroupConfig) error {
	policy, err := cfg.check()
	if err != nil {
		return err
	}
	// The place of the group is held while its keys are generated.
	need := cost(&cfg, policy, 0)
	if err := ks.locked(func() error {
		if _, ok := ks.groups[cfg.SecurityGroupID]; ok {
			return fmt.Errorf("pubsub/security: SecurityGroup %q exists: %w", cfg.SecurityGroupID, ua.StatusBadNodeIDExists)
		}
		used := ks.usageLocked()
		if err := ks.admitLocked(used, used.add(need)); err != nil {
			return err
		}
		ks.pending = ks.pending.add(need)
		return nil
	}); err != nil {
		return err
	}
	held := true
	defer func() {
		if held {
			ks.mu.Lock() // no clock: cleanup, also after a failure
			ks.pending = ks.pending.sub(need)
			ks.mu.Unlock()
		}
	}()
	g, err := ks.newGroup(cfg, 1, ks.now(), ks.src) // without mu
	if err != nil {
		return err
	}
	g.instance = ks.newInstance()
	if err := ks.gated(func() error {
		return ks.locked(func() error {
			held = false
			ks.pending = ks.pending.sub(need)
			if _, ok := ks.groups[cfg.SecurityGroupID]; ok {
				return fmt.Errorf("pubsub/security: SecurityGroup %q exists: %w", cfg.SecurityGroupID, ua.StatusBadNodeIDExists)
			}
			ks.aboveLocked(g)
			return ks.putLocked(cfg.SecurityGroupID, g)
		})
	}); err != nil {
		return err
	}
	ks.notify(GroupEvent{Added: true, Config: cloneConfig(cfg)})
	return nil
}

// usage is the number of SecurityGroups and their key material, see
// WithMaxKeyBytes.
type usage struct{ groups, bytes uint64 }

func (u usage) add(v usage) usage { return usage{u.groups + v.groups, u.bytes + v.bytes} }
func (u usage) sub(v usage) usage { return usage{u.groups - v.groups, u.bytes - v.bytes} }

// keyBytes is the key material a SecurityGroup with cfg and policy keeps at
// most: MaxPastKeyCount past keys, the current key and MaxFutureKeyCount
// future keys, or the future keys it has above them, which a smaller
// MaxFutureKeyCount leaves. Rotation does not make more of them.
func keyBytes(cfg SecurityGroupConfig, policy Policy, future uint64) uint64 {
	return (uint64(cfg.MaxPastKeyCount) + 1 + max(uint64(cfg.MaxFutureKeyCount), future)) * uint64(policy.KeyLength())
}

// configBytes is what the configuration of a SecurityGroup counts for: its
// SecurityGroupId and SecurityGroupFolder names, and its RolePermissions and
// GroupProperties encoded.
func configBytes(cfg *SecurityGroupConfig) uint64 {
	n := uint64(len(cfg.SecurityGroupID))
	for _, f := range cfg.SecurityGroupFolder {
		n += uint64(len(f))
	}
	for _, p := range cfg.RolePermissions {
		n += encodedLen(p)
	}
	for _, p := range cfg.GroupProperties {
		n += encodedLen(p)
	}
	return n
}

// encodedLen is the length of v encoded, 0 for one that does not encode
// (check refuses those).
func encodedLen(v any) uint64 {
	b, _ := ua.Encode(v)
	return uint64(len(b))
}

// cost is what a SecurityGroup with cfg and policy counts for, with future
// keys above MaxFutureKeyCount.
func cost(cfg *SecurityGroupConfig, policy Policy, future uint64) usage {
	return usage{groups: 1, bytes: keyBytes(*cfg, policy, future) + configBytes(cfg)}
}

// usage is what g counts for.
func (g *sksGroup) usage() usage {
	return usage{groups: 1, bytes: keyBytes(g.cfg, g.policy, g.future()) + g.cfgBytes}
}

// usageLocked is what the SecurityGroups count for, with those of
// AddSecurityGroup that are being generated.
func (ks *KeyService) usageLocked() usage {
	u := ks.pending
	for _, g := range ks.groups {
		u = u.add(g.usage())
	}
	return u
}

// admitLocked refuses a change of the SecurityGroups from before to after
// that makes more of them, or more key material, above the limit of the
// KeyService. One that makes less is admitted, also above the limit (such
// as SecurityGroups of OpenKeyService loaded with a smaller limit).
func (ks *KeyService) admitLocked(before, after usage) error {
	if after.groups > before.groups && after.groups > ks.limit.groups {
		ks.refused.Add(1)
		return fmt.Errorf("pubsub/security: more than %d SecurityGroups: %w", ks.limit.groups, ErrSecurityGroupLimit)
	}
	if after.bytes > before.bytes && after.bytes > ks.limit.bytes {
		ks.refused.Add(1)
		return fmt.Errorf("pubsub/security: SecurityGroups with more than %d bytes of keys and configuration: %w", ks.limit.bytes, ErrSecurityGroupLimit)
	}
	return nil
}

// LimitRefusals is the number of SecurityGroups, modifications of them, push
// targets and push target folders that the KeyService and its KeyPushers
// refused with ErrSecurityGroupLimit or ErrPushTargetLimit since the
// KeyService was made (AddSecurityGroup, UpdateConfiguration, CheckUpdate,
// AddPushTarget, AddFolder).
func (ks *KeyService) LimitRefusals() uint64 { return ks.refused.Load() }

// Limits returns the limits of the KeyService and its KeyPushers.
func (ks *KeyService) Limits() Limits { return ks.limits }

// check returns the policy of a SecurityGroup with a valid configuration.
func (cfg *SecurityGroupConfig) check() (Policy, error) {
	if cfg.SecurityGroupID == "" || len(cfg.SecurityGroupID) > MaxSecurityGroupIDLength {
		return nil, fmt.Errorf("pubsub/security: invalid SecurityGroupId: %w", ua.StatusBadInvalidArgument)
	}
	if cfg.KeyLifetime <= 0 {
		return nil, fmt.Errorf("pubsub/security: KeyLifetime must be positive: %w", ua.StatusBadInvalidArgument)
	}
	// The counts are checked before a key is generated.
	if uint64(cfg.MaxPastKeyCount)+1+uint64(cfg.MaxFutureKeyCount) > maxGroupKeys {
		return nil, fmt.Errorf("pubsub/security: MaxPastKeyCount %d and MaxFutureKeyCount %d: a SecurityGroup keeps at most %d keys: %w",
			cfg.MaxPastKeyCount, cfg.MaxFutureKeyCount, maxGroupKeys, ua.StatusBadInvalidArgument)
	}
	if slices.Contains(cfg.SecurityGroupFolder, "") {
		return nil, fmt.Errorf("pubsub/security: empty SecurityGroupFolder name: %w", ua.StatusBadInvalidArgument)
	}
	if err := checkPermissions(cfg.RolePermissions); err != nil {
		return nil, err
	}
	if err := checkProperties(cfg.GroupProperties); err != nil {
		return nil, err
	}
	policy, err := PolicyByURI(cfg.SecurityPolicyURI)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", err, ua.StatusBadSecurityPolicyRejected)
	}
	return policy, nil
}

// newGroup checks cfg and makes the keys of a group, the current one with
// the token id first.
// r is the source of the keys: ks.rand under mu, ks.src without it.
func (ks *KeyService) newGroup(cfg SecurityGroupConfig, first uint32, now time.Time, r io.Reader) (*sksGroup, error) {
	policy, err := cfg.check()
	if err != nil {
		return nil, err
	}
	cfg = cloneConfig(cfg)
	g := &sksGroup{cfg: cfg, policy: policy, curStart: now, added: new(bool), cfgBytes: configBytes(&cfg)}
	if g.entries, err = ks.generate(r, policy, first, uint64(cfg.MaxFutureKeyCount)+1); err != nil {
		return nil, err
	}
	return g, nil
}

// RemoveSecurityGroup deletes a SecurityGroup and its keys
// (Bad_NotFound if there is none, Bad_InternalError when the store of
// OpenKeyService refuses it). Its keys are withdrawn before the store is
// written ("invalid immediately after a SecurityGroup is removed", Part 14
// §8.3.2): when the write fails the SecurityGroup stays without keys
// (ErrKeysWithdrawn) until the removal is repeated, or InvalidateKeys gives
// it new ones. After a restart it has new keys.
func (ks *KeyService) RemoveSecurityGroup(securityGroupID string) error {
	var g *sksGroup
	if err := ks.gated(func() error {
		return ks.locked(func() error {
			var ok bool
			if g, ok = ks.groups[securityGroupID]; !ok {
				return fmt.Errorf("pubsub/security: SecurityGroup %q: %w", securityGroupID, ua.StatusBadNotFound)
			}
			if err := ks.admitRemovalsLocked(1); err != nil {
				return err
			}
			g.withdrawn = true
			return ks.putLocked(securityGroupID, nil)
		})
	}); err != nil {
		return err
	}
	ks.notify(GroupEvent{Added: false, Config: cloneConfig(g.cfg)})
	return nil
}

// SecurityGroup returns the configuration of a SecurityGroup.
func (ks *KeyService) SecurityGroup(securityGroupID string) (SecurityGroupConfig, bool) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	g, ok := ks.groups[securityGroupID]
	if !ok {
		return SecurityGroupConfig{}, false
	}
	return cloneConfig(g.cfg), true
}

// SecurityGroups returns the configurations of all SecurityGroups, sorted
// by id.
func (ks *KeyService) SecurityGroups() []SecurityGroupConfig {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	out := make([]SecurityGroupConfig, 0, len(ks.groups))
	for _, g := range ks.groups {
		out = append(out, cloneConfig(g.cfg))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SecurityGroupID < out[j].SecurityGroupID })
	return out
}

func cloneConfig(c SecurityGroupConfig) SecurityGroupConfig {
	c.SecurityGroupFolder = slices.Clone(c.SecurityGroupFolder)
	c.RolePermissions = slices.Clone(c.RolePermissions)
	c.GroupProperties = slices.Clone(c.GroupProperties)
	return c
}

// GetSecurityKeys returns keys of a SecurityGroup with the semantics of
// Part 14 §8.3.2 as open62541 implements them (ua_pubsub_ns0_sks.c):
//
//   - startingTokenID 0 starts at the current key; a known token id starts
//     at that key (past, current or future); an unknown one starts at the
//     oldest key the SKS keeps.
//   - requestedKeyCount is the number of keys after the first; the SKS
//     returns at most the keys it has: a count above MaxFutureKeyCount
//     returns all keys from the first one.
//   - FirstTokenID is the token id of the first key returned, TimeToNextKey
//     the time until the current key changes, KeyLifetime the group's.
//
// It does not authorize the caller, see AuthorizedSecurityKeys. An unknown group
// is Bad_NotFound.
func (ks *KeyService) GetSecurityKeys(securityGroupID string, startingTokenID, requestedKeyCount uint32) (*SecurityKeys, error) {
	now := ks.lock()
	defer ks.mu.Unlock()
	g, ok := ks.groups[securityGroupID]
	if !ok {
		return nil, errGroup(securityGroupID, ua.StatusBadNotFound)
	}
	return ks.keysLocked(g, startingTokenID, requestedKeyCount, now)
}

func (ks *KeyService) keysLocked(g *sksGroup, startingTokenID, requestedKeyCount uint32, now time.Time) (*SecurityKeys, error) {
	if g.withdrawn {
		return nil, fmt.Errorf("SecurityGroup %q: %w", g.cfg.SecurityGroupID, ErrKeysWithdrawn)
	}
	if err := ks.advanceLocked(g, now, false); err != nil {
		return nil, err
	}

	// Without the future keys above MaxFutureKeyCount that a modification of
	// the group leaves.
	entries := g.entries[:min(uint64(len(g.entries)), uint64(g.cur)+1+uint64(g.cfg.MaxFutureKeyCount))]
	start := g.cur
	if startingTokenID != 0 {
		start = 0 // unknown: the oldest key
		for i, e := range entries {
			if e.id == startingTokenID {
				start = i
				break
			}
		}
	}
	count := uint64(requestedKeyCount) + 1
	if requestedKeyCount > g.cfg.MaxFutureKeyCount {
		count = uint64(len(entries))
	}
	end := min(uint64(start)+count, uint64(len(entries)))
	keys := make([][]byte, 0, end-uint64(start))
	for _, e := range entries[start:end] {
		keys = append(keys, slices.Clone(e.key))
	}
	return &SecurityKeys{
		SecurityPolicyURI: g.policy.URI(),
		FirstTokenID:      entries[start].id,
		Keys:              keys,
		TimeToNextKey:     max(g.cfg.KeyLifetime-now.Sub(g.curStart), 0),
		KeyLifetime:       g.cfg.KeyLifetime,
	}, nil
}

// InvalidateKeys replaces the keys of a SecurityGroup (Part 14 §8.4.2): the
// current key and all future keys are invalid, and the new current key has
// the SecurityTokenId after the one of the last of them. The past keys are
// dropped as well ("InvalidateKeys makes all keys invalid immediately",
// §8.4.3). The KeyLifetime of the new current key starts now. A KeyPusher
// pushes the new keys to the push targets of the group. An unknown group is
// Bad_NotFound. The keys are withdrawn before the store is written: none is
// handed out while it runs, nor after it failed (ErrKeysWithdrawn), until
// InvalidateKeys, repeated, writes new ones.
func (ks *KeyService) InvalidateKeys(securityGroupID string) error {
	return ks.rekey(securityGroupID, true, func(g *sksGroup) error {
		last := g.entries[len(g.entries)-1].id
		keys, err := ks.generate(ks.rand, g.policy, NextTokenID(last), uint64(g.cfg.MaxFutureKeyCount)+1)
		if err != nil {
			return err
		}
		g.entries, g.cur, g.withdrawn = keys, 0, false
		return nil
	})
}

// ForceKeyRotation makes the next key of a SecurityGroup its current key
// before the KeyLifetime of the current one ends (Part 14 §8.4.3): "The
// future keys of this SecurityGroup remain valid". The key that was current
// becomes a past key and a new future key is generated, as at a key change
// on time; the KeyLifetime of the new current key starts now. A KeyPusher
// pushes the keys to the push targets of the group. An unknown group is
// Bad_NotFound; one whose keys are withdrawn is ErrKeysWithdrawn (its future
// keys may be invalid: InvalidateKeys gives it new ones).
func (ks *KeyService) ForceKeyRotation(securityGroupID string) error {
	return ks.rekey(securityGroupID, false, func(g *sksGroup) error {
		if g.withdrawn {
			return fmt.Errorf("SecurityGroup %q: %w", securityGroupID, ErrKeysWithdrawn)
		}
		last := g.entries[len(g.entries)-1].id
		keys, err := ks.generate(ks.rand, g.policy, NextTokenID(last), g.toGenerate(1))
		if err != nil {
			return err
		}
		g.rotate(keys, 1)
		return nil
	})
}

// rekey changes the keys of a group with change, starts the KeyLifetime of
// its new current key, and tells the listeners of onRekey.
//
// With withdraw the keys of the group are withdrawn before the write.
func (ks *KeyService) rekey(securityGroupID string, withdraw bool, change func(g *sksGroup) error) error {
	if err := ks.gated(func() error {
		return ks.locked(func() error {
			now := ks.clockAt()
			g, ok := ks.groups[securityGroupID]
			if !ok {
				return fmt.Errorf("pubsub/security: SecurityGroup %q: %w", securityGroupID, ua.StatusBadNotFound)
			}
			// The keys the group has by now: the last one is the last that was
			// handed out.
			if err := ks.advanceLocked(g, now, true); err != nil {
				return err
			}
			n := *g
			if err := change(&n); err != nil {
				return err
			}
			n.curStart = now
			if withdraw {
				g.withdrawn = true
			}
			return ks.putLocked(securityGroupID, &n)
		})
	}); err != nil {
		return err
	}
	ks.tellRekeyed(securityGroupID)
	return nil
}

// locked runs f with ks.mu held. The lock is released with defer: f may call
// the store of OpenKeyService, application code that may panic or end the
// goroutine (runtime.Goexit).
func (ks *KeyService) locked(f func() error) error {
	ks.lock()
	defer ks.mu.Unlock()
	return f()
}

// CurrentTokenID returns the token id of the current key of a group.
func (ks *KeyService) CurrentTokenID(securityGroupID string) (uint32, error) {
	r, err := ks.GetSecurityKeys(securityGroupID, 0, 0)
	if err != nil {
		return 0, err
	}
	return r.FirstTokenID, nil
}

// KeySource returns a KeySource with the keys of a SecurityGroup of the
// KeyService, for publishers and subscribers in the process of the SKS.
// It follows the rotation of the group; once the group is removed it
// returns ErrNoKeys.
func (ks *KeyService) KeySource(securityGroupID string) (KeySource, error) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	g, ok := ks.groups[securityGroupID]
	if !ok {
		return nil, fmt.Errorf("pubsub/security: SecurityGroup %q: %w", securityGroupID, ua.StatusBadNotFound)
	}
	return &serviceSource{ks: ks, id: securityGroupID, policy: g.policy}, nil
}

// advanceLocked rotates the keys of a group for every KeyLifetime elapsed
// since the current key became current: the next key becomes current, a
// new key is generated at the end and the past keys are cut to
// MaxPastKeyCount. A group of the KeyService with a store hands out no key
// after its reservation: with write (the caller has the gate) the store
// holds a new one first; without, a write is started (reserveLaterLocked)
// and ErrStoreBusy returned. Either way the keys do not change until then
// and none is handed out (fail closed): the current one is past its
// KeyLifetime, which a write does not extend. A group whose change is
// being written does not rotate (ErrStoreBusy). Past half of its
// reservation, a group starts a write of a new one.
func (ks *KeyService) advanceLocked(g *sksGroup, now time.Time, write bool) error {
	id := g.cfg.SecurityGroupID
	if now.Sub(g.curStart) < g.cfg.KeyLifetime {
		return nil
	}
	if (ks.frozen[id] || ks.freezeAll) && ks.groups[id] == g {
		return fmt.Errorf("pubsub/security: SecurityGroup %q: its current key is past its KeyLifetime while its change is written: %w", id, ErrStoreBusy)
	}
	n := *g
	if err := ks.rotateLocked(&n, now); err != nil {
		return err
	}
	live := ks.store != nil && ks.groups[id] == g
	if live && tokenDistance(g.last(), n.last()) > tokenDistance(g.last(), g.reserved) {
		if !write {
			ks.reserveLaterLocked()
			return fmt.Errorf("pubsub/security: SecurityGroup %q: no SecurityTokenId is reserved for its next key: %w", id, ErrStoreBusy)
		}
		groups := maps.Clone(ks.groups)
		groups[id] = &n
		// A change may have copied other groups already: none rotates
		// while it writes.
		ks.freezeAll = true
		err := ks.storeLocked(groups, ks.removedAfter(groups))
		ks.freezeAll = false
		if err != nil {
			return err
		}
	}
	// The fields rotation changes: cfg is read without the lock.
	g.entries, g.cur, g.curStart, g.reserved = n.entries, n.cur, n.curStart, n.reserved
	if live && !write && tokenDistance(g.last(), g.reserved) < ks.reserve/2 {
		ks.reserveLaterLocked()
	}
	return nil
}

// rotateLocked is advanceLocked without the reservation.
func (ks *KeyService) rotateLocked(g *sksGroup, now time.Time) error {
	life := g.cfg.KeyLifetime
	elapsed := now.Sub(g.curStart)
	if elapsed < life {
		return nil
	}
	n := uint64(elapsed / life)
	window := uint64(g.cfg.MaxPastKeyCount) + max(uint64(g.cfg.MaxFutureKeyCount), g.future()) + 1
	// Generate the keys first so that a failure leaves the group as it
	// was. If every key the group had is past its use, start afresh at the
	// token id the rotation has reached.
	fresh, next := g.toGenerate(n), NextTokenID(g.entries[len(g.entries)-1].id)
	if n >= window {
		fresh, next = uint64(g.cfg.MaxFutureKeyCount)+1, advanceTokenID(g.entries[g.cur].id, n)
	}
	keys, err := ks.generate(ks.rand, g.policy, next, fresh)
	if err != nil {
		return err
	}
	// time.Duration(n)*life cannot overflow: it is at most elapsed.
	g.curStart = g.curStart.Add(time.Duration(n) * life)
	if n >= window {
		g.entries, g.cur = keys, 0
		return nil
	}
	g.rotate(keys, int(n)) // less than window
	return nil
}

// future is the number of future keys of g.
func (g *sksGroup) future() uint64 { return uint64(len(g.entries) - g.cur - 1) }

// toGenerate is the number of keys to generate for n key changes: as many, but
// for the future keys above MaxFutureKeyCount.
func (g *sksGroup) toGenerate(n uint64) uint64 {
	have, limit := g.future(), uint64(g.cfg.MaxFutureKeyCount)
	if have <= limit {
		return n
	}
	return n - min(n, have-limit)
}

// rotate makes the key n after the current one the current key, with keys as
// the last future keys, and cuts the past keys to MaxPastKeyCount.
func (g *sksGroup) rotate(keys []sksKey, n int) {
	g.entries = append(g.entries, keys...)
	g.cur += n
	if drop := g.cur - int(min(uint64(g.cfg.MaxPastKeyCount), math.MaxInt32)); drop > 0 {
		g.entries = append([]sksKey(nil), g.entries[drop:]...)
		g.cur -= drop
	}
}

// generate returns n new keys with the token ids from id on, from r: ks.rand
// under mu, ks.src without it.
func (ks *KeyService) generate(r io.Reader, policy Policy, id uint32, n uint64) ([]sksKey, error) {
	keys := make([]sksKey, 0, n)
	for range n {
		k, err := GenerateKey(policy, r)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", err, ua.StatusBadInternalError)
		}
		keys = append(keys, sksKey{id: id, key: k})
		id = NextTokenID(id)
	}
	return keys, nil
}

// serviceSource is the KeySource of a group of a KeyService.
type serviceSource struct {
	ks *KeyService
	id string
	// policy is that of the group when it was there last, under ks.mu.
	policy Policy
}

// Policy is that of the SecurityGroup now: a modification of the group may
// change it (Part 14 §6.2.12.2).
func (s *serviceSource) Policy() Policy {
	s.ks.mu.Lock()
	defer s.ks.mu.Unlock()
	if g, ok := s.ks.groups[s.id]; ok {
		s.policy = g.policy
	}
	return s.policy
}

func (s *serviceSource) CurrentKeys() (*Keys, error) {
	r, err := s.ks.GetSecurityKeys(s.id, 0, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNoKeys, err)
	}
	// The policy checks the length of the key, if it was modified meanwhile.
	return s.Policy().SplitKey(r.FirstTokenID, r.Keys[0])
}

func (s *serviceSource) KeysForToken(tokenID uint32) (*Keys, error) {
	now := s.ks.lock()
	defer s.ks.mu.Unlock()
	g, ok := s.ks.groups[s.id]
	if !ok {
		return nil, fmt.Errorf("%w: security group %q removed", ErrNoKeys, s.id)
	}
	if g.withdrawn {
		return nil, fmt.Errorf("SecurityGroup %q: %w", s.id, ErrKeysWithdrawn)
	}
	if err := s.ks.advanceLocked(g, now, false); err != nil {
		return nil, err
	}
	for _, e := range g.entries {
		if e.id == tokenID && tokenID != 0 {
			return g.policy.SplitKey(e.id, e.key)
		}
	}
	return nil, fmt.Errorf("%w: token %d of security group %q", ErrNoKeys, tokenID, s.id)
}

// lock reads the clock, then takes mu; it returns the time read.
//
// When keys were generated since the last seed of the key source, a new
// seed is read from the random source of the application first, also
// without the lock.
func (ks *KeyService) lock() time.Time {
	pr := ks.prepare()
	ks.mu.Lock()
	ks.at.Store(&pr.t)
	ks.applyLocked(pr)
	return pr.t
}

// prepared is what lock reads from the application before mu.
type prepared struct {
	t      time.Time
	reseed bool
	seed   []byte
	err    error
}

// prepare reads the clock, and a seed when keys were generated since the
// last one, with no lock of the KeyService held.
func (ks *KeyService) prepare() prepared {
	pr := prepared{t: ks.now()}
	if ks.rand.used.Load() {
		pr.reseed = true
		pr.seed, pr.err = readSeed(ks.src)
	}
	return pr
}

// applyLocked seeds the key source with what prepare read.
func (ks *KeyService) applyLocked(pr prepared) {
	if pr.reseed {
		ks.rand.reseed(pr.seed, pr.err)
	}
}

// advanceAt makes t the time for the code under mu unless a later reading
// is there (KeyPusher.lock, which does not hold mu).
func (ks *KeyService) advanceAt(t time.Time) {
	for {
		old := ks.at.Load()
		if !t.After(*old) || ks.at.CompareAndSwap(old, &t) {
			return
		}
	}
}

// clockAt is the time for the code under mu: the reading of the lock that
// holds it, stored once mu is taken, so that a goroutine that read the
// clock and waits for mu does not change the time of the holder.
func (ks *KeyService) clockAt() time.Time {
	return *ks.at.Load()
}
