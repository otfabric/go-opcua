// SPDX-License-Identifier: MIT

package security

import (
	"errors"
	"fmt"
	"io"
	"math"
	"sync"
	"time"

	"github.com/otfabric/go-opcua/ua"
)

// DefaultMaxPastKeys is the number of past keys a KeyRing keeps by default
// to decrypt messages that were in flight during a key change.
const DefaultMaxPastKeys = 2

// ErrPolicyMismatch is returned when keys are offered for a SecurityGroup
// with another security policy (Bad_SecurityPolicyRejected).
var ErrPolicyMismatch = fmt.Errorf("pubsub/security: security policy mismatch: %w", ua.StatusBadSecurityPolicyRejected)

// NextTokenID returns the security token id following id. Token ids wrap
// around from 0xFFFFFFFF to 1: 0 is not a valid token id (Part 14 §8.3.2,
// open62541 UA_PubSubKeyStorage_addSecurityKeys).
func NextTokenID(id uint32) uint32 {
	id++
	if id == 0 {
		id = 1
	}
	return id
}

// tokenIDs is the number of valid token ids, 1 .. 0xFFFFFFFF.
const tokenIDs = 1<<32 - 1

// advanceTokenID returns the token id n positions after id (id != 0).
func advanceTokenID(id uint32, n uint64) uint32 {
	return uint32((uint64(id-1)+n%tokenIDs)%tokenIDs) + 1
}

// tokenDistance returns how many positions to is after from (both != 0),
// within one cycle of the token ids.
func tokenDistance(from, to uint32) uint64 {
	return (uint64(to) + tokenIDs - uint64(from)) % tokenIDs
}

// Option configures a KeyRing or a KeyService. Options that do not apply
// to the value being built are ignored.
type Option func(*options)

type options struct {
	now         func() time.Time
	maxPastKeys int
	rand        io.Reader
	authorizer  Authorizer
	maxGroups   int
	maxKeyBytes int64
	maxFolders  int // SecurityGroupFolders
	maxTargets  int
	maxTFolders int // push target folders
	reserve     int // WithReservedTokenIDs
	storeWait   time.Duration
	// appClock, appRand: WithClock, WithRandom gave application code.
	appClock, appRand bool
}

func buildOptions(opts []Option) options {
	o := options{now: time.Now, maxPastKeys: DefaultMaxPastKeys, maxGroups: DefaultMaxSecurityGroups, maxKeyBytes: DefaultMaxKeyBytes,
		maxFolders: DefaultMaxSecurityGroupFolders, maxTargets: DefaultMaxPushTargets, maxTFolders: DefaultMaxPushTargetFolders,
		reserve: DefaultReservedTokenIDs, storeWait: DefaultStoreWait}
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	return o
}

// DefaultReservedTokenIDs is the number of SecurityTokenIds a KeyService of
// OpenKeyService reserves in its store after the last one it has, without
// WithReservedTokenIDs.
const DefaultReservedTokenIDs = 64

// WithReservedTokenIDs sets how many SecurityTokenIds after the last key of
// a SecurityGroup a KeyService of OpenKeyService reserves in its store: the
// key changes on time within them need no write, and a restart starts after
// them (Part 14 §8.3.2). Values below 1 select DefaultReservedTokenIDs;
// values above MaxReservedTokenIDs select that.
func WithReservedTokenIDs(n int) Option {
	return func(o *options) { o.reserve = min(n, MaxReservedTokenIDs) }
}

// MaxReservedTokenIDs is the most SecurityTokenIds WithReservedTokenIDs
// reserves.
const MaxReservedTokenIDs = 1 << 20

// DefaultStoreWait is how long a change of a KeyService waits by default for
// the write of a store that another change makes (WithStoreWait).
const DefaultStoreWait = 10 * time.Second

// WithStoreWait sets how long a change of the SecurityGroups or push targets
// waits for the write of a store another change makes before it fails with
// ErrStoreBusy (default DefaultStoreWait); d <= 0 is the default. The writes
// are made one at a time, without the locks of the KeyService: the store
// may call the KeyService, whose changes then fail with ErrStoreBusy.
func WithStoreWait(d time.Duration) Option {
	return func(o *options) {
		if d <= 0 {
			d = DefaultStoreWait
		}
		o.storeWait = d
	}
}

// WithClock sets the clock of the key rotation (tests use a fake clock).
func WithClock(now func() time.Time) Option {
	return func(o *options) {
		if now != nil {
			o.now, o.appClock = now, true
		}
	}
}

// WithMaxPastKeys sets how many keys before the current one a KeyRing
// keeps (default DefaultMaxPastKeys). Negative values are treated as 0.
func WithMaxPastKeys(n int) Option {
	return func(o *options) { o.maxPastKeys = max(n, 0) }
}

// WithRandom sets the source of key material of a KeyService (default
// crypto/rand).
func WithRandom(r io.Reader) Option {
	return func(o *options) { o.rand, o.appRand = r, r != nil }
}

// WithAuthorizer sets the Authorizer of a KeyService (default
// DefaultAuthorizer).
func WithAuthorizer(a Authorizer) Option {
	return func(o *options) { o.authorizer = a }
}

// WithMaxSecurityGroups sets the number of SecurityGroups a KeyService keeps
// at most (default DefaultMaxSecurityGroups); n <= 0 is the default.
// AddSecurityGroup and UpdateConfiguration refuse a SecurityGroup above it
// with ErrSecurityGroupLimit. math.MaxInt sets no limit but that of
// WithMaxKeyBytes.
func WithMaxSecurityGroups(n int) Option {
	return func(o *options) { o.maxGroups = orDefault(n, DefaultMaxSecurityGroups) }
}

// WithMaxKeyBytes sets the key material and configuration, in bytes, the
// SecurityGroups of a KeyService keep at most together (default
// DefaultMaxKeyBytes); n <= 0 is the default. A SecurityGroup counts for the
// most keys it keeps, MaxPastKeyCount + 1 + MaxFutureKeyCount, times the
// KeyLength of its SecurityPolicy (68 bytes for PubSub-Aes256-CTR, 52 for
// PubSub-Aes128-CTR), for the future keys above a smaller MaxFutureKeyCount
// that a modification left, and for its configuration: the bytes of its
// SecurityGroupId and SecurityGroupFolder names, and of its RolePermissions
// and GroupProperties encoded. The memory of the keys is about twice their key
// material. AddSecurityGroup and UpdateConfiguration refuse a SecurityGroup,
// or a modification of one, above it with ErrSecurityGroupLimit.
// math.MaxInt64 sets no limit but that of WithMaxSecurityGroups.
func WithMaxKeyBytes(n int64) Option {
	return func(o *options) {
		if n <= 0 {
			n = DefaultMaxKeyBytes
		}
		o.maxKeyBytes = n
	}
}

// WithMaxSecurityGroupFolders sets the number of SecurityGroupFolders the
// server of a KeyService (server.Server.EnableSecurityKeyService) keeps at
// most (default DefaultMaxSecurityGroupFolders); n <= 0 is the default.
// Every folder counts, also those made for the SecurityGroupFolder of a
// SecurityGroup, which are not refused; the Method AddSecurityGroupFolder
// above it is Bad_ResourceUnavailable. math.MaxInt sets no limit.
func WithMaxSecurityGroupFolders(n int) Option {
	return func(o *options) { o.maxFolders = orDefault(n, DefaultMaxSecurityGroupFolders) }
}

// WithMaxPushTargets sets the number of push targets each KeyPusher of a
// KeyService keeps at most (default DefaultMaxPushTargets); n <= 0 is the
// default. AddPushTarget and UpdateConfiguration above it refuse with
// ErrPushTargetLimit. math.MaxInt sets no limit.
func WithMaxPushTargets(n int) Option {
	return func(o *options) { o.maxTargets = orDefault(n, DefaultMaxPushTargets) }
}

// WithMaxPushTargetFolders sets the number of push target folders each
// KeyPusher of a KeyService keeps at most (default
// DefaultMaxPushTargetFolders); n <= 0 is the default. Every folder of a
// path counts. AddFolder, and AddPushTarget and UpdateConfiguration with a
// target in a new folder, above it refuse with ErrPushTargetLimit.
// math.MaxInt sets no limit.
func WithMaxPushTargetFolders(n int) Option {
	return func(o *options) { o.maxTFolders = orDefault(n, DefaultMaxPushTargetFolders) }
}

func orDefault(n, def int) int {
	if n <= 0 {
		return def
	}
	return n
}

type ringEntry struct {
	keys *Keys
	raw  []byte
	// until is when the key, no longer current, may not be used any more;
	// zero: the key did not expire, or has no lifetime.
	until time.Time
}

// expired reports whether the two KeyLifetimes after the expiry of the key
// are over.
func (e *ringEntry) expired(now time.Time) bool {
	return !e.until.IsZero() && !now.Before(e.until)
}

// KeyRing holds the keys of one SecurityGroup as a Publisher or Subscriber
// receives them from an SKS (GetSecurityKeys) or has them pushed
// (SetSecurityKeys): the current key, the future keys and a few past keys,
// by token id. It moves to the next key every KeyLifetime, measured from
// the TimeToNextKey of the last SetKeys. When it runs out of future keys
// it keeps using the last one, Stale reports it, for two KeyLifetimes after
// that expired; then it returns ErrKeyExpired until SetKeys gives it keys:
// "If the last available key expires and the Publisher does not receive a
// new key in two times the KeyLifetime it shall go into Error state and
// shall stop sending messages secured with the expired key. If a Subscriber
// receives messages for a key longer than two times the KeyLifetime it
// shall stop processing messages with the expired key" (Part 14 §6.2.12.2
// Table 89). The two KeyLifetimes of both count from the expiry of the key:
// a Subscriber processes what a Publisher may still send. Keys without a
// KeyLifetime do not expire.
//
// KeyRing implements KeySource and is safe for concurrent use.
type KeyRing struct {
	groupID string
	policy  Policy
	now     func() time.Time
	maxPast int
	// native: no clock of the application (keysrc).
	native bool

	mu       sync.Mutex
	entries  []ringEntry
	cur      int       // index of the current key; meaningless if entries is empty
	next     time.Time // time of the next key change; zero: no rotation
	lifetime time.Duration
	stale    bool // a key change was due but there was no future key
	updated  chan struct{}
}

var _ KeySource = (*KeyRing)(nil)

// NewKeyRing returns an empty KeyRing for a SecurityGroup with the given
// policy. Options: WithClock, WithMaxPastKeys.
func NewKeyRing(securityGroupID string, policy Policy, opts ...Option) *KeyRing {
	o := buildOptions(opts)
	return &KeyRing{
		groupID: securityGroupID,
		policy:  policy,
		now:     o.now,
		maxPast: o.maxPastKeys,
		native:  !o.appClock,
		updated: make(chan struct{}),
	}
}

// SecurityGroupID is the id of the SecurityGroup of the ring.
func (r *KeyRing) SecurityGroupID() string { return r.groupID }

// Policy is the security policy of the SecurityGroup.
func (r *KeyRing) Policy() Policy { return r.policy }

// SetKeys installs keys as returned by GetSecurityKeys or pushed with
// SetSecurityKeys: keys[0] is the key of firstTokenID and becomes the
// current key, keys[i] has token id firstTokenID+i (wrapping around to 1).
// The current key changes after timeToNextKey (keyLifetime if not
// positive) and then every keyLifetime; a keyLifetime of zero disables
// rotation. A firstTokenID the ring holds continues its list: the keys
// before it are kept as past keys, up to the configured maximum. "If the
// FirstTokenId is unknown, the existing list shall be discarded and
// replaced" (Part 14 §8.3.2; §9.1.3.3 for the CurrentTokenId): the keys of
// an SKS that invalidated the earlier ones (§8.4.2) are such a list.
func (r *KeyRing) SetKeys(policyURI string, firstTokenID uint32, keys [][]byte, timeToNextKey, keyLifetime time.Duration) error {
	return r.setKeys(policyURI, firstTokenID, keys, timeToNextKey, keyLifetime, false)
}

// ReplaceKeys is SetKeys that discards the existing list, whether or not the ring
// holds firstTokenID: for the keys of another SKS, whose token ids have nothing to do
// with those before. Keys that are refused leave the ring as it is.
func (r *KeyRing) ReplaceKeys(policyURI string, firstTokenID uint32, keys [][]byte, timeToNextKey, keyLifetime time.Duration) error {
	return r.setKeys(policyURI, firstTokenID, keys, timeToNextKey, keyLifetime, true)
}

func (r *KeyRing) setKeys(policyURI string, firstTokenID uint32, keys [][]byte, timeToNextKey, keyLifetime time.Duration, replace bool) error {
	if policyURI != r.policy.URI() {
		return fmt.Errorf("%w: got %q, want %q", ErrPolicyMismatch, policyURI, r.policy.URI())
	}
	if firstTokenID == 0 {
		return fmt.Errorf("pubsub/security: token id 0 is invalid: %w", ua.StatusBadInvalidArgument)
	}
	if len(keys) == 0 {
		return fmt.Errorf("pubsub/security: no keys: %w", ua.StatusBadInvalidArgument)
	}
	fresh := make([]ringEntry, 0, len(keys))
	id := firstTokenID
	for i, k := range keys {
		split, err := r.policy.SplitKey(id, k)
		if err != nil {
			return fmt.Errorf("key %d: %w: %w", i, err, ua.StatusBadSecurityChecksFailed)
		}
		fresh = append(fresh, ringEntry{keys: split, raw: split.raw()})
		id = NextTokenID(id)
	}

	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.advanceLocked(now)

	// Keep the keys before the new current key if the ring has it; else the
	// list is replaced.
	var past []ringEntry
	if j := r.indexLocked(firstTokenID); j >= 0 && !replace {
		past = r.entries[:j]
	}
	newIDs := make(map[uint32]bool, len(fresh))
	for _, e := range fresh {
		newIDs[e.keys.TokenID] = true
	}
	entries := make([]ringEntry, 0, len(past)+len(fresh))
	for _, e := range past {
		if !newIDs[e.keys.TokenID] {
			r.expireLocked(&e, now) // of the lifetime it was received with
			entries = append(entries, e)
		}
	}
	r.cur = len(entries)
	r.entries = append(entries, fresh...)
	r.pruneLocked()

	r.lifetime = max(keyLifetime, 0)
	if timeToNextKey <= 0 {
		timeToNextKey = r.lifetime
	}
	r.next = time.Time{}
	if r.lifetime > 0 {
		r.next = now.Add(timeToNextKey)
	}
	r.stale = false
	close(r.updated)
	r.updated = make(chan struct{})
	return nil
}

// Updated returns a channel that is closed at the next SetKeys.
func (r *KeyRing) Updated() <-chan struct{} {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.updated
}

// CurrentKeys returns the keys to secure outgoing messages with, ErrNoKeys
// if the ring is empty or ErrKeyExpired if its last key expired more than
// two KeyLifetimes ago.
func (r *KeyRing) CurrentKeys() (*Keys, error) {
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.advanceLocked(now)
	if len(r.entries) == 0 {
		return nil, ErrNoKeys
	}
	e := &r.entries[r.cur]
	if e.expired(now) {
		return nil, fmt.Errorf("%w: token %d of security group %q", ErrKeyExpired, e.keys.TokenID, r.groupID)
	}
	return e.keys, nil
}

// KeysForToken returns the keys of a token the ring holds (past, current or
// future), ErrKeyExpired for one that expired more than two KeyLifetimes ago,
// or ErrNoKeys.
func (r *KeyRing) KeysForToken(tokenID uint32) (*Keys, error) {
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.advanceLocked(now)
	if i := r.indexLocked(tokenID); i >= 0 && tokenID != 0 {
		if r.entries[i].expired(now) {
			return nil, fmt.Errorf("%w: token %d of security group %q", ErrKeyExpired, tokenID, r.groupID)
		}
		return r.entries[i].keys, nil
	}
	return nil, fmt.Errorf("%w: token %d of security group %q", ErrNoKeys, tokenID, r.groupID)
}

// CurrentTokenID is the token id of the current key, also if it expired; 0
// if the ring is empty.
func (r *KeyRing) CurrentTokenID() uint32 {
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.advanceLocked(now)
	if len(r.entries) == 0 {
		return 0
	}
	return r.entries[r.cur].keys.TokenID
}

// TokenIDs returns the token ids the ring holds, oldest first.
func (r *KeyRing) TokenIDs() []uint32 {
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.advanceLocked(now)
	ids := make([]uint32, len(r.entries))
	for i, e := range r.entries {
		ids[i] = e.keys.TokenID
	}
	return ids
}

// FutureKeyCount is the number of keys after the current one.
func (r *KeyRing) FutureKeyCount() int {
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.advanceLocked(now)
	if len(r.entries) == 0 {
		return 0
	}
	return len(r.entries) - r.cur - 1
}

// TimeToNextKey is the time until the current key changes; 0 if rotation
// is disabled or the ring is empty.
func (r *KeyRing) TimeToNextKey() time.Duration {
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.advanceLocked(now)
	if r.next.IsZero() {
		return 0
	}
	return max(r.next.Sub(now), 0)
}

// KeyLifetime is the lifetime of a key of the last SetKeys.
func (r *KeyRing) KeyLifetime() time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lifetime
}

// Stale reports whether a key change was due while the ring had no future
// key: the current key is used beyond its lifetime, for up to two more.
func (r *KeyRing) Stale() bool {
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.advanceLocked(now)
	return r.stale
}

func (r *KeyRing) indexLocked(tokenID uint32) int {
	for i, e := range r.entries {
		if e.keys.TokenID == tokenID {
			return i
		}
	}
	return -1
}

// advanceLocked moves the current key forward for every key change due at
// now.
func (r *KeyRing) advanceLocked(now time.Time) {
	if r.next.IsZero() || r.lifetime <= 0 || now.Before(r.next) || len(r.entries) == 0 {
		return
	}
	n := uint64(now.Sub(r.next)/r.lifetime) + 1
	at := r.next
	r.next = r.next.Add(time.Duration(n) * r.lifetime)
	avail := uint64(len(r.entries) - 1 - r.cur)
	if n > avail {
		r.expireLocked(&r.entries[len(r.entries)-1], at.Add(time.Duration(avail)*r.lifetime))
		r.stale = true
		n = avail
	}
	for range n {
		r.expireLocked(&r.entries[r.cur], at)
		at = at.Add(r.lifetime)
		r.cur++
	}
	r.pruneLocked()
}

// expireLocked notes that the key of e expired at the given time, unless it
// did before.
func (r *KeyRing) expireLocked(e *ringEntry, at time.Time) {
	if e.until.IsZero() && r.lifetime > 0 && r.lifetime <= math.MaxInt64/2 {
		e.until = at.Add(2 * r.lifetime)
	}
}

func (r *KeyRing) pruneLocked() {
	if drop := r.cur - r.maxPast; drop > 0 {
		r.entries = append([]ringEntry(nil), r.entries[drop:]...)
		r.cur -= drop
	}
}

// raw returns the SKS key the Keys were split from.
func (k *Keys) raw() []byte {
	b := make([]byte, 0, len(k.SigningKey)+len(k.EncryptingKey)+len(k.KeyNonce))
	b = append(b, k.SigningKey...)
	b = append(b, k.EncryptingKey...)
	return append(b, k.KeyNonce...)
}

// KeyRings is a registry of the KeyRings of a process by SecurityGroupId,
// for example the push targets of SetSecurityKeys. It is safe for
// concurrent use.
type KeyRings struct {
	mu    sync.RWMutex
	rings map[string]*KeyRing
}

// Add registers a ring under its SecurityGroupId, replacing a previous one.
func (k *KeyRings) Add(r *KeyRing) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.rings == nil {
		k.rings = make(map[string]*KeyRing)
	}
	k.rings[r.SecurityGroupID()] = r
}

// Get returns the ring of a SecurityGroupId.
func (k *KeyRings) Get(securityGroupID string) (*KeyRing, bool) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	r, ok := k.rings[securityGroupID]
	return r, ok
}

// Remove unregisters the ring of a SecurityGroupId.
func (k *KeyRings) Remove(securityGroupID string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.rings, securityGroupID)
}

// StatusCode returns the OPC UA status code carried by err: the
// ua.StatusCode it wraps, StatusOK for nil, Bad_NotFound for ErrNoKeys,
// Bad_SecurityChecksFailed for ErrSignature and ErrInvalidKey and
// Bad_SecurityPolicyRejected for ErrUnknownPolicy; Bad_InternalError
// otherwise.
func StatusCode(err error) ua.StatusCode {
	if err == nil {
		return ua.StatusOK
	}
	var sc ua.StatusCode
	switch {
	case errors.As(err, &sc):
		return sc
	case errors.Is(err, ErrNoKeys):
		return ua.StatusBadNotFound
	case errors.Is(err, ErrSignature), errors.Is(err, ErrInvalidKey):
		return ua.StatusBadSecurityChecksFailed
	case errors.Is(err, ErrUnknownPolicy):
		return ua.StatusBadSecurityPolicyRejected
	}
	return ua.StatusBadInternalError
}
