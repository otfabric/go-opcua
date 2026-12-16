// SPDX-License-Identifier: MIT

package security

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/otfabric/go-opcua/ua"
)

// ErrConfigurationChanged reports that SecurityGroups or push targets changed
// after KeyService.UpdateConfiguration changed them, which its undo therefore
// does not undo. It wraps Bad_InvalidState.
var ErrConfigurationChanged = fmt.Errorf("pubsub/security: the configuration changed after the update: %w", ua.StatusBadInvalidState)

// ConfigurationUpdate is a change of the SecurityGroups of a KeyService and
// the push targets of its KeyPusher that is made as a whole: "Add, modify and
// remove operations for all PubSub configuration elements including DataSets
// and security key exchange configuration can be executed in one atomic write
// operation" (Part 14 §9.1.2). The removals come first; what is removed may be
// added again, as a new element.
type ConfigurationUpdate struct {
	// RemoveGroups are the SecurityGroupIds of SecurityGroups to remove. They
	// are disconnected from every push target, except those AddTargets and
	// ModifyTargets connect a new SecurityGroup of that id to.
	RemoveGroups []string
	AddGroups    []SecurityGroupConfig
	// ModifyGroups replace the configuration of SecurityGroups. "If the
	// SecurityPolicyUri or the KeyLifetime of an existing SecurityGroup are
	// modified, all existing keys of the SecurityGroup are invalidated" (Part
	// 14 §6.2.12.2), as by InvalidateKeys. Future keys above a smaller
	// MaxFutureKeyCount are not handed out any more, and become current in
	// their turn.
	ModifyGroups []SecurityGroupConfig
	// RemoveTargets are the ApplicationUris of push targets to remove.
	RemoveTargets []string
	// AddTargets and ModifyTargets are connected to their SecurityGroups and
	// to no others; the keys of all of them are pushed: "The first push is
	// started at the time a SecurityGroup is assigned to the
	// PubSubKeyPushTarget" (§8.6.2). A modified target with another
	// configuration is removed and a new one is added (§8.6.1).
	AddTargets    []StoredTarget
	ModifyTargets []StoredTarget
}

// CheckSecurityGroup returns the error AddSecurityGroup has for cfg, whatever
// SecurityGroups there are.
func CheckSecurityGroup(cfg SecurityGroupConfig) error {
	_, err := cfg.check()
	return err
}

// CheckPushTarget returns the error AddPushTarget has for t, whatever push
// targets there are.
func (p *KeyPusher) CheckPushTarget(t PushTarget) error {
	return t.check(p.cfg.UserTokenTypes)
}

// UpdateConfiguration makes u, all or nothing, in one write of each store:
// the SecurityGroups first, which are written back when the push targets are
// refused; the error has both when that is refused too. After an error of a
// store SettleUpdate, or the next change, stores them.
// p is a KeyPusher of ks, which u needs to change push targets; a KeyPusher
// other than p follows as it follows RemoveSecurityGroup.
//
// The errors are those of the functions that make one change: Bad_NotFound for
// a SecurityGroup or push target that is not there, Bad_NodeIdExists for one
// that is there already, and those of CheckSecurityGroup and CheckPushTarget.
//
// undo makes the changes undone, as another update: a SecurityGroup that was
// removed comes back with new keys, whose SecurityTokenIds follow those it had,
// and the folders that were made for a push target stay. It returns ErrConfigurationChanged, and changes nothing, when what u changed
// was changed again.
func (ks *KeyService) UpdateConfiguration(p *KeyPusher, u ConfigurationUpdate) (undo func() error, err error) {
	if p != nil && p.ks != ks {
		return nil, errOtherPusher
	}
	releaseGates, err := ks.acquireWith(p)
	if err != nil {
		return nil, err
	}
	released := false
	defer func() {
		if !released {
			releaseGates()
		}
	}()
	p, ch, unlock, err := ks.planUpdate(p, u, true)
	if err != nil {
		return nil, err
	}
	done, err := func() (*madeChange, error) {
		defer unlock()
		return ks.commitLocked(p, ch)
	}()
	if err != nil {
		return nil, err
	}
	released = true
	releaseGates()
	ks.tell(p, ch, done)
	return func() error { return ks.undoUpdate(p, ch, done) }, nil
}

// CheckUpdate returns the error UpdateConfiguration has for u before it makes
// and stores it, and changes nothing: a caller that makes u as a part of more
// prepares it with this.
func (ks *KeyService) CheckUpdate(p *KeyPusher, u ConfigurationUpdate) error {
	_, _, unlock, err := ks.planUpdate(p, u, false)
	if err == nil {
		unlock()
	}
	return err
}

// SettleUpdate writes the SecurityGroups and the push targets of p, nil for
// none, to their stores again after a change that a store refused or did not
// return from (a panic or runtime.Goexit): an UpdateConfiguration, the undo of
// one, or a change of a SecurityGroup or push target alone. Which state the
// store holds then is not known. It does nothing when all were written since.
func (ks *KeyService) SettleUpdate(p *KeyPusher) error {
	if p != nil && p.ks != ks {
		return errOtherPusher
	}
	releaseGates, err := ks.acquireWith(p)
	if err != nil {
		return err
	}
	defer releaseGates()
	defer ks.lockGated(p)()
	if err := ks.settledLocked(); err != nil {
		return err
	}
	if p != nil && p.behind {
		return p.storeLocked(p.folders, nil)
	}
	return nil
}

// planUpdate plans u with the KeyPusher p, nil if it has no part in it, and
// returns with both locked unless it fails. With write the caller has the
// gate and makes the plan: a key change on time may write the store.
func (ks *KeyService) planUpdate(p *KeyPusher, u ConfigurationUpdate, write bool) (_ *KeyPusher, _ *change, unlock func(), _ error) {
	if p != nil && p.ks != ks {
		return nil, nil, nil, errOtherPusher
	}
	if p == nil && len(u.RemoveTargets)+len(u.AddTargets)+len(u.ModifyTargets) > 0 {
		return nil, nil, nil, fmt.Errorf("pubsub/security: push targets without a KeyPusher: %w", ua.StatusBadNotSupported)
	}
	lock := ks.lockWith
	if write {
		lock = ks.lockGated
	}
	release := lock(p)
	// Released with defer unless the plan is returned: the plan generates
	// keys with the clock and the random source of the options.
	planned := false
	defer func() {
		if !planned {
			release()
		}
	}()
	if p != nil && p.closed {
		if len(u.RemoveTargets)+len(u.AddTargets)+len(u.ModifyTargets) > 0 {
			return nil, nil, nil, ErrPusherClosed
		}
		p = nil // it has no part in the change of SecurityGroups any more
	}
	ch, err := ks.planLocked(p, u, write)
	if err != nil {
		return nil, nil, nil, err
	}
	planned = true
	return p, ch, release, nil
}

var errOtherPusher = fmt.Errorf("pubsub/security: the KeyPusher is of another KeyService: %w", ua.StatusBadInvalidArgument)

// lockGated is lockWith in a change that has the gates of acquireWith: the
// stores are called without both locks (KeyService.unlocked,
// KeyPusher.unlocked).
func (ks *KeyService) lockGated(p *KeyPusher) func() {
	unlock := ks.lockWith(p)
	if p == nil {
		return unlock
	}
	ks.heldP, p.withKS = p, true
	return func() {
		ks.heldP, p.withKS = nil, false
		unlock()
	}
}

// lockWith locks p, unless it is nil, and ks, in this order.
func (ks *KeyService) lockWith(p *KeyPusher) (unlock func()) {
	if p != nil {
		pr := ks.prepare() // the clock and the seed, before both locks
		p.mu.Lock()
		ks.mu.Lock()
		ks.applyLocked(pr)
	} else {
		ks.lock()
	}
	return func() {
		ks.mu.Unlock()
		if p != nil {
			p.mu.Unlock()
		}
	}
}

// change is what an update makes of SecurityGroups and push targets: nil
// removes one.
type change struct {
	groups  map[string]*sksGroup
	targets map[string]*StoredTarget
	// replaced are the SecurityGroups that are removed and added again,
	// rekeyed those whose keys are invalidated.
	replaced, rekeyed map[string]bool
	// push are the targets all keys are pushed to.
	push map[string]bool
}

func newChange() *change {
	return &change{
		groups: map[string]*sksGroup{}, targets: map[string]*StoredTarget{},
		replaced: map[string]bool{}, rekeyed: map[string]bool{}, push: map[string]bool{},
	}
}

// madeChange is what a change replaced: nil for what was not there.
type madeChange struct {
	groups  map[string]*sksGroup
	targets map[string]*StoredTarget
}

func errGroup(id string, sc ua.StatusCode) error {
	return fmt.Errorf("pubsub/security: SecurityGroup %q: %w", id, sc)
}

func errTarget(uri string, sc ua.StatusCode) error {
	return fmt.Errorf("pubsub/security: push target %q: %w", uri, sc)
}

// storedTarget returns the target with an ApplicationUri, nil if there is none.
func (p *KeyPusher) storedTargetLocked(uri string) *StoredTarget {
	t, ok := p.targets[uri]
	if !ok {
		return nil
	}
	return t.stored()
}

func (ks *KeyService) planLocked(p *KeyPusher, u ConfigurationUpdate, write bool) (*change, error) {
	ch, now := newChange(), ks.clockAt()
	group := func(id string) *sksGroup {
		if g, ok := ch.groups[id]; ok {
			return g
		}
		return ks.groups[id]
	}
	// used is what the SecurityGroups count for after each step, checked
	// against the limits before keys are generated.
	before := ks.usageLocked()
	used := before
	for _, id := range u.RemoveGroups {
		g := group(id)
		if g == nil {
			return nil, errGroup(id, ua.StatusBadNotFound)
		}
		used = used.sub(g.usage())
		ch.groups[id] = nil
	}
	if err := ks.admitRemovalsLocked(len(u.RemoveGroups)); err != nil {
		return nil, err
	}
	for _, cfg := range u.AddGroups {
		id := cfg.SecurityGroupID
		if group(id) != nil {
			return nil, errGroup(id, ua.StatusBadNodeIDExists)
		}
		policy, err := cfg.check()
		if err != nil {
			return nil, err
		}
		next := used.add(cost(&cfg, policy, 0))
		if err := ks.admitLocked(before, next); err != nil {
			return nil, err
		}
		used = next
		g, err := ks.newGroup(cfg, 1, now, ks.rand)
		if err != nil {
			return nil, err
		}
		ks.aboveLocked(g)
		g.instance = ks.newInstance()
		_, ch.replaced[id] = ch.groups[id]
		ch.groups[id] = g
	}
	for _, cfg := range u.ModifyGroups {
		id := cfg.SecurityGroupID
		g := group(id)
		if g == nil {
			return nil, errGroup(id, ua.StatusBadNotFound)
		}
		policy, err := cfg.check()
		if err != nil {
			return nil, err
		}
		// At most: the future keys g has stay unless the keys are invalidated.
		next := used.sub(g.usage()).add(cost(&cfg, policy, g.future()))
		if err := ks.admitLocked(before, next); err != nil {
			return nil, err
		}
		used = next
		n, rekeyed, err := ks.modifiedLocked(g, cfg, now, write)
		if err != nil {
			return nil, err
		}
		ch.groups[id] = n
		ch.rekeyed[id] = ch.rekeyed[id] || rekeyed
	}
	if p == nil {
		return ch, nil
	}
	target := func(uri string) *StoredTarget {
		if t, ok := ch.targets[uri]; ok {
			return t
		}
		return p.storedTargetLocked(uri)
	}
	p.disconnectLocked(ch, func(id string) bool { return slices.Contains(u.RemoveGroups, id) })
	for _, uri := range u.RemoveTargets {
		if target(uri) == nil {
			return nil, errTarget(uri, ua.StatusBadNotFound)
		}
		ch.targets[uri] = nil
	}
	put := func(t StoredTarget) error {
		if err := t.check(p.cfg.UserTokenTypes); err != nil {
			return err
		}
		for _, id := range t.SecurityGroups {
			if group(id) == nil {
				return errGroup(id, ua.StatusBadNotFound)
			}
		}
		n := &StoredTarget{PushTarget: newPushTarget(&t.PushTarget).cfg, SecurityGroups: slices.Clone(t.SecurityGroups)}
		slices.Sort(n.SecurityGroups)
		n.SecurityGroups = slices.Compact(n.SecurityGroups)
		n.Instances = map[string]string{}
		for _, id := range n.SecurityGroups {
			n.Instances[id] = group(id).instance
		}
		ch.targets[t.ApplicationURI], ch.push[t.ApplicationURI] = n, true
		return nil
	}
	for _, t := range u.AddTargets {
		if target(t.ApplicationURI) != nil {
			return nil, errTarget(t.ApplicationURI, ua.StatusBadNodeIDExists)
		}
		if err := put(t); err != nil {
			return nil, err
		}
	}
	for _, t := range u.ModifyTargets {
		if target(t.ApplicationURI) == nil {
			return nil, errTarget(t.ApplicationURI, ua.StatusBadNotFound)
		}
		if err := put(t); err != nil {
			return nil, err
		}
	}
	// The push targets and folders the update leaves, against the limits.
	targets, folders := len(p.targets), p.folders
	for uri, t := range ch.targets {
		_, had := p.targets[uri]
		switch {
		case t == nil && had:
			targets--
		case t != nil && !had:
			targets++
		}
		if t != nil {
			folders = withFolders(folders, t.Folder)
		}
	}
	if err := p.admitLocked(targets, len(folders)); err != nil {
		return nil, err
	}
	return ch, nil
}

// disconnectLocked disconnects SecurityGroups from the targets that ch does
// not have.
func (p *KeyPusher) disconnectLocked(ch *change, gone func(id string) bool) {
	for uri := range p.targets {
		if _, ok := ch.targets[uri]; ok {
			continue
		}
		t := p.storedTargetLocked(uri)
		n := len(t.SecurityGroups)
		if t.disconnect(gone); len(t.SecurityGroups) != n {
			ch.targets[uri] = t
		}
	}
}

// modifiedLocked returns g with the configuration cfg; rekeyed is true when
// its keys are invalidated (§6.2.12.2).
func (ks *KeyService) modifiedLocked(g *sksGroup, cfg SecurityGroupConfig, now time.Time, write bool) (_ *sksGroup, rekeyed bool, _ error) {
	if _, err := cfg.check(); err != nil {
		return nil, false, err
	}
	if err := ks.advanceLocked(g, now, write); err != nil {
		return nil, false, err
	}
	last := g.entries[len(g.entries)-1].id
	if cfg.SecurityPolicyURI != g.cfg.SecurityPolicyURI || cfg.KeyLifetime != g.cfg.KeyLifetime {
		n, err := ks.newGroup(cfg, NextTokenID(last), now, ks.rand)
		if err != nil {
			return nil, false, err
		}
		n.instance = g.instance
		return n, true, nil
	}
	n := *g
	n.cfg = cloneConfig(cfg)
	n.cfgBytes = configBytes(&n.cfg)
	var fresh uint64
	if want, have := uint64(cfg.MaxFutureKeyCount), n.future(); want > have {
		fresh = want - have
	}
	keys, err := ks.generate(ks.rand, n.policy, NextTokenID(last), fresh)
	if err != nil {
		return nil, false, err
	}
	n.entries = slices.Clone(n.entries)
	n.rotate(keys, 0)
	return &n, false, nil
}

// commitLocked makes a change, in the stores first. A store that panics or
// ends the goroutine (runtime.Goexit) makes no change: the SecurityGroups
// are those from before, and what the stores hold is not known, as after a
// store that refused the push targets (SettleUpdate). The store of push
// targets marks the KeyPusher behind itself (KeyPusher.storeLocked).
func (ks *KeyService) commitLocked(p *KeyPusher, ch *change) (*madeChange, error) {
	old, removed := ks.groups, ks.removed
	returned := false
	defer func() {
		if returned {
			return
		}
		// The SecurityGroups may have been written before the push targets.
		ks.groups, ks.removed = old, removed
		if ks.store != nil && len(ch.groups) > 0 {
			ks.behind = true
		}
	}()
	done, err := ks.commitStoredLocked(p, ch)
	returned = true
	return done, err
}

// commitStoredLocked is commitLocked.
func (ks *KeyService) commitStoredLocked(p *KeyPusher, ch *change) (*madeChange, error) {
	done := &madeChange{groups: map[string]*sksGroup{}, targets: map[string]*StoredTarget{}}
	old := ks.groups
	groups := maps.Clone(old)
	for id, g := range ch.groups {
		done.groups[id] = old[id]
		if g == nil {
			delete(groups, id)
		} else {
			groups[id] = g
		}
	}
	// The SecurityGroups are written when they change, and when the store may
	// not hold them: the push targets name them.
	write := ks.store != nil && (len(ch.groups) > 0 || ks.behind)
	store := func(groups map[string]*sksGroup, removed map[string]tombstone) error {
		if !write {
			return nil
		}
		return ks.storeLocked(groups, removed)
	}
	// The keys of the SecurityGroups the change removes, replaces or
	// invalidates are withdrawn before the write, whatever its outcome
	// (Part 14 §8.3.2, §6.2.12.2).
	for id, g := range ch.groups {
		if old := old[id]; old != nil && (g == nil || ch.replaced[id] || ch.rekeyed[id]) {
			old.withdrawn = true
		}
	}
	oldRemoved, removed := ks.removed, ks.removedAfter(groups)
	if err := store(groups, removed); err != nil {
		return nil, err
	}
	ks.groups, ks.removed = groups, removed
	if len(ch.targets) == 0 { // always without a KeyPusher
		return done, nil
	}
	// A SecurityGroup removed before the plan may be told to p only now
	// (groupRemoved after the gate of the KeyService): its connections the
	// plan copied from the targets are dropped.
	for uri, t := range ch.targets {
		ch.targets[uri] = ks.liveLocked(t)
	}
	folders := p.folders
	for uri, t := range ch.targets {
		done.targets[uri] = p.storedTargetLocked(uri)
		if t != nil {
			folders = withFolders(folders, t.Folder)
		}
	}
	if err := p.storeLocked(folders, func(m map[string]*StoredTarget) {
		for uri, t := range ch.targets {
			if t == nil {
				delete(m, uri)
			} else {
				m[uri] = t.clone()
			}
		}
	}); err != nil {
		ks.groups, ks.removed = old, oldRemoved
		if rerr := store(old, oldRemoved); rerr != nil {
			err = errors.Join(err, fmt.Errorf("pubsub/security: storing the SecurityGroups again: %w", rerr))
		}
		return nil, err
	}
	p.folders = folders
	for uri, t := range ch.targets {
		p.putTargetLocked(uri, t, ch.push[uri])
	}
	return done, nil
}

// liveLocked returns d without the SecurityGroups that ks does not have, or
// has as another instance.
func (ks *KeyService) liveLocked(d *StoredTarget) *StoredTarget {
	gone := func(id string) bool {
		g, ok := ks.groups[id]
		return !ok || g.instance != d.Instances[id]
	}
	if d == nil || !slices.ContainsFunc(d.SecurityGroups, gone) {
		return d
	}
	n := d.clone()
	n.disconnect(gone)
	return n
}

func (t *StoredTarget) clone() *StoredTarget {
	return &StoredTarget{PushTarget: t.PushTarget.clone(), SecurityGroups: slices.Clone(t.SecurityGroups), Instances: maps.Clone(t.Instances)}
}

// putTargetLocked makes d the target with an ApplicationUri (nil: none) and
// asks for a push of the SecurityGroups that are connected to it now, or with
// push of all of them.
func (p *KeyPusher) putTargetLocked(uri string, d *StoredTarget, push bool) {
	t := p.targets[uri]
	if t != nil && (d == nil || !t.cfg.same(&d.PushTarget)) {
		t.cancel()
		delete(p.targets, uri)
		t = nil
	}
	if d == nil {
		return
	}
	if t == nil {
		t = newPushTarget(&d.PushTarget)
		p.targets[uri] = t
		p.startLocked(t)
	}
	maps.DeleteFunc(t.groups, func(id string, _ *pushGroup) bool { return !slices.Contains(d.SecurityGroups, id) })
	for _, id := range d.SecurityGroups {
		g, had := t.groups[id]
		if !had {
			g = &pushGroup{}
			t.groups[id] = g
		}
		g.instance = d.Instances[id]
		if push || !had {
			p.askLocked(t, g)
		}
	}
}

func (t *pushTarget) connectedToAny(ids map[string]bool) bool {
	for id, ok := range ids {
		if ok && t.groups[id] != nil {
			return true
		}
	}
	return false
}

// same reports whether t and o have the same configuration.
func (t *PushTarget) same(o *PushTarget) bool {
	return t.ApplicationURI == o.ApplicationURI && t.EndpointURL == o.EndpointURL && t.SecurityPolicyURI == o.SecurityPolicyURI &&
		*t.UserTokenType == *o.UserTokenType && t.RequestedKeyCount == o.RequestedKeyCount && t.RetryInterval == o.RetryInterval &&
		slices.Equal(t.Folder, o.Folder) && sameElements(t.Properties, o.Properties)
}

// tell tells the listeners about a change that was made.
func (ks *KeyService) tell(p *KeyPusher, ch *change, done *madeChange) {
	for _, id := range slices.Sorted(maps.Keys(ch.groups)) {
		before, after := done.groups[id], ch.groups[id]
		again := before != nil && after != nil && !ch.replaced[id]
		if before != nil && !again {
			ks.notify(GroupEvent{Config: cloneConfig(before.cfg), by: p})
		}
		if after != nil {
			ks.notify(GroupEvent{Added: true, Modified: again, Config: cloneConfig(after.cfg)})
		}
	}
	for id, rekeyed := range ch.rekeyed {
		if rekeyed {
			ks.tellRekeyed(id)
		}
	}
	for _, uri := range slices.Sorted(maps.Keys(ch.targets)) {
		p.notify(uri)
	}
}

// tellRekeyed calls the functions of onRekey.
func (ks *KeyService) tellRekeyed(securityGroupID string) {
	ks.mu.Lock()
	fns := slices.Collect(maps.Values(ks.rekeyed))
	ks.mu.Unlock()
	for _, fn := range fns {
		fn(securityGroupID)
	}
}

// undoUpdate undoes a change.
func (ks *KeyService) undoUpdate(p *KeyPusher, ch *change, done *madeChange) error {
	var back *change
	undone, err := func() (*madeChange, error) {
		releaseGates, err := ks.acquireWith(p)
		if err != nil {
			return nil, err
		}
		defer releaseGates()
		defer ks.lockGated(p)()
		if back, err = ks.planUndoLocked(p, ch, done); err != nil {
			return nil, err
		}
		return ks.commitLocked(p, back)
	}()
	if err != nil {
		return err
	}
	ks.tell(p, back, undone)
	return nil
}

func (ks *KeyService) planUndoLocked(p *KeyPusher, ch *change, done *madeChange) (*change, error) {
	if p != nil && p.closed && len(ch.targets) > 0 {
		return nil, ErrPusherClosed
	}
	back, now := newChange(), ks.clockAt()
	for id, after := range ch.groups {
		before, cur := done.groups[id], ks.groups[id]
		if (cur == nil) != (after == nil) || cur != nil && !sameGroupConfig(cur.cfg, after.cfg) {
			return nil, ErrConfigurationChanged
		}
		switch {
		case before == nil:
			back.groups[id] = nil
		case cur != nil && !ch.replaced[id]:
			g, rekeyed, err := ks.modifiedLocked(cur, before.cfg, now, true)
			if err != nil {
				return nil, err
			}
			back.groups[id], back.rekeyed[id] = g, rekeyed
		default:
			// The time since is that of the SecurityTokenIds the group
			// would have had.
			g := *before
			if err := ks.advanceLocked(&g, now, false); err != nil { // a copy: no write
				return nil, err
			}
			n, err := ks.newGroup(before.cfg, NextTokenID(g.entries[len(g.entries)-1].id), now, ks.rand)
			if err != nil {
				return nil, err
			}
			// After the SecurityGroup that replaced it, or the tombstone of
			// one with its id that was added and removed meanwhile.
			ks.aboveLocked(n)
			n.instance = before.instance
			// Pushed to all its targets, one that was connected to the group
			// that was added for it as well.
			back.groups[id], back.replaced[id], back.rekeyed[id] = n, cur != nil, true
		}
	}
	// A SecurityGroup that was removed otherwise meanwhile stays so.
	group := func(id string) *sksGroup {
		if g, ok := back.groups[id]; ok {
			return g
		}
		return ks.groups[id]
	}
	gone := func(id string) bool { return group(id) == nil }
	for uri, after := range ch.targets {
		before, cur := done.targets[uri], p.storedTargetLocked(uri)
		if (cur == nil) != (after == nil) || cur != nil && (!cur.same(&after.PushTarget) || !slices.Equal(cur.SecurityGroups, after.SecurityGroups)) {
			return nil, ErrConfigurationChanged
		}
		if before != nil {
			before = before.clone()
			before.disconnect(gone)
		}
		back.targets[uri] = before
	}
	if p != nil && !p.closed {
		p.disconnectLocked(back, gone)
		for uri, t := range p.targets {
			if _, ok := back.targets[uri]; !ok && t.connectedToAny(back.replaced) {
				back.targets[uri] = t.stored()
			}
		}
	}
	// The SecurityGroups they are connected to are those of the undo.
	for _, t := range back.targets {
		if t == nil {
			continue
		}
		for _, id := range t.SecurityGroups {
			t.Instances[id] = group(id).instance
		}
	}
	return back, nil
}

func sameGroupConfig(a, b SecurityGroupConfig) bool {
	return a.SecurityGroupID == b.SecurityGroupID && a.SecurityPolicyURI == b.SecurityPolicyURI && a.KeyLifetime == b.KeyLifetime &&
		a.MaxFutureKeyCount == b.MaxFutureKeyCount && a.MaxPastKeyCount == b.MaxPastKeyCount &&
		slices.Equal(a.SecurityGroupFolder, b.SecurityGroupFolder) &&
		sameElements(a.RolePermissions, b.RolePermissions) && sameElements(a.GroupProperties, b.GroupProperties)
}
