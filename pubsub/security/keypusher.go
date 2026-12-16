// SPDX-License-Identifier: MIT

package security

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"
	"github.com/otfabric/go-opcua/internal/pushhook"
	"github.com/otfabric/go-opcua/ua"
)

// DefaultPushTimeout bounds one connection to a push target and one
// SetSecurityKeys call on it by default.
const DefaultPushTimeout = 30 * time.Second

// pushCloseTimeout bounds the end of a session with a push target.
const pushCloseTimeout = 5 * time.Second

// ErrPusherClosed is returned by the methods that change a closed
// KeyPusher. It wraps Bad_InvalidState.
var ErrPusherClosed = fmt.Errorf("pubsub/security: the KeyPusher is closed: %w", ua.StatusBadInvalidState)

// PushSession is a session with a push target, opened for one round of
// pushes.
type PushSession interface {
	// SetSecurityKeys calls SetSecurityKeys (Part 14 §9.1.3.3): keys.Keys[0]
	// is the current key, the rest are future keys. It must not keep keys:
	// they are cleared when it returns. Its error must not have keys.
	SetSecurityKeys(ctx context.Context, securityGroupID string, keys *SecurityKeys) error
	// Close ends the session.
	Close(ctx context.Context) error
}

// KeyPusherConfig configures a KeyPusher.
type KeyPusherConfig struct {
	// Dial opens a session with a push target for one round of pushes: over
	// a SecureChannel with the SecurityPolicyURI of the target and
	// SignAndEncrypt, with a Server whose ApplicationUri is its
	// ApplicationURI ("The push operation shall fail if the ApplicationUri
	// of the connected target Server does not match", Part 14 §8.6.1). It
	// must return when ctx ends. Required; (*sks.PushDialer).Dial of package
	// pubsub/sks is the usual one.
	Dial func(ctx context.Context, t PushTarget) (PushSession, error)
	// UserTokenTypes are the types of user token Dial has an identity for,
	// besides Anonymous. A target with another UserTokenType is refused.
	UserTokenTypes []ua.UserTokenType
	// Timeout bounds Dial and every SetSecurityKeys call; 0 is
	// DefaultPushTimeout.
	Timeout time.Duration
	// Store, if set, has the push targets, their folders and the
	// SecurityGroups connected to them: NewKeyPusher adds them, and every
	// change is made when it is durable (Bad_InternalError when the store
	// refuses it). A SecurityGroup that the KeyService no longer has is
	// disconnected. The keys of the connected ones are pushed at once. Use a
	// KeyService of OpenKeyService.
	Store PushTargetStore
	// OnError, if set, is called with the error of every failed push, and of
	// Store when it could not forget a SecurityGroup that was removed;
	// securityGroupID is "" when the target could not be reached. It is
	// called on a goroutine of the KeyPusher, in order, after the push; the
	// OnChange functions have a goroutine of their own, so that one that
	// blocks never holds back OnError. A call that blocks holds back the
	// later ones only, which are dropped when too many wait
	// (KeyPusher.DroppedErrors). It must not call KeyPusher.Close, which
	// waits for it.
	OnError func(applicationURI, securityGroupID string, err error)
}

// KeyPusher is the push model of a Security Key Service (Part 14 §5.4.5.3
// Figure 12, §8.6, §8.7): it pushes the keys of the SecurityGroups of a
// KeyService to push targets, Servers with the Method SetSecurityKeys. It
// does not depend on a server: server.SKSKeyPusher publishes it in the
// address space.
//
// A SecurityGroup that is connected to a target is pushed at once, then "in
// a period of half the KeyLifetime" (§8.6.2): at every key change and half
// a KeyLifetime after it, and at once when KeyService.InvalidateKeys or
// KeyService.ForceKeyRotation changed its keys (§8.4.2, §8.4.3). A failed push is tried again after the
// RetryInterval of the target, or at the next of those times if that is
// sooner. A push has the current key and RequestedKeyCount-1 future keys,
// as far as the group has them (MaxFutureKeyCount). SetSecurityKeys has no
// argument for the previous key §8.6.2 names: a target keeps the one it
// was given before.
//
// Every target has a goroutine of its own, which opens one session per
// round and pushes the groups that are due in turn, so that a target that
// does not answer does not delay another. Close stops and joins them. A
// KeyPusher is safe for concurrent use.
type KeyPusher struct {
	// closeOnce, closeErr: the first Close and its result.
	closeOnce sync.Once
	closeErr  error
	// at is the clock reading of the lock that holds mu (lock), for the
	// code under mu.
	at time.Time
	// listenerPanics counts the OnChange functions that panicked.
	listenerPanics atomic.Uint64

	ks     *KeyService
	cfg    KeyPusherConfig
	after  func(time.Duration, func()) func() bool
	ctx    context.Context
	cancel context.CancelFunc
	detach []func() // from the KeyService
	wg     sync.WaitGroup

	// gate is held by the change of the push targets that may write the
	// store, which is called without mu (unlocked).
	gate chan struct{}

	mu     sync.Mutex
	closed bool
	behind bool // a write of the store did not return nil: it may not hold the targets and folders
	// stale counts the changes made without the gate (groupRemoved when it
	// is busy): a write that started before one does not settle the store.
	stale uint64
	// withKS: a change of both domains has p.mu and ks.mu (lockGated).
	withKS    bool
	targets   map[string]*pushTarget
	folders   [][]string
	listeners map[int]func(string)
	// native are the listeners of the library (pushhook): called where the
	// change is made, not on the lane.
	native map[int]func(string)
	nextL  int
	// obs delivers the OnChange functions and errs OnError, each in order,
	// off the goroutines of the KeyPusher and its callers (§4.3). The
	// failures have a lane of their own: a flood of changes or an OnChange
	// function that blocks never takes their room (OBS-R03).
	obs  *callback.Lane[pushEvent]
	errs *callback.Lane[pushEvent]
}

// pushEvent is a call of the observers: OnError when err is set, else the
// OnChange functions.
type pushEvent struct {
	applicationURI  string
	securityGroupID string
	err             error
}

// pushObserverQueue is the number of observer calls a KeyPusher holds.
const pushObserverQueue = 256

type pushTarget struct {
	cfg      PushTarget
	cancel   context.CancelFunc
	wake     chan struct{}
	groups   map[string]*pushGroup
	lastPush time.Time
	lastErr  time.Time
}

// pushGroup is a SecurityGroup, the one with the instance, connected to a target.
// gen counts the pushes asked for: the end of a push sets the time of the next one
// unless another was asked for meanwhile.
type pushGroup struct {
	instance string
	due      time.Time
	gen      uint64
}

// NewKeyPusher returns a KeyPusher for the SecurityGroups of ks, without
// push targets but those of the Store of cfg. A SecurityGroup that is removed
// from ks is disconnected from its targets. Close ends it. It fails when the
// Store cannot be loaded, holds a push target AddPushTarget refuses, or holds
// a SecurityGroup that ks does not have and cannot be written.
func NewKeyPusher(ks *KeyService, cfg KeyPusherConfig) (*KeyPusher, error) {
	if ks == nil {
		return nil, errors.New("pubsub/security: KeyPusher needs a KeyService")
	}
	if cfg.Dial == nil {
		return nil, errors.New("pubsub/security: KeyPusher needs a Dial")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultPushTimeout
	}
	cfg.UserTokenTypes = slices.Clone(cfg.UserTokenTypes)
	p := &KeyPusher{
		ks:        ks,
		cfg:       cfg,
		after:     func(d time.Duration, f func()) func() bool { return time.AfterFunc(d, f).Stop },
		gate:      make(chan struct{}, 1),
		targets:   make(map[string]*pushTarget),
		listeners: make(map[int]func(string)),
		native:    make(map[int]func(string)),
	}
	p.obs = callback.NewLane(pushObserverQueue, 0, p.deliver)
	p.errs = callback.NewLane(pushObserverQueue, 0, p.deliver)
	p.ctx, p.cancel = context.WithCancel(context.Background())
	p.gate <- struct{}{} // until restored
	defer p.release()
	p.detach = []func(){
		ks.OnChange(func(ev GroupEvent) {
			switch {
			case ev.Added:
				p.groupAdded(ev.Config.SecurityGroupID)
			case ev.by != p:
				p.groupRemoved(ev.Config.SecurityGroupID)
			}
		}),
		ks.onRekey(p.groupRekeyed),
	}
	// A Store that panics or ends the goroutine (runtime.Goexit) in restore
	// leaves no function registered with ks.
	restored := false
	defer func() {
		if !restored {
			_ = p.Close()
		}
	}()
	if err := p.restore(); err != nil {
		return nil, err
	}
	restored = true
	return p, nil
}

// KeyService returns the KeyService whose keys are pushed.
func (p *KeyPusher) KeyService() *KeyService { return p.ks }

// Close stops the pushes: the sessions in progress are cancelled and the
// goroutines of the targets have ended when it returns, unless a Dial or
// PushSession of the application ignores the cancellation for longer than
// the shutdown bound (10 s): then Close returns ErrCloseTimeout and that
// goroutine ends when the application code returns. The OnError and
// OnChange calls still queued are delivered within the same bound; one that
// does not return makes Close return ErrCloseTimeout too. They must not call
// Close, which would wait for them the whole bound. The targets can still
// be read. Later calls return what the first returned.
func (p *KeyPusher) Close() error {
	p.closeOnce.Do(func() {
		p.mu.Lock()
		p.closed = true
		p.mu.Unlock()
		for _, detach := range p.detach {
			detach()
		}
		p.cancel()
		ctx, cancel := context.WithTimeout(context.Background(), closeBound)
		defer cancel()
		// A Dial or PushSession of the application that ignores the
		// cancellation keeps only the goroutine of its target.
		late := !callback.WaitBounded(&p.wg, closeBound)
		errsLate := p.errs.Close(ctx) != nil
		if p.obs.Close(ctx) != nil || errsLate || late {
			p.closeErr = ErrCloseTimeout
		}
	})
	return p.closeErr
}

// closeBound is how long Close waits for the goroutines of the targets.
var closeBound = callback.DefaultShutdownBound

// ErrCloseTimeout is returned by KeyPusher.Close when a Dial or PushSession
// of the application had not returned after the cancellation within the
// shutdown bound. Its goroutine ends when it returns; nothing waits for it.
var ErrCloseTimeout = errors.New("pubsub/security: a push did not end within the shutdown bound")

// Dropped returns the number of observer calls (OnError, OnChange) dropped
// because too many waited for an observer that did not return, or because
// the KeyPusher was closed. DroppedErrors is the part of it that were
// OnError calls.
func (p *KeyPusher) Dropped() uint64 { return p.obs.Dropped() + p.errs.Dropped() }

// DroppedErrors returns the number of OnError calls dropped: the failures
// that were not reported. It is counted apart from the OnChange calls,
// which never take the room of the failures.
func (p *KeyPusher) DroppedErrors() uint64 { return p.errs.Dropped() }

// ObserverPanics returns the number of observer calls (OnError, OnChange)
// that panicked or ended their goroutine; the KeyPusher goes on.
func (p *KeyPusher) ObserverPanics() uint64 {
	st, es := p.obs.Stats(), p.errs.Stats()
	return st.Panics + st.Exits + es.Panics + es.Exits + p.listenerPanics.Load()
}

// deliver calls the observers of ev, on the lane.
func (p *KeyPusher) deliver(ev pushEvent) {
	if ev.err != nil {
		if p.cfg.OnError != nil {
			p.cfg.OnError(ev.applicationURI, ev.securityGroupID, ev.err)
		}
		return
	}
	p.mu.Lock()
	fns := make([]func(string), 0, len(p.listeners))
	for _, fn := range p.listeners {
		fns = append(fns, fn)
	}
	p.mu.Unlock()
	for _, fn := range fns {
		p.tell(fn, ev.applicationURI)
	}
}

// tell calls one OnChange function: one that panics does not keep the
// others from being called.
func (p *KeyPusher) tell(fn func(string), applicationURI string) {
	defer func() {
		if r := recover(); r != nil {
			p.listenerPanics.Add(1)
		}
	}()
	fn(applicationURI)
}

// OnChange registers a function called after a push target or folder was
// added or removed, a SecurityGroup connected or disconnected, or a push
// ended; applicationURI is that of the target, "" for a folder. The
// returned function unregisters it. The function must not block, and on a
// server whose CloseAndUpdate changes push targets must not change the PubSub
// configuration of the server. It must not call Close, which waits for it.
func (p *KeyPusher) OnChange(fn func(applicationURI string)) (cancel func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := p.nextL
	p.nextL++
	p.listeners[n] = fn
	return func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		delete(p.listeners, n)
	}
}

func (p *KeyPusher) notify(applicationURI string) {
	p.mu.Lock()
	fns := make([]func(string), 0, len(p.native))
	for _, fn := range p.native {
		fns = append(fns, fn)
	}
	p.mu.Unlock()
	for _, fn := range fns {
		fn(applicationURI)
	}
	p.obs.Push(pushEvent{applicationURI: applicationURI}, 0)
}

func init() {
	pushhook.OnChange = func(pusher any, fn func(string)) func() {
		p := pusher.(*KeyPusher)
		p.mu.Lock()
		defer p.mu.Unlock()
		n := p.nextL
		p.nextL++
		p.native[n] = fn
		return func() {
			p.mu.Lock()
			defer p.mu.Unlock()
			delete(p.native, n)
		}
	}
}

// AddPushTarget adds a push target, without SecurityGroups, and the folders
// of its path that do not exist. Errors carry the status codes of the
// Method (Part 14 §8.7.2): Bad_InvalidArgument (a *PushTargetError for an
// argument of the Method), Bad_NodeIdExists for an ApplicationUri in use,
// ErrPushTargetLimit (Bad_ResourceUnavailable) above the limits of
// WithMaxPushTargets and WithMaxPushTargetFolders of the KeyService.
func (p *KeyPusher) AddPushTarget(t PushTarget) error {
	if err := t.check(p.cfg.UserTokenTypes); err != nil {
		return err
	}
	if err := p.locked(func() error {
		if p.closed {
			return ErrPusherClosed
		}
		if _, ok := p.targets[t.ApplicationURI]; ok {
			return fmt.Errorf("pubsub/security: push target %q exists: %w", t.ApplicationURI, ua.StatusBadNodeIDExists)
		}
		folders := withFolders(p.folders, t.Folder)
		if err := p.admitLocked(len(p.targets)+1, len(folders)); err != nil {
			return err
		}
		pt := newPushTarget(&t)
		if err := p.storeLocked(folders, func(m map[string]*StoredTarget) {
			m[t.ApplicationURI] = &StoredTarget{PushTarget: pt.cfg.clone()}
		}); err != nil {
			return err
		}
		if p.closed {
			return ErrPusherClosed // stored, not pushed
		}
		p.folders = folders
		p.targets[t.ApplicationURI] = pt
		p.startLocked(pt)
		return nil
	}); err != nil {
		return err
	}
	p.notify(t.ApplicationURI)
	return nil
}

// admitLocked refuses targets push targets and folders push target folders
// that are more than the KeyPusher has and above the limits of its
// KeyService. Every change of them is made with the gate of p, which holds
// the place while it is made.
func (p *KeyPusher) admitLocked(targets, folders int) error {
	lim := p.ks.limits
	if targets > len(p.targets) && targets > lim.PushTargets {
		p.ks.refused.Add(1)
		return fmt.Errorf("pubsub/security: more than %d push targets: %w", lim.PushTargets, ErrPushTargetLimit)
	}
	if folders > len(p.folders) && folders > lim.PushTargetFolders {
		p.ks.refused.Add(1)
		return fmt.Errorf("pubsub/security: more than %d push target folders: %w", lim.PushTargetFolders, ErrPushTargetLimit)
	}
	return nil
}

// newPushTarget returns a target without SecurityGroups.
func newPushTarget(t *PushTarget) *pushTarget {
	cfg := t.clone()
	if cfg.UserTokenType == nil {
		cfg.UserTokenType = &ua.UserTokenPolicy{TokenType: ua.UserTokenTypeAnonymous}
	}
	return &pushTarget{cfg: cfg, wake: make(chan struct{}, 1), groups: make(map[string]*pushGroup)}
}

// startLocked starts the goroutine of a target, unless p was closed while
// the store ran.
func (p *KeyPusher) startLocked(t *pushTarget) {
	if p.closed {
		t.cancel = p.cancel // cancelled by Close already
		return
	}
	var ctx context.Context
	ctx, t.cancel = context.WithCancel(p.ctx)
	p.wg.Add(1)
	go p.run(ctx, t)
}

// RemovePushTarget removes a push target (Bad_NotFound if there is none).
// A push to it in progress is cancelled, and it does not wait for its end:
// a SetSecurityKeys request that was already sent may still be executed.
func (p *KeyPusher) RemovePushTarget(applicationURI string) error {
	if err := p.locked(func() error {
		t, err := p.targetLocked(applicationURI)
		if err == nil {
			err = p.storeLocked(p.folders, func(m map[string]*StoredTarget) { delete(m, applicationURI) })
		}
		if err == nil {
			t.cancel()
			delete(p.targets, applicationURI)
		}
		return err
	}); err != nil {
		return err
	}
	p.notify(applicationURI)
	return nil
}

// targetLocked returns a target of a pusher that is not closed.
func (p *KeyPusher) targetLocked(applicationURI string) (*pushTarget, error) {
	if p.closed {
		return nil, ErrPusherClosed
	}
	t, ok := p.targets[applicationURI]
	if !ok {
		return nil, fmt.Errorf("pubsub/security: push target %q: %w", applicationURI, ua.StatusBadNotFound)
	}
	return t, nil
}

// AddFolder adds a folder of push targets, and those of its path that do
// not exist: Bad_InvalidArgument for an empty path or a name that is empty,
// longer than 512 bytes or no UTF-8, Bad_BrowseNameDuplicated for a folder
// that exists (Part 14 §8.7.4), ErrPushTargetLimit (Bad_ResourceUnavailable)
// above the limit of WithMaxPushTargetFolders of the KeyService.
func (p *KeyPusher) AddFolder(path ...string) error {
	if len(path) == 0 {
		return fmt.Errorf("pubsub/security: no push target folder: %w", ua.StatusBadInvalidArgument)
	}
	if err := checkFolder(path); err != nil {
		return err
	}
	if err := p.locked(func() error {
		if p.closed {
			return ErrPusherClosed
		}
		if p.hasFolderLocked(path) {
			return fmt.Errorf("pubsub/security: push target folder %q exists: %w", path, ua.StatusBadBrowseNameDuplicated)
		}
		folders := withFolders(p.folders, path)
		if err := p.admitLocked(len(p.targets), len(folders)); err != nil {
			return err
		}
		err := p.storeLocked(folders, nil)
		if err == nil {
			p.folders = folders
		}
		return err
	}); err != nil {
		return err
	}
	p.notify("")
	return nil
}

func (p *KeyPusher) hasFolderLocked(path []string) bool {
	return slices.ContainsFunc(p.folders, func(f []string) bool { return slices.Equal(f, path) })
}

// RemoveFolder removes a folder of push targets and, "recursively", all
// folders and push targets in it (Part 14 §8.7.5), as RemovePushTarget
// does. Bad_NotFound if there is none.
func (p *KeyPusher) RemoveFolder(path ...string) error {
	if err := p.locked(func() error {
		if p.closed {
			return ErrPusherClosed
		}
		if !p.hasFolderLocked(path) {
			return fmt.Errorf("pubsub/security: push target folder %q: %w", path, ua.StatusBadNotFound)
		}
		within := func(f []string) bool { return len(f) >= len(path) && slices.Equal(f[:len(path)], path) }
		folders := slices.DeleteFunc(slices.Clone(p.folders), within)
		if err := p.storeLocked(folders, func(m map[string]*StoredTarget) {
			maps.DeleteFunc(m, func(_ string, t *StoredTarget) bool { return within(t.Folder) })
		}); err != nil {
			return err
		}
		p.folders = folders
		for uri, t := range p.targets {
			if within(t.cfg.Folder) {
				t.cancel()
				delete(p.targets, uri)
			}
		}
		return nil
	}); err != nil {
		return err
	}
	p.notify("")
	return nil
}

// Folders returns the paths of the folders of push targets, a folder before
// the folders in it.
func (p *KeyPusher) Folders() [][]string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([][]string, len(p.folders))
	for i, f := range p.folders {
		out[i] = slices.Clone(f)
	}
	return out
}

// PushTargets returns the push targets, sorted by ApplicationURI.
func (p *KeyPusher) PushTargets() []PushTargetState {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]PushTargetState, 0, len(p.targets))
	for _, t := range p.targets {
		out = append(out, t.state())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ApplicationURI < out[j].ApplicationURI })
	return out
}

// PushTarget returns the push target with an ApplicationUri.
func (p *KeyPusher) PushTarget(applicationURI string) (PushTargetState, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	t, ok := p.targets[applicationURI]
	if !ok {
		return PushTargetState{}, false
	}
	return t.state(), true
}

// stored returns what the store keeps of t.
func (t *pushTarget) stored() *StoredTarget {
	s := t.state()
	out := &StoredTarget{PushTarget: s.PushTarget, SecurityGroups: s.SecurityGroups, Instances: map[string]string{}}
	for id, g := range t.groups {
		out.Instances[id] = g.instance
	}
	return out
}

func (t *pushTarget) state() PushTargetState {
	s := PushTargetState{PushTarget: t.cfg.clone(), LastPushExecutionTime: t.lastPush, LastPushErrorTime: t.lastErr}
	for g := range t.groups {
		s.SecurityGroups = append(s.SecurityGroups, g)
	}
	sort.Strings(s.SecurityGroups)
	return s
}

// ConnectSecurityGroup connects a SecurityGroup to a push target: its keys
// are pushed now and from then on (Part 14 §8.6.2, §8.6.3). replaced is
// true if it was connected, which pushes the keys again
// (Good_EntryReplaced). Bad_NotFound for an unknown target or SecurityGroup,
// Bad_InternalError when the store of the KeyService may not hold its
// SecurityGroups (see OpenKeyService) and refuses to write them again.
func (p *KeyPusher) ConnectSecurityGroup(applicationURI, securityGroupID string) (replaced bool, err error) {
	notFound := fmt.Errorf("pubsub/security: SecurityGroup %q: %w", securityGroupID, ua.StatusBadNotFound)
	if err := p.locked(func() error {
		t, err := p.targetLocked(applicationURI)
		if err != nil {
			return err
		}
		var g *pushGroup
		if g, replaced = t.groups[securityGroupID]; replaced {
			p.askLocked(t, g)
			return nil
		}
		// Without p.mu: it may write the SecurityGroups. The gate of p is
		// held: the removal of the group disconnects it after this.
		var instance string
		var ok bool
		if err := p.without(func() (err error) {
			instance, ok, err = p.ks.settledInstanceOf(securityGroupID)
			return err
		}); err != nil {
			return err
		}
		if p.closed {
			return ErrPusherClosed
		}
		if !ok {
			return notFound
		}
		if err := p.storeLocked(p.folders, func(m map[string]*StoredTarget) {
			m[applicationURI].SecurityGroups = append(m[applicationURI].SecurityGroups, securityGroupID)
			m[applicationURI].Instances[securityGroupID] = instance
		}); err != nil {
			return err
		}
		if p.closed {
			return ErrPusherClosed // stored, not pushed
		}
		// A removal that did not wait for the gate (groupRemoved) may have
		// removed it while the store ran: the store holds a connection the
		// KeyPusher does not have.
		if cur, ok := p.ks.instanceOf(securityGroupID); !ok || cur != instance {
			p.behind = true
			return notFound
		}
		g = &pushGroup{instance: instance}
		t.groups[securityGroupID] = g
		p.askLocked(t, g)
		return nil
	}); err != nil {
		return false, err
	}
	p.notify(applicationURI)
	return replaced, nil
}

// askLocked asks for a push of g to t now.
func (p *KeyPusher) askLocked(t *pushTarget, g *pushGroup) {
	g.gen++
	g.due = p.at
	t.poke()
}

// poke makes the goroutine of t look at its schedule.
func (t *pushTarget) poke() {
	select {
	case t.wake <- struct{}{}:
	default:
	}
}

// DisconnectSecurityGroup disconnects a SecurityGroup from a push target:
// no push of its keys to the target is started any more (Part 14 §8.6.4).
// A SecurityGroup that is not connected is no error; an unknown target is
// Bad_NotFound.
func (p *KeyPusher) DisconnectSecurityGroup(applicationURI, securityGroupID string) error {
	if err := p.locked(func() error {
		t, err := p.targetLocked(applicationURI)
		if err == nil && t.groups[securityGroupID] != nil {
			if err = p.storeLocked(p.folders, func(m map[string]*StoredTarget) {
				m[applicationURI].disconnect(func(id string) bool { return id == securityGroupID })
			}); err == nil {
				delete(t.groups, securityGroupID)
			}
		}
		return err
	}); err != nil {
		return err
	}
	p.notify(applicationURI)
	return nil
}

// TriggerKeyUpdate pushes the keys of all SecurityGroups connected to a
// target now, "even if not currently scheduled" (Part 14 §8.6.5). It does
// not wait for the pushes.
func (p *KeyPusher) TriggerKeyUpdate(applicationURI string) error {
	p.lock()
	defer p.mu.Unlock()
	t, err := p.targetLocked(applicationURI)
	if err != nil {
		return err
	}
	for _, g := range t.groups {
		p.askLocked(t, g)
	}
	return nil
}

// groupRemoved disconnects a SecurityGroup that was removed from the
// KeyService.
// No key of it is pushed after the gate of p, or the WithStoreWait of the
// KeyService, whichever is first: a change of the push targets whose store
// does not return does not keep the connection. Without the gate the store is
// written by the next change (p.behind, p.stale).
func (p *KeyPusher) groupRemoved(securityGroupID string) {
	if !p.hasGroup(securityGroupID) {
		return // a connection made meanwhile is checked after its write
	}
	var changed []string
	gated := p.acquire()
	if gated == nil {
		defer p.release()
	}
	err := func() error {
		p.lock()
		defer p.mu.Unlock()
		for uri, t := range p.targets {
			if _, ok := t.groups[securityGroupID]; ok {
				delete(t.groups, securityGroupID)
				changed = append(changed, uri)
			}
		}
		if len(changed) == 0 {
			return nil
		}
		if gated != nil {
			p.behind = true
			p.stale++
			return gated
		}
		// A store that fails, or does not return, keeps the connection
		// until the next change (p.behind).
		return p.storeLocked(p.folders, nil)
	}()
	p.storeRefused(securityGroupID, err)
	for _, uri := range changed {
		p.notify(uri)
	}
}

// groupAdded writes the store again if it may not have the targets: one that
// has a connection of a SecurityGroup with the same id, which was removed,
// would connect the new one at the next start.
func (p *KeyPusher) groupAdded(securityGroupID string) {
	// A change of the push targets in flight writes them all; it, or the
	// next, settles the store (p.behind stays set).
	if !p.tryAcquire() {
		return
	}
	defer p.release()
	err := func() error {
		p.lock()
		defer p.mu.Unlock()
		if !p.behind {
			return nil
		}
		return p.storeLocked(p.folders, nil)
	}()
	p.storeRefused(securityGroupID, err) // OnError, without mu
}

// hasGroup tells whether a push target has the SecurityGroup.
func (p *KeyPusher) hasGroup(securityGroupID string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, t := range p.targets {
		if _, ok := t.groups[securityGroupID]; ok {
			return true
		}
	}
	return false
}

// storeRefused reports the error of the store, nil for none.
func (p *KeyPusher) storeRefused(securityGroupID string, err error) {
	if err != nil {
		p.errs.Push(pushEvent{securityGroupID: securityGroupID, err: err}, 0)
	}
}

// groupRekeyed pushes a SecurityGroup whose keys were invalidated or whose
// rotation was forced to all its targets now: "the SKS shall push the new
// set of keys to all related PubSubKeyPushTargets" (Part 14 §8.4.2, §8.4.3).
func (p *KeyPusher) groupRekeyed(securityGroupID string) {
	p.lock()
	defer p.mu.Unlock()
	for _, t := range p.targets {
		if g, ok := t.groups[securityGroupID]; ok {
			p.askLocked(t, g)
		}
	}
}

// run pushes to t until ctx ends. Application code of a round (Dial, the
// PushSession, OnError, the OnChange functions) that panics or ends the
// goroutine (runtime.Goexit) does not end the pushes to t: the goroutine is
// started again, and the pushes of the round are tried again after the
// RetryInterval of t.
func (p *KeyPusher) run(ctx context.Context, t *pushTarget) {
	defer p.wg.Done()
	returned := false
	defer func() {
		if !returned && ctx.Err() == nil {
			p.wg.Add(1)
			go p.run(ctx, t)
		}
	}()
	p.loop(ctx, t)
	returned = true
}

func (p *KeyPusher) loop(ctx context.Context, t *pushTarget) {
	for ctx.Err() == nil {
		due, wait := p.schedule(t)
		if len(due) > 0 {
			p.safeRound(ctx, t, due)
			continue
		}
		stop := func() bool { return false }
		if wait > 0 {
			stop = p.after(wait, t.poke)
		}
		select {
		case <-ctx.Done():
		case <-t.wake:
		}
		stop()
	}
}

// schedule returns the SecurityGroups to push to t now, sorted, with the
// generation of their push, and the time until the next one is due (0: none
// is connected).
func (p *KeyPusher) schedule(t *pushTarget) (due []duePush, wait time.Duration) {
	p.lock()
	defer p.mu.Unlock()
	now := p.at
	for id, g := range t.groups {
		d := g.due.Sub(now)
		if d <= 0 {
			due = append(due, duePush{id: id, gen: g.gen, group: g})
		} else if wait == 0 || d < wait {
			wait = d
		}
	}
	sort.Slice(due, func(i, j int) bool { return due[i].id < due[j].id })
	return due, wait
}

// duePush is a push of a SecurityGroup that is due.
type duePush struct {
	id    string
	gen   uint64
	group *pushGroup
}

// safeRound is round. If the application code it calls panics or ends the
// goroutine, the pushes of due that did not end are tried again after the
// RetryInterval of t.
func (p *KeyPusher) safeRound(ctx context.Context, t *pushTarget, due []duePush) {
	finished := false
	defer func() {
		if r := recover(); r != nil || !finished {
			p.retryLater(t, due)
		}
	}()
	p.round(ctx, t, due)
	finished = true
}

// retryLater schedules the pushes of due that are still due after the
// RetryInterval of t.
func (p *KeyPusher) retryLater(t *pushTarget, due []duePush) {
	p.lock()
	defer p.mu.Unlock()
	now := p.at
	for _, d := range due {
		if g, ok := t.groups[d.id]; ok && g.gen == d.gen && !g.due.After(now) {
			g.due = now.Add(max(t.cfg.RetryInterval, minPushInterval))
		}
	}
}

// round opens a session with t and pushes the groups that are due.
func (p *KeyPusher) round(ctx context.Context, t *pushTarget, due []duePush) {
	dctx, cancel := context.WithTimeout(ctx, p.cfg.Timeout)
	defer cancel()
	s, err := p.cfg.Dial(dctx, t.cfg.clone())
	if err != nil {
		p.pushed(ctx, t, "", err, due...)
		return
	}
	for _, d := range due {
		if done, err := p.push(ctx, s, t, d); done {
			p.pushed(ctx, t, d.id, err, d)
		}
	}
	cctx, cancelClose := context.WithTimeout(context.WithoutCancel(ctx), pushCloseTimeout)
	defer cancelClose()
	_ = s.Close(cctx)
}

// connected reports whether the SecurityGroup of d is still connected to t,
// without having been disconnected meanwhile.
func (p *KeyPusher) connected(ctx context.Context, t *pushTarget, d duePush) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return t.groups[d.id] == d.group && ctx.Err() == nil
}

// push makes one SetSecurityKeys call, and reports done=false without one if
// the SecurityGroup was disconnected meanwhile. The keys are read just before
// it, so that their TimeToNextKey holds, and before it is seen whether the
// SecurityGroup is connected, so that keys made after it was disconnected are
// not pushed.
func (p *KeyPusher) push(ctx context.Context, s PushSession, t *pushTarget, d duePush) (done bool, err error) {
	keys, err := p.ks.GetSecurityKeys(d.id, 0, uint32(t.cfg.RequestedKeyCount)-1)
	if keys != nil {
		defer func() {
			for _, k := range keys.Keys {
				clear(k)
			}
		}()
	}
	if !p.connected(ctx, t, d) {
		return false, nil
	}
	if err != nil {
		return true, err
	}
	ctx, cancel := context.WithTimeout(ctx, p.cfg.Timeout)
	defer cancel()
	return true, s.SetSecurityKeys(ctx, d.id, keys)
}

// pushed notes the end of the pushes done to t, with err, and schedules the
// next ones. The end of a push that was cancelled, because t was removed or
// the pusher closed, is neither a success nor a failure.
func (p *KeyPusher) pushed(ctx context.Context, t *pushTarget, securityGroupID string, err error, done ...duePush) {
	if ctx.Err() != nil {
		return
	}
	p.lock()
	now := p.at
	if err == nil {
		t.lastPush = now
	} else {
		t.lastErr = now
	}
	for _, d := range done {
		g, ok := t.groups[d.id]
		if !ok || g.gen != d.gen {
			continue
		}
		wait, ok := p.ks.untilPush(d.id, now)
		if err != nil && (!ok || t.cfg.RetryInterval < wait) {
			wait = t.cfg.RetryInterval
		}
		g.due = now.Add(max(wait, minPushInterval))
	}
	p.mu.Unlock()
	if err != nil {
		p.errs.Push(pushEvent{applicationURI: t.cfg.ApplicationURI, securityGroupID: securityGroupID, err: err}, 0)
	}
	p.notify(t.cfg.ApplicationURI)
}

// untilPush returns the time from now to the next scheduled push of a
// SecurityGroup: the next key change, or the half of the KeyLifetime of the
// current key if that is still ahead (Part 14 §8.6.2: a period of half the
// KeyLifetime).
func (ks *KeyService) untilPush(securityGroupID string, now time.Time) (time.Duration, bool) {
	ks.mu.Lock() // no clock: called under the lock of a KeyPusher
	defer ks.mu.Unlock()
	g, ok := ks.groups[securityGroupID]
	if !ok {
		return 0, false
	}
	life := g.cfg.KeyLifetime
	left := life - max(now.Sub(g.curStart), 0)%life
	if half := left - life/2; half > 0 {
		return half, true
	}
	return left, true
}

// lock reads the clock of the KeyService (KeyService.lock), then takes mu.
func (p *KeyPusher) lock() {
	t := p.ks.now()
	p.mu.Lock()
	p.at = t
	// The KeyService code the KeyPusher calls under mu reads it too; a
	// holder of the KeyService's lock never sees its time move back.
	p.ks.advanceAt(t)
}
