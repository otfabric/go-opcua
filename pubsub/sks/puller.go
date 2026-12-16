// SPDX-License-Identifier: MIT

package sks

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/callback"
	"github.com/otfabric/go-opcua/internal/keyservices"
	"github.com/otfabric/go-opcua/internal/secobs"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/ua"
)

// DefaultPullInterval is how often a Puller reads the configuration of its
// runtime by default.
const DefaultPullInterval = time.Second

// PullerOptions configure a Puller.
type PullerOptions struct {
	// Dial opens a session with the SKS an element of SecurityKeyServices
	// describes, for one GetSecurityKeys call; the KeySource closes it
	// afterwards. Required; (*EndpointDialer).Dial is the usual one.
	Dial func(ctx context.Context, sks *ua.EndpointDescription) (*opcua.Client, error)
	// Interval is how often the configuration is read; 0 is
	// DefaultPullInterval.
	Interval time.Duration
	// DefaultSecurityKeyServices, if set, is called at every Sync: the
	// SecurityKeyServices of the groups that have none (Part 14 §6.2.12.4),
	// (*server.Server).PubSubDefaultSecurityKeyServices for the runtime of a
	// server.
	DefaultSecurityKeyServices func() []*ua.EndpointDescription
	// Source is the Config of the KeySources the Puller starts; its
	// SecurityGroupID, Client and Dial are set by the Puller. Its
	// MinRetry and MaxRetry also bound the retries of the first fetch. A
	// PubSubConnection with the property 0:SksPullRetryInterval (Part 14
	// §6.2.7.4 Table 47) has that interval between the retries instead, its
	// value when the first fetch began.
	Source Config
	// OnError, if set, is called with the error of a first fetch that
	// failed on every SKS of a SecurityGroup (before the retry), with that of a
	// SecurityGroup whose SecurityKeyServices name several SKSs (once) and,
	// through Source.OnError when that is not set, with the errors of
	// the background refreshes. It is called in order on a goroutine of the
	// Puller; one call that blocks holds back the later ones only, which are
	// dropped when too many wait.
	OnError func(securityGroupID string, err error)
}

// Puller supplies the keys of the secured groups of a PubSub runtime that
// pull them from an SKS (Part 14 §5.4.5.3, Figure 11): for every
// SecurityGroupId of a WriterGroup, ReaderGroup or DataSetReader with
// SecurityMode Sign or SignAndEncrypt whose SecurityKeyServices name an SKS
// with ApplicationType SERVER (the pull model, §6.2.5.4 Table 40), and
// whose keys the runtime has from no other source, it starts a KeySource
// on the first SKS that answers and sets it in the runtime
// (PubSub.SetKeySource). A first fetch that fails on every SKS is tried
// again with backoff (OPC 10000-81 E.5: the AutomationComponent retries
// with vendor-specific logic); until then the groups have no keys, which
// leaves them without secured messages (§5.4.5.3: PreOperational). When
// the configuration no longer has the SecurityGroupId, the Puller removes
// its KeySource from the runtime and closes it. It pulls nothing for a
// SecurityGroupId whose objects name different SKSs (pubsub.Validate): the runtime
// refuses such a configuration, unless its DefaultSecurityKeyServices are others. A KeySource it set stays
// with the SKS it was started on while the group is configured; until it is
// set, a change of the SKSs begins the first fetch again, and a KeySource that
// the application sets ends it. The Puller replaces and removes no KeySource
// but its own.
type Puller struct {
	rt   *pubsub.PubSub
	opts PullerOptions

	mu      sync.Mutex
	closed  bool
	sources map[string]*KeySource
	pending map[string]*pullFetch
	// conflicts are the SecurityGroups whose conflict OnError has.
	conflicts map[string]bool

	wg   sync.WaitGroup
	stop chan struct{}
	done chan struct{}
	once sync.Once
	// closeErr is the result of the first Close, for the later ones.
	closeErr error
	// obs calls OnError off the loop and the fetches (§4.3).
	obs *callback.Lane[func()]
}

// NewPuller starts a Puller on rt. It reads the configuration at once and
// then every Interval; Close stops it.
func NewPuller(rt *pubsub.PubSub, opts PullerOptions) (*Puller, error) {
	if rt == nil {
		return nil, errors.New("pubsub/sks: Puller needs a runtime")
	}
	if opts.Dial == nil {
		return nil, errors.New("pubsub/sks: Puller needs a Dial")
	}
	if opts.Interval <= 0 {
		opts.Interval = DefaultPullInterval
	}
	if opts.Source.MinRetry <= 0 {
		opts.Source.MinRetry = DefaultMinRetry
	}
	if opts.Source.MaxRetry < opts.Source.MinRetry {
		opts.Source.MaxRetry = max(DefaultMaxRetry, opts.Source.MinRetry)
	}
	p := &Puller{rt: rt, opts: opts, sources: map[string]*KeySource{}, pending: map[string]*pullFetch{}, conflicts: map[string]bool{},
		stop: make(chan struct{}), done: make(chan struct{}), obs: callback.NewLane(observerQueue, 0, func(f func()) { f() })}
	p.Sync()
	go p.run()
	return p, nil
}

// run syncs at every Interval until Close. When application code it calls
// (DefaultSecurityKeyServices, OnError) ends the goroutine (runtime.Goexit),
// it goes on in a new one.
func (p *Puller) run() {
	returned := false
	defer func() {
		if returned {
			close(p.done)
		} else {
			go p.run()
		}
	}()
	p.loop()
	returned = true
}

func (p *Puller) loop() {
	t := time.NewTicker(p.opts.Interval)
	defer t.Stop()
	for {
		select {
		case <-p.stop:
			return
		case <-t.C:
			p.Sync()
		}
	}
}

// pullFetch is a first fetch in progress.
type pullFetch struct {
	group  *pullGroup
	cancel context.CancelFunc
}

// wanted returns what the configuration of the runtime calls for now.
func (p *Puller) wanted() map[string]*pullGroup {
	var defaults []*ua.EndpointDescription
	if f := p.opts.DefaultSecurityKeyServices; f != nil {
		protect(func() { defaults = f() })
	}
	return pullGroups(p.rt.Configuration(), defaults)
}

// Sync reads the configuration of the runtime now: it starts the fetches
// of the SecurityGroups that need keys and drops the KeySources of those
// that are gone.
func (p *Puller) Sync() {
	want := p.wanted()
	var drop []*KeySource
	var refused []string
	p.mu.Lock()
	defer func() {
		p.mu.Unlock()
		// Before OnError, which may end the goroutine (runtime.Goexit).
		for _, ks := range drop {
			_ = ks.Close()
		}
		if f := p.opts.OnError; f != nil {
			for _, g := range refused {
				err := want[g].conflict
				p.obs.Push(func() { f(g, err) }, 0)
			}
		}
	}()
	if p.closed {
		return
	}
	for g, ks := range p.sources {
		if _, ok := want[g]; !ok {
			delete(p.sources, g)
			p.rt.ReplaceKeySource(g, ks, nil)
			drop = append(drop, ks)
		}
	}
	for g := range p.conflicts {
		if pg := want[g]; pg == nil || pg.conflict == nil {
			delete(p.conflicts, g)
		}
	}
	for g, f := range p.pending {
		if !f.group.sameServices(want[g]) || p.rt.KeySource(g) != nil {
			delete(p.pending, g)
			f.cancel()
		}
	}
	for g, pg := range want {
		if p.sources[g] != nil || p.pending[g] != nil || p.rt.KeySource(g) != nil {
			continue
		}
		if pg.conflict != nil {
			if !p.conflicts[g] {
				p.conflicts[g] = true
				refused = append(refused, g)
			}
			continue
		}
		ctx, cancel := context.WithCancel(context.Background())
		p.pending[g] = &pullFetch{group: pg, cancel: cancel}
		p.wg.Add(1)
		go p.fetch(ctx, g, pg)
	}
}

// fetch starts the KeySource of the SecurityGroup g on the first endpoint of
// pg that answers, and tries again, at the SksPullRetryInterval or with
// backoff, until one does or ctx ends.
//
// When the application code it calls (Dial, OnUpdate, OnError,
// DefaultSecurityKeyServices) ends the goroutine (runtime.Goexit), the fetch
// is dropped and a KeySource it started is closed: the next Sync starts it
// again.
func (p *Puller) fetch(ctx context.Context, g string, pg *pullGroup) {
	defer p.wg.Done()
	returned := false
	defer func() {
		if !returned {
			p.mu.Lock()
			if f := p.pending[g]; f != nil && f.group == pg {
				delete(p.pending, g)
				f.cancel()
			}
			p.mu.Unlock()
		}
	}()
	p.fetchLoop(ctx, g, pg)
	returned = true
}

func (p *Puller) fetchLoop(ctx context.Context, g string, pg *pullGroup) {
	wait := p.opts.Source.MinRetry
	for {
		var errs []error
		for _, ep := range pg.endpoints {
			cfg := p.opts.Source
			cfg.retry = pg.retry
			cfg.SecurityGroupID, cfg.Client = g, nil
			if cfg.ReportTo == nil && secobs.PubSubObserved(p.rt) {
				cfg.ReportTo = p.rt
			}
			cfg.Dial = func(ctx context.Context) (*opcua.Client, error) { return p.opts.Dial(ctx, ep) }
			if cfg.OnError == nil && p.opts.OnError != nil {
				cfg.OnError = func(err error) { p.opts.OnError(g, err) }
			}
			ks, err := NewKeySource(ctx, cfg)
			if err == nil {
				p.install(ctx, g, pg, ks)
				return
			}
			errs = append(errs, err)
		}
		if ctx.Err() != nil {
			return
		}
		if f := p.opts.OnError; f != nil {
			err := errors.Join(errs...)
			p.obs.Push(func() { f(g, err) }, 0)
		}
		if pg.retry > 0 {
			wait = pg.retry
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		wait = min(wait*2, p.opts.Source.MaxRetry)
	}
}

// install sets ks as the KeySource of g, unless the fetch was cancelled, the
// configuration names other SKSs than pg has, or the runtime has another
// KeySource meanwhile. A ks it does not set is closed, also when
// DefaultSecurityKeyServices ends the goroutine (runtime.Goexit).
func (p *Puller) install(ctx context.Context, g string, pg *pullGroup, ks *KeySource) {
	set := false
	defer func() {
		if !set {
			_ = ks.Close()
		}
	}()
	same := pg.sameServices(p.wanted()[g])
	p.mu.Lock()
	if p.closed || ctx.Err() != nil {
		p.mu.Unlock()
		return
	}
	p.pending[g].cancel()
	delete(p.pending, g)
	set = same && p.rt.KeySource(g) == nil && p.rt.ReplaceKeySource(g, nil, ks)
	if set {
		p.sources[g] = ks
	}
	p.mu.Unlock()
	if !set {
		_ = ks.Close()
		p.Sync()
	}
}

// SecurityGroups returns the SecurityGroupIds the Puller supplies keys
// for, sorted.
func (p *Puller) SecurityGroups() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]string, 0, len(p.sources))
	for g := range p.sources {
		out = append(out, g)
	}
	sort.Strings(out)
	return out
}

// Close stops the Puller: the fetches in progress are cancelled, and the
// KeySources it set are removed from the runtime and closed. It waits for
// all of it at most the shutdown bound (10 s): application code that does
// not return (DefaultSecurityKeyServices, a Dial that ignores the
// cancellation) makes it return ErrCloseTimeout, and its goroutine ends when
// that code returns. A PullerOptions.OnError that does not return within
// the bound makes it return ErrCloseTimeout too; it must not call Close.
// Later calls return what the first returned.
func (p *Puller) Close() error {
	p.once.Do(func() {
		deadline := time.Now().Add(closeBound)
		left := func() time.Duration { return max(time.Until(deadline), time.Nanosecond) }
		close(p.stop)
		late := !waitDone(p.done, left())
		p.mu.Lock()
		p.closed = true
		for _, f := range p.pending {
			f.cancel()
		}
		p.pending = nil
		sources := p.sources
		p.sources = nil
		for g, ks := range sources {
			p.rt.ReplaceKeySource(g, ks, nil)
		}
		p.mu.Unlock()
		late = !callback.WaitBounded(&p.wg, left()) || late
		var closing sync.WaitGroup
		for _, ks := range sources {
			closing.Add(1)
			go func() {
				defer closing.Done()
				_ = ks.Close()
			}()
		}
		late = !callback.WaitBounded(&closing, left()) || late
		ctx, cancel := context.WithDeadline(context.Background(), deadline)
		defer cancel()
		late = p.obs.Close(ctx) != nil || late
		if late {
			p.closeErr = ErrCloseTimeout
		}
	})
	return p.closeErr
}

// Dropped returns the number of OnError calls dropped because too many
// waited for one that did not return.
func (p *Puller) Dropped() uint64 { return p.obs.Dropped() }

// ObserverPanics returns the number of OnError calls that panicked or ended
// their goroutine; the Puller goes on.
func (p *Puller) ObserverPanics() uint64 { return observerPanics(p.obs) }

// waitDone waits for done at most d and reports whether it was closed.
func waitDone(done <-chan struct{}, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-done:
		return true
	case <-t.C:
		return false
	}
}

// pullGroup is what the Puller pulls the keys of a SecurityGroup with: the
// SKS endpoints, and the SksPullRetryInterval of their PubSubConnections, 0
// without.
type pullGroup struct {
	endpoints []*ua.EndpointDescription
	retry     time.Duration
	// conflict: the configuration names several SKSs, which a runtime whose
	// DefaultSecurityKeyServices are those of the Puller refuses. Nothing is pulled.
	conflict error
}

// sameServices reports whether the SKSs of o, nil for no pull, are those of pg.
func (pg *pullGroup) sameServices(o *pullGroup) bool {
	return o != nil && o.conflict == nil && reflect.DeepEqual(pg.endpoints, o.endpoints)
}

// pullGroups returns, by SecurityGroupId, the SKS endpoints of the pull
// model (ApplicationType SERVER, Part 14 §6.2.5.4 Table 40) of the secured
// groups and DataSetReaders of cfg, in the order of the configuration. A
// DataSetReader without SecurityKeyServices of its own takes those of its
// ReaderGroup, and a group without takes defaults. A SecurityGroup of several
// connections has the shortest of their retry intervals.
func pullGroups(cfg *ua.PubSubConfigurationDataType, defaults []*ua.EndpointDescription) map[string]*pullGroup {
	out := map[string]*pullGroup{}
	if cfg == nil {
		return out
	}
	uses := map[string][]keyservices.Use{}
	for _, c := range cfg.Connections {
		if c == nil {
			continue
		}
		retry := pullRetryInterval(c.ConnectionProperties)
		for _, u := range keyservices.Connection(c, defaults) {
			uses[u.SecurityGroupID] = append(uses[u.SecurityGroupID], u)
			for _, ep := range u.Services {
				if ep == nil || ep.Server == nil || ep.Server.ApplicationType != ua.ApplicationTypeServer {
					continue
				}
				pg := out[u.SecurityGroupID]
				if pg == nil {
					pg = &pullGroup{}
					out[u.SecurityGroupID] = pg
				}
				if retry > 0 && (pg.retry == 0 || retry < pg.retry) {
					pg.retry = retry
				}
				if !slices.ContainsFunc(pg.endpoints, func(e *ua.EndpointDescription) bool { return sameEndpoint(e, ep) }) {
					pg.endpoints = append(pg.endpoints, ep)
				}
			}
		}
	}
	for g, pg := range out {
		if c := keyservices.Check(uses[g]); c != nil {
			pg.conflict = &pubsub.ConfigError{Path: c.Second.Path(), Msg: c.Error()}
		}
	}
	return out
}

// pullRetryInterval returns the 0:SksPullRetryInterval of the
// ConnectionProperties, a Duration: "The interval the PubSub application shall
// use to retry pulling keys after an error appeared" (Part 14 §6.2.7.4
// Table 47); 0 without one, or for a value that is none.
func pullRetryInterval(props []*ua.KeyValuePair) time.Duration {
	for _, kv := range props {
		if kv == nil || kv.Key == nil || kv.Key.NamespaceIndex != 0 || kv.Key.Name != "SksPullRetryInterval" || kv.Value == nil {
			continue
		}
		if ms, ok := kv.Value.Value().(float64); ok && ms > 0 {
			return max(msDuration(ms), time.Millisecond)
		}
	}
	return 0
}

// sameEndpoint reports whether a and b name the same SKS endpoint.
func sameEndpoint(a, b *ua.EndpointDescription) bool {
	return a.Server.ApplicationURI == b.Server.ApplicationURI && a.SecurityPolicyURI == b.SecurityPolicyURI &&
		a.EndpointURL == b.EndpointURL && slices.Equal(a.Server.DiscoveryURLs, b.Server.DiscoveryURLs) &&
		slices.EqualFunc(a.UserIdentityTokens, b.UserIdentityTokens, func(x, y *ua.UserTokenPolicy) bool {
			return x == y || x != nil && y != nil && x.TokenType == y.TokenType
		})
}
