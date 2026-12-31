// SPDX-License-Identifier: MIT

package fxcm

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"sort"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/nodeids"
	"github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uamethod"
)

// The push model of the SecurityKeyServer of a set (Part 81 §9.3
// UsePushModel, §6.8.2 PubSubKeyPushTargets, §13.4 "The ConnectionManager
// shall be able to configure the SKS for push distribution of security
// keys", E.5): "SecurityGroups are added
// to the SKS using AddSecurityGroup, PubSubKeyPushTargets are added to the
// SKS using AddPushTarget and ConnectSecurityGroups". The SKS then pushes
// the keys to the AutomationComponents, which accept them for a
// SecurityGroupId they know. "For a push model configuration, it is
// recommended that the ConnectionManager establishes the Connections on the
// AutomationComponents before updating the SKS": pushKeys is the last step
// of an establish run. A remove run removes the push targets and
// connections again (§6.7.3.3).

// errNoPush is a set with UsePushModel and a SecurityKeyServer without the
// push model.
var errNoPush = configError(ua.StatusBadNotSupported, "UsePushModel with a SecurityKeyServer that is no SecurityKeyPushServer, or a LocalSKS without a KeyPusher")

// SecurityKeyPushServer is a SecurityKeyServer with the push model (OPC
// 10000-14 §8.6, §8.7): the PubSubKeyPushTargets of a set with UsePushModel.
// LocalSKS with a KeyPusher and RemoteSKS are.
type SecurityKeyPushServer interface {
	SecurityKeyServer
	// AddPushTarget adds the push target t, or finds one with its
	// parameters (OPC 10000-14 §8.7.2), and connects the SecurityGroups t
	// names to it (§8.6.3). created reports that it added the target,
	// connected are the SecurityGroupIds that were not connected before;
	// both are also what was done when err is not nil. A target with the
	// ApplicationUri and other parameters is an error.
	AddPushTarget(ctx context.Context, sks uafx.SecurityKeyServerAddress, t *ua.PubSubKeyPushTargetDataType) (created bool, connected []string, err error)
	// DisconnectSecurityGroups disconnects the SecurityGroups from the push
	// target (§8.6.4); a target or SecurityGroup the SKS does not have is
	// no error.
	DisconnectSecurityGroups(ctx context.Context, sks uafx.SecurityKeyServerAddress, applicationURI string, securityGroupIDs []string) error
	// RemovePushTarget removes the push target (§8.7.3); one the SKS does
	// not have is no error.
	RemovePushTarget(ctx context.Context, sks uafx.SecurityKeyServerAddress, applicationURI string) error
}

// PushTargetRecord is what a Manager added to a push target of an SKS, which
// it removes when no set lists it any more.
type PushTargetRecord struct {
	// Address, SecurityPolicyURI and ServerURI are those of the
	// SecurityKeyServer of the set it was added for (§9.3); Address and
	// ServerURI identify the SKS.
	Address, SecurityPolicyURI, ServerURI string
	// ApplicationURI identifies the push target (OPC 10000-14 §8.7.2).
	ApplicationURI string
	// Created reports that the Manager added the push target.
	Created bool
	// SecurityGroups are the SecurityGroupIds the Manager connected to it,
	// sorted.
	SecurityGroups []string
}

// keyPushServer is Options.SecurityKeyServer with the push model, nil when
// it has none.
func (m *Manager) keyPushServer() SecurityKeyPushServer {
	p, ok := m.opts.SecurityKeyServer.(SecurityKeyPushServer)
	if l, local := p.(*LocalSKS); !ok || local && l.KeyPusher == nil {
		return nil
	}
	return p
}

// checkTarget checks a PubSubKeyPushTarget of a set: an ApplicationUri and
// an EndpointUrl, at least three keys (OPC 10000-14 §6.2.12.3: "The minimum
// setting for this is three"), a RetryInterval the SKS can take, and no folder or
// property without a name. Library interpretation: AddPushTarget has no argument
// for the PushTargetProperties (§8.7.2); a target with them, or with a
// PushTargetFolder, for a SecurityKeyServer that does not take them (folders,
// properties) is Bad_NotSupported rather than added without them.
func checkTarget(t *ua.PubSubKeyPushTargetDataType, folders, properties bool) error {
	switch {
	case t == nil || t.ApplicationURI == "" || t.EndpointURL == "":
		return configError(ua.StatusBadConfigurationError, "a PubSubKeyPushTarget without an ApplicationUri or EndpointUrl")
	case t.RequestedKeyCount < security.MinRequestedKeyCount:
		return configError(ua.StatusBadConfigurationError, "the RequestedKeyCount %d of the PubSubKeyPushTarget %q (OPC 10000-14 §6.2.12.3)", t.RequestedKeyCount, t.ApplicationURI)
	case math.IsNaN(t.RetryInterval) || t.RetryInterval <= 0 || t.RetryInterval > float64(math.MaxInt64/int64(time.Millisecond)):
		return configError(ua.StatusBadConfigurationError, "the RetryInterval %v of the PubSubKeyPushTarget %q", t.RetryInterval, t.ApplicationURI)
	case slices.Contains(t.PushTargetFolder, ""):
		return configError(ua.StatusBadConfigurationError, "a PushTargetFolder of the PubSubKeyPushTarget %q without a name", t.ApplicationURI)
	case slices.ContainsFunc(t.PushTargetProperties, noKey):
		return configError(ua.StatusBadConfigurationError, "a property of the PubSubKeyPushTarget %q without a key", t.ApplicationURI)
	case len(t.PushTargetFolder) > 0 && !folders, len(t.PushTargetProperties) > 0 && !properties:
		return configError(ua.StatusBadNotSupported, "the PubSubKeyPushTarget %q has a PushTargetFolder or PushTargetProperties", t.ApplicationURI)
	}
	return nil
}

// userToken is the UserTokenType of t: "The default is Anonymous" (OPC
// 10000-14 §8.7.2).
func userToken(t *ua.PubSubKeyPushTargetDataType) *ua.UserTokenPolicy {
	if t.UserTokenType == nil {
		return &ua.UserTokenPolicy{TokenType: ua.UserTokenTypeAnonymous}
	}
	return t.UserTokenType
}

// AddPushTarget implements SecurityKeyPushServer. The PushTargetFolder and the
// PushTargetProperties are those of the target of the KeyPusher (Part 81 E.5: an
// internal SKS "might use any internal method"); one it has is that of t if it has
// the parameters, the folder and, where t has any, the properties of t.
func (l *LocalSKS) AddPushTarget(_ context.Context, _ uafx.SecurityKeyServerAddress, t *ua.PubSubKeyPushTargetDataType) (created bool, connected []string, err error) {
	if l.KeyPusher == nil {
		return false, nil, errNoPush
	}
	if err := checkTarget(t, true, true); err != nil {
		return false, nil, err
	}
	want := security.PushTarget{
		ApplicationURI:    t.ApplicationURI,
		EndpointURL:       t.EndpointURL,
		SecurityPolicyURI: t.SecurityPolicyURI,
		UserTokenType:     userToken(t),
		RequestedKeyCount: t.RequestedKeyCount,
		RetryInterval:     time.Duration(t.RetryInterval * float64(time.Millisecond)),
		Folder:            t.PushTargetFolder,
		Properties:        t.PushTargetProperties,
	}
	err = l.KeyPusher.AddPushTarget(want)
	created = err == nil
	if have, ok := l.KeyPusher.PushTarget(t.ApplicationURI); err != nil && (!ok || !errors.Is(err, ua.StatusBadNodeIDExists) || !sameTarget(have.PushTarget, want)) {
		return false, nil, err
	}
	for _, g := range t.SecurityGroups {
		replaced, err := l.KeyPusher.ConnectSecurityGroup(t.ApplicationURI, g)
		if err != nil {
			return created, connected, err
		}
		if !replaced {
			connected = append(connected, g)
		}
	}
	return created, connected, nil
}

// sameTarget reports whether a has the parameters of b (OPC 10000-14
// §8.7.2).
func sameTarget(a, b security.PushTarget) bool {
	return a.EndpointURL == b.EndpointURL && a.SecurityPolicyURI == b.SecurityPolicyURI &&
		*a.UserTokenType == *b.UserTokenType && a.RequestedKeyCount == b.RequestedKeyCount &&
		a.RetryInterval == b.RetryInterval && slices.Equal(a.Folder, b.Folder) &&
		(len(b.Properties) == 0 || sameElements(a.Properties, b.Properties))
}

// DisconnectSecurityGroups implements SecurityKeyPushServer.
func (l *LocalSKS) DisconnectSecurityGroups(_ context.Context, _ uafx.SecurityKeyServerAddress, applicationURI string, securityGroupIDs []string) error {
	if l.KeyPusher == nil {
		return errNoPush
	}
	for _, g := range securityGroupIDs {
		// Bad_NotFound: there is no such push target.
		if err := l.KeyPusher.DisconnectSecurityGroup(applicationURI, g); err != nil && !errors.Is(err, ua.StatusBadNotFound) {
			return err
		}
	}
	return nil
}

// RemovePushTarget implements SecurityKeyPushServer.
func (l *LocalSKS) RemovePushTarget(_ context.Context, _ uafx.SecurityKeyServerAddress, applicationURI string) error {
	if l.KeyPusher == nil {
		return errNoPush
	}
	if err := l.KeyPusher.RemovePushTarget(applicationURI); !errors.Is(err, ua.StatusBadNotFound) {
		return err
	}
	return nil
}

// AddPushTarget implements SecurityKeyPushServer: AddPushTarget of
// PublishSubscribe.KeyPushTargets, or of the PushTargetFolder in it, and ConnectSecurityGroups of the target,
// in one session.
func (r *RemoteSKS) AddPushTarget(ctx context.Context, sks uafx.SecurityKeyServerAddress, t *ua.PubSubKeyPushTargetDataType) (created bool, connected []string, err error) {
	if err := checkTarget(t, true, false); err != nil {
		return false, nil, err
	}
	s, err := r.dial(ctx, sks)
	if err != nil {
		return false, nil, err
	}
	defer func() { _ = s.Close(context.WithoutCancel(ctx)) }()
	folder, err := folderNode(ctx, s, id.PublishSubscribeKeyPushTargets, t.PushTargetFolder)
	if err != nil {
		return false, nil, err
	}
	in := uamethod.PubSubKeyPushTargetFolderTypeAddPushTargetInput{
		ApplicationURI:    t.ApplicationURI,
		EndpointURL:       t.EndpointURL,
		SecurityPolicyURI: t.SecurityPolicyURI,
		UserTokenType:     userToken(t),
		RequestedKeyCount: t.RequestedKeyCount,
		RetryInterval:     t.RetryInterval,
	}
	res, err := callFolder(ctx, s, folder, id.PublishSubscribeKeyPushTargets, id.PublishSubscribeKeyPushTargetsAddPushTarget, id.PubSubKeyPushTargetFolderTypeAddPushTarget, in.Pack())
	if err != nil {
		return false, nil, fmt.Errorf("fxcm: AddPushTarget %q: %w", t.ApplicationURI, err)
	}
	if bad(res.StatusCode) {
		return false, nil, fmt.Errorf("fxcm: AddPushTarget %q: %w", t.ApplicationURI, res.StatusCode)
	}
	// Good_DataIgnored: the target was there (§8.7.2).
	created = res.StatusCode != ua.StatusGoodDataIgnored
	var out uamethod.PubSubKeyPushTargetFolderTypeAddPushTargetOutput
	if out.Unpack(res.OutputArguments) != nil || out.PushTargetID == nil {
		return created, nil, fmt.Errorf("fxcm: AddPushTarget %q: %w", t.ApplicationURI, ua.StatusBadUnexpectedError)
	}
	if !created && len(t.PushTargetFolder) > 0 {
		if err := inFolder(ctx, s, out.PushTargetID, folder); err != nil {
			return false, nil, err
		}
	}
	var nodes []*ua.NodeID
	for _, g := range t.SecurityGroups {
		nid, err := groupNode(ctx, s, g)
		if err == nil && nid == nil {
			err = fmt.Errorf("fxcm: the SecurityGroup %q of the PubSubKeyPushTarget %q: %w", g, t.ApplicationURI, ua.StatusBadNoMatch)
		}
		if err != nil {
			return created, nil, err
		}
		nodes = append(nodes, nid)
	}
	if len(nodes) == 0 {
		return created, nil, nil
	}
	connect := uamethod.PubSubKeyPushTargetTypeConnectSecurityGroupsInput{SecurityGroupIDs: nodes}
	res, err = s.Call(ctx, &ua.CallMethodRequest{ObjectID: out.PushTargetID, MethodID: ua.NewNumericNodeID(0, id.PubSubKeyPushTargetTypeConnectSecurityGroups), InputArguments: connect.Pack()})
	var results uamethod.PubSubKeyPushTargetTypeConnectSecurityGroupsOutput
	if err == nil {
		err = groupResults(res, &results, &results.ConnectResults, len(nodes))
	}
	if err != nil {
		return created, nil, fmt.Errorf("fxcm: ConnectSecurityGroups of %q: %w", t.ApplicationURI, err)
	}
	for i, st := range results.ConnectResults {
		switch {
		case bad(st):
			err = fmt.Errorf("fxcm: ConnectSecurityGroups of %q: SecurityGroup %q: %w", t.ApplicationURI, t.SecurityGroups[i], st)
		case st != ua.StatusGoodEntryReplaced: // §8.6.3: it was connected
			connected = append(connected, t.SecurityGroups[i])
		}
	}
	return created, connected, err
}

// groupResults takes the result of a Method with a StatusCode per
// SecurityGroup in out, whose results must be of want SecurityGroups.
func groupResults(res *ua.CallMethodResult, out interface{ Unpack([]*ua.Variant) error }, results *[]ua.StatusCode, want int) error {
	if bad(res.StatusCode) {
		return res.StatusCode
	}
	if out.Unpack(res.OutputArguments) != nil || len(*results) != want {
		return ua.StatusBadUnexpectedError
	}
	return nil
}

// targetNode is the NodeId of the push target with the ApplicationUri, nil
// when the SKS has none: "The ApplicationUri is used as name of the
// resulting PubSubKeyPushTarget object" (OPC 10000-14 §8.7.2). It is in
// KeyPushTargets or one of its folders, which organize others (§8.7.1). Two with
// the name are an error: one may not be the Manager's.
func targetNode(ctx context.Context, s Session, applicationURI string) (target, folder *ua.NodeID, err error) {
	organizes := ua.NewNumericNodeID(0, id.Organizes)
	folders := []*ua.NodeID{ua.NewNumericNodeID(0, id.PublishSubscribeKeyPushTargets)}
	for i := 0; i < len(folders); i++ {
		refs, err := browseSKS(ctx, s, folders[i], ua.BrowseDirectionForward, id.HierarchicalReferences)
		if i > 0 && errors.Is(err, ua.StatusBadNodeIDUnknown) {
			continue // removed meanwhile
		}
		if err != nil {
			return nil, nil, err
		}
		for _, ref := range refs {
			switch n := nodeids.Target(ref); {
			case organizes.Equal(ref.ReferenceTypeID):
				if !slices.ContainsFunc(folders, n.Equal) {
					folders = append(folders, n)
				}
			case ref.BrowseName.Name != applicationURI:
			case target != nil:
				return nil, nil, fmt.Errorf("fxcm: the SKS has two PubSubKeyPushTargets %q: %w", applicationURI, ua.StatusBadTooManyMatches)
			default:
				target, folder = n, folders[i]
			}
		}
	}
	return target, folder, nil
}

// DisconnectSecurityGroups implements SecurityKeyPushServer.
func (r *RemoteSKS) DisconnectSecurityGroups(ctx context.Context, sks uafx.SecurityKeyServerAddress, applicationURI string, securityGroupIDs []string) error {
	s, err := r.dial(ctx, sks)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close(context.WithoutCancel(ctx)) }()
	target, _, err := targetNode(ctx, s, applicationURI)
	if err != nil || target == nil {
		return err
	}
	var nodes []*ua.NodeID
	for _, g := range securityGroupIDs {
		nid, err := groupNode(ctx, s, g)
		if err != nil {
			return err
		}
		if nid != nil { // one the SKS does not have is not connected
			nodes = append(nodes, nid)
		}
	}
	if len(nodes) == 0 {
		return nil
	}
	in := uamethod.PubSubKeyPushTargetTypeDisconnectSecurityGroupsInput{SecurityGroupIDs: nodes}
	res, err := s.Call(ctx, &ua.CallMethodRequest{ObjectID: target, MethodID: ua.NewNumericNodeID(0, id.PubSubKeyPushTargetTypeDisconnectSecurityGroups), InputArguments: in.Pack()})
	var out uamethod.PubSubKeyPushTargetTypeDisconnectSecurityGroupsOutput
	if err == nil {
		err = groupResults(res, &out, &out.DisconnectResults, len(nodes))
	}
	for _, st := range out.DisconnectResults {
		if bad(st) && st != ua.StatusBadNodeIDUnknown {
			err = st
		}
	}
	// Bad_NodeIdUnknown: the target or SecurityGroup was removed meanwhile.
	if err != nil && !errors.Is(err, ua.StatusBadNodeIDUnknown) {
		return fmt.Errorf("fxcm: DisconnectSecurityGroups of %q: %w", applicationURI, err)
	}
	return nil
}

// RemovePushTarget implements SecurityKeyPushServer.
func (r *RemoteSKS) RemovePushTarget(ctx context.Context, sks uafx.SecurityKeyServerAddress, applicationURI string) error {
	s, err := r.dial(ctx, sks)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close(context.WithoutCancel(ctx)) }()
	target, folder, err := targetNode(ctx, s, applicationURI)
	if err != nil || target == nil {
		return err
	}
	in := uamethod.PubSubKeyPushTargetFolderTypeRemovePushTargetInput{PushTargetID: target}
	res, err := callFolder(ctx, s, folder, id.PublishSubscribeKeyPushTargets, id.PublishSubscribeKeyPushTargetsRemovePushTarget, id.PubSubKeyPushTargetFolderTypeRemovePushTarget, in.Pack())
	switch {
	case err != nil:
		return fmt.Errorf("fxcm: RemovePushTarget %q: %w", applicationURI, err)
	case res.StatusCode == ua.StatusBadNodeIDUnknown:
		return nil // removed meanwhile
	case bad(res.StatusCode):
		return fmt.Errorf("fxcm: RemovePushTarget %q: %w", applicationURI, res.StatusCode)
	}
	return nil
}

func pushKey(address, serverURI, applicationURI string) string {
	return "push/" + hashKey(address, serverURI, applicationURI)
}

func (r PushTargetRecord) key() string { return pushKey(r.Address, r.ServerURI, r.ApplicationURI) }

// PushTargets returns the push targets the Manager added to an SKS or
// connected SecurityGroups to, and has not removed (with a Store also those
// of before a restart), sorted.
func (m *Manager) PushTargets() []PushTargetRecord {
	m.sksMu.Lock()
	defer m.sksMu.Unlock()
	out := make([]PushTargetRecord, 0, len(m.pushTargets))
	for _, r := range m.pushTargets {
		r.SecurityGroups = slices.Clone(r.SecurityGroups)
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].key() < out[j].key() })
	return out
}

// ownTarget records r, durably with a Store: what the Manager added to a
// push target, removed when it has nothing.
func (m *Manager) ownTarget(r PushTargetRecord) error {
	rec := pushRecord(r)
	return ownSKS(m, &m.pushTargets, r.key(), r, r.Created || len(r.SecurityGroups) > 0, &rec)
}

// addedTarget adds what AddPushTarget did to the record of the push target.
func (m *Manager) addedTarget(at uafx.SecurityKeyServerAddress, applicationURI string, created bool, connected []string) error {
	if !created && len(connected) == 0 {
		return nil
	}
	r := PushTargetRecord{Address: at.Address, ServerURI: at.ServerURI, ApplicationURI: applicationURI}
	for _, have := range m.PushTargets() {
		if have.key() == r.key() {
			r = have
		}
	}
	r.SecurityPolicyURI = at.SecurityPolicyURI
	if created { // the SKS has no connections of one before
		r.Created, r.SecurityGroups = true, nil
	}
	r.SecurityGroups = append(r.SecurityGroups, connected...)
	slices.Sort(r.SecurityGroups)
	r.SecurityGroups = slices.Compact(r.SecurityGroups)
	return m.ownTarget(r)
}

// pushKeys is the SKS step of an establish run in the push model: after the
// AutomationComponents are configured (E.5) the SecurityGroups and the
// PubSubKeyPushTargets of the set are added to its SKS (§6.7.3.2). A failure
// fails every Connection of the set, as in the pull model.
func (x *run) pushKeys(ctx context.Context) {
	conf := x.m.sksOf(x.cfg)
	if conf == nil || !conf.UsePushModel || x.anyFailed() {
		return
	}
	if err := x.addPush(ctx, conf); err != nil {
		x.failAll(err)
		x.stop(ctx)
	}
}

// addPush adds the SecurityGroups of the set to its SKS, then the
// PubSubKeyPushTargets, and connects their SecurityGroups.
func (x *run) addPush(ctx context.Context, conf *uafx.SecurityKeyServerAddressConf) error {
	if err := x.m.sksStep.acquire(ctx); err != nil {
		return fmt.Errorf("fxcm: waiting for the SKS step of another run: %w", err)
	}
	defer x.m.sksStep.release()
	if _, err := x.addGroups(ctx, conf); err != nil {
		return err
	}
	at, p := sksAddress(conf), x.m.keyPushServer()
	for _, t := range conf.PubSubKeyPushTargets {
		cctx, cancel := context.WithTimeout(ctx, x.m.opts.CallTimeout)
		created, connected, err := p.AddPushTarget(cctx, at, t)
		cancel()
		// What was done is recorded also when the rest failed.
		if e := x.m.addedTarget(at, t.ApplicationURI, created, connected); err == nil {
			err = e
		}
		if err != nil {
			return err
		}
		x.m.log.Debug("fxcm: PubSubKeyPushTarget on the SKS", "set", x.r.key.String(), "run", x.r.id, "sks", at.Address, "target", t.ApplicationURI, "created", created, "connected", connected)
	}
	return nil
}

// needs reports whether a set of cfgs has the push target r on its SKS, and
// the SecurityGroups they connect to it.
func needs(cfgs []*Config, local bool, r PushTargetRecord) (groups []string, used bool) {
	for _, c := range cfgs {
		s := sksAt(c, local, r.Address, r.ServerURI)
		if s == nil || !s.UsePushModel {
			continue
		}
		for _, t := range s.PubSubKeyPushTargets {
			if t != nil && t.ApplicationURI == r.ApplicationURI {
				groups, used = append(groups, t.SecurityGroups...), true
			}
		}
	}
	return groups, used
}

// minus returns the elements of a that are not in b.
func minus(a, b []string) []string {
	return slices.DeleteFunc(slices.Clone(a), func(s string) bool { return slices.Contains(b, s) })
}

// removeTarget removes what the Manager added to the push target r: the
// target when no other set has it (used), otherwise the connections of the
// SecurityGroups no other set connects (need). Of a target the SKS had
// before only the connections are the Manager's.
func (m *Manager) removeTarget(ctx context.Context, r PushTargetRecord, need []string, used bool) error {
	p := m.keyPushServer()
	if p == nil {
		return errNoPush
	}
	at := uafx.SecurityKeyServerAddress{Address: r.Address, SecurityPolicyURI: r.SecurityPolicyURI, ServerURI: r.ServerURI, UsePushModel: true}
	ctx, cancel := context.WithTimeout(ctx, m.opts.CallTimeout)
	defer cancel()
	var err error
	if r.Created && !used {
		err = p.RemovePushTarget(ctx, at, r.ApplicationURI)
		r.Created, r.SecurityGroups = false, nil
	} else {
		err = p.DisconnectSecurityGroups(ctx, at, r.ApplicationURI, minus(r.SecurityGroups, need))
		r.SecurityGroups = minus(r.SecurityGroups, minus(r.SecurityGroups, need))
	}
	if err != nil {
		return err
	}
	return m.ownTarget(r)
}
