// SPDX-License-Identifier: MIT

package fxcm

import (
	"bytes"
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
	"github.com/otfabric/go-opcua/uafx/fxstore"
	"github.com/otfabric/go-opcua/uamethod"
)

// The SecurityKeyServer of a set (Part 81 §6.8.2, §9.3, F.1.10): with
// Options.SecurityKeyServer an establish run adds the SecurityGroups of the
// set to the SKS before it configures the AutomationComponents (§6.7.3.2;
// E.5 recommends this order for the pull model), and tells the
// AutomationComponents where to pull the keys from (E.5: "SecurityKeyServer
// and SecurityGroupIds ... are configured by the ConnectionManager on the
// AutomationComponent as part of the EstablishConnections Call"), as the
// SecurityKeyServices of OPC 10000-14 §6.2.5.4. A remove run whose
// endpoints were all removed removes the SecurityGroups again (§6.7.3.3).
// With UsePushModel the SKS is configured after the AutomationComponents,
// with the PubSubKeyPushTargets (skspush.go).

// ErrSKSConnection is in the chain of an error of a SecurityKeyServer when
// no session with the SKS could be opened: the Connections of the set fail
// with ExternalSksConnectionError (§10.25). Any other error of a
// SecurityKeyServer is ExternalSksProcessingError.
var ErrSKSConnection = errors.New("fxcm: no session with the SKS")

// SecurityKeyServer configures SecurityGroups on the SKS of a set: the
// SecurityKeyServerAddress (§10.45) has the current values of the
// SecurityKeyServer of the set (§9.3). LocalSKS is a KeyService in the
// process of the ConnectionManager (§9.3.2: "If the SKS is co-located with
// the ConnectionManager, the ConnectionManager may use internal
// vendor-specific communication with the SKS"), RemoteSKS a server with the
// SKS Methods of OPC 10000-14 §8.
type SecurityKeyServer interface {
	// AddSecurityGroup adds the SecurityGroup g, or finds one with its
	// parameters (OPC 10000-14 §8.5.2); created reports that it added
	// it. A SecurityGroup with the Name and other parameters is an error.
	AddSecurityGroup(ctx context.Context, sks uafx.SecurityKeyServerAddress, g *ua.SecurityGroupDataType) (created bool, err error)
	// RemoveSecurityGroup removes the SecurityGroup (OPC 10000-14
	// §8.5.3); one the SKS does not have is no error.
	RemoveSecurityGroup(ctx context.Context, sks uafx.SecurityKeyServerAddress, securityGroupID string) error
}

// SecurityGroupOptions is optionally implemented by a SecurityKeyServer. If it
// reports true, its AddSecurityGroup applies the RolePermissions, the
// GroupProperties and the SecurityGroupFolder of a SecurityGroup (OPC 10000-14
// §6.2.12.2), for which the AddSecurityGroup Method has no argument (§8.5.2). A
// Manager refuses a set whose SecurityGroups have any of them otherwise
// (Bad_NotSupported), but for the SecurityGroupFolder with a RemoteSKS, which
// takes one the SKS has.
type SecurityGroupOptions interface {
	TakesSecurityGroupOptions() bool
}

// SecurityGroupRecord is a SecurityGroup a Manager added to an SKS, which
// it removes when no set lists it any more.
type SecurityGroupRecord struct {
	// Address, SecurityPolicyURI and ServerURI are those of the
	// SecurityKeyServer of the set it was added for (§9.3); Address and
	// ServerURI identify the SKS.
	Address, SecurityPolicyURI, ServerURI string
	SecurityGroupID                       string
}

// LocalSKS is a SecurityKeyServer of a KeyService in the process of the
// ConnectionManager, such as the one a server serves with
// server.EnableSecurityKeyService. The address of the set is not used; it may
// be empty (§9.3.2).
type LocalSKS struct {
	KeyService *security.KeyService
	// KeyPusher pushes the keys of KeyService to the PubSubKeyPushTargets
	// of the sets with UsePushModel. Nil: such a set fails with
	// Bad_NotSupported.
	KeyPusher *security.KeyPusher
}

// TakesSecurityGroupOptions implements SecurityGroupOptions: "An SKS that is
// internal ... may not implement the AddSecurityGroup and AddPushTarget Methods.
// Instead, it might use any internal method" (Part 81 E.5).
func (l *LocalSKS) TakesSecurityGroupOptions() bool { return true }

// AddSecurityGroup implements SecurityKeyServer. The RolePermissions restrict who
// gets the keys, next to the Authorizer of the KeyService (OPC 10000-14 §8.3.2). A
// SecurityGroup that the KeyService has is the one of g if it has the parameters and,
// where g has any, the RolePermissions and GroupProperties of g.
func (l *LocalSKS) AddSecurityGroup(_ context.Context, _ uafx.SecurityKeyServerAddress, g *ua.SecurityGroupDataType) (bool, error) {
	cfg, err := groupConfig(g)
	if err != nil {
		return false, err
	}
	err = l.KeyService.AddSecurityGroup(cfg)
	if err == nil {
		return true, nil
	}
	if have, ok := l.KeyService.SecurityGroup(cfg.SecurityGroupID); ok && errors.Is(err, ua.StatusBadNodeIDExists) && sameGroup(have, cfg) {
		return false, nil
	}
	return false, err
}

// RemoveSecurityGroup implements SecurityKeyServer.
func (l *LocalSKS) RemoveSecurityGroup(_ context.Context, _ uafx.SecurityKeyServerAddress, securityGroupID string) error {
	// Bad_NotFound: there is no such SecurityGroup.
	if err := l.KeyService.RemoveSecurityGroup(securityGroupID); !errors.Is(err, ua.StatusBadNotFound) {
		return err
	}
	return nil
}

// RemoteSKS is a SecurityKeyServer reached with Dialer, always with
// SecurityMode SignAndEncrypt (§9.3), the SecurityPolicyUri and the
// ServerUri of the set: AddSecurityGroup and RemoveSecurityGroup of
// PublishSubscribe.SecurityGroups, GetSecurityGroup of PublishSubscribe
// (OPC 10000-14 §8.5.2, §8.5.3, §8.3.3), one session per operation. The
// identity of the Dialer must be allowed to configure the SKS.
// A SecurityGroup or push target with a folder is added to that folder, which the
// SKS must have: folders are not added, as RemoveSecurityGroupFolder and
// RemovePushTargetFolder remove one with all that others added to it (§8.5.5,
// §8.7.5).
type RemoteSKS struct {
	Dialer Dialer
}

// dial opens the session. An empty Address is that of a co-located SKS
// (§9.3.2), which is no remote one.
func (r *RemoteSKS) dial(ctx context.Context, sks uafx.SecurityKeyServerAddress) (Session, error) {
	if sks.Address == "" {
		return nil, configError(ua.StatusBadConfigurationError, "the SecurityKeyServer has no Address: a co-located SKS (§9.3.2) is not a RemoteSKS")
	}
	s, err := r.Dialer.Dial(ctx, ServerAddress{
		Address: sks.Address, SecurityMode: ua.MessageSecurityModeSignAndEncrypt,
		SecurityPolicyURI: sks.SecurityPolicyURI, ServerURI: sks.ServerURI,
	})
	if err != nil {
		return nil, fmt.Errorf("%w %s: %w", ErrSKSConnection, sks.Address, err)
	}
	return s, nil
}

// callSKS calls a Method of an SKS with the InputArguments of its contract
// (package uamethod).
func callSKS(ctx context.Context, s Session, object, method uint32, in []*ua.Variant) (*ua.CallMethodResult, error) {
	return s.Call(ctx, &ua.CallMethodRequest{ObjectID: ua.NewNumericNodeID(0, object), MethodID: ua.NewNumericNodeID(0, method), InputArguments: in})
}

// AddSecurityGroup implements SecurityKeyServer.
func (r *RemoteSKS) AddSecurityGroup(ctx context.Context, sks uafx.SecurityKeyServerAddress, g *ua.SecurityGroupDataType) (bool, error) {
	cfg, err := groupConfig(g)
	if err != nil {
		return false, err
	}
	if err := checkPlain(g, true); err != nil {
		return false, err
	}
	s, err := r.dial(ctx, sks)
	if err != nil {
		return false, err
	}
	defer func() { _ = s.Close(context.WithoutCancel(ctx)) }()
	folder, err := folderNode(ctx, s, id.PublishSubscribeSecurityGroups, g.SecurityGroupFolder)
	if err != nil {
		return false, err
	}
	in := uamethod.SecurityGroupFolderTypeAddSecurityGroupInput{
		SecurityGroupName: cfg.SecurityGroupID,
		KeyLifetime:       g.KeyLifetime,
		SecurityPolicyURI: cfg.SecurityPolicyURI,
		MaxFutureKeyCount: cfg.MaxFutureKeyCount,
		MaxPastKeyCount:   cfg.MaxPastKeyCount,
	}
	res, err := callFolder(ctx, s, folder, id.PublishSubscribeSecurityGroups, id.PublishSubscribeSecurityGroupsAddSecurityGroup, id.SecurityGroupFolderTypeAddSecurityGroup, in.Pack())
	switch {
	case err != nil:
		return false, fmt.Errorf("fxcm: AddSecurityGroup %q: %w", cfg.SecurityGroupID, err)
	case res.StatusCode == ua.StatusGoodDataIgnored:
		if len(g.SecurityGroupFolder) == 0 {
			return false, nil
		}
		var out uamethod.SecurityGroupFolderTypeAddSecurityGroupOutput
		if out.Unpack(res.OutputArguments) != nil || out.SecurityGroupNodeID == nil {
			return false, fmt.Errorf("fxcm: AddSecurityGroup %q: %w", cfg.SecurityGroupID, ua.StatusBadUnexpectedError)
		}
		return false, inFolder(ctx, s, out.SecurityGroupNodeID, folder)
	case bad(res.StatusCode):
		return false, fmt.Errorf("fxcm: AddSecurityGroup %q: %w", cfg.SecurityGroupID, res.StatusCode)
	}
	return true, nil
}

// RemoveSecurityGroup implements SecurityKeyServer.
func (r *RemoteSKS) RemoveSecurityGroup(ctx context.Context, sks uafx.SecurityKeyServerAddress, securityGroupID string) error {
	s, err := r.dial(ctx, sks)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close(context.WithoutCancel(ctx)) }()
	nid, err := groupNode(ctx, s, securityGroupID)
	if err != nil || nid == nil {
		return err
	}
	folder, err := parentNode(ctx, s, nid)
	if err != nil {
		return err
	}
	remove := uamethod.SecurityGroupFolderTypeRemoveSecurityGroupInput{SecurityGroupNodeID: nid}
	res, err := callFolder(ctx, s, folder, id.PublishSubscribeSecurityGroups, id.PublishSubscribeSecurityGroupsRemoveSecurityGroup, id.SecurityGroupFolderTypeRemoveSecurityGroup, remove.Pack())
	switch {
	case err != nil:
		return fmt.Errorf("fxcm: RemoveSecurityGroup %q: %w", securityGroupID, err)
	case res.StatusCode == ua.StatusBadNodeIDUnknown:
		return nil // removed meanwhile
	case bad(res.StatusCode):
		return fmt.Errorf("fxcm: RemoveSecurityGroup %q: %w", securityGroupID, res.StatusCode)
	}
	return nil
}

// groupNode is the NodeId of a SecurityGroup (GetSecurityGroup, OPC
// 10000-14 §8.3.3), nil when the SKS has none with the SecurityGroupId.
func groupNode(ctx context.Context, s Session, securityGroupID string) (*ua.NodeID, error) {
	get := uamethod.PubSubKeyServiceTypeGetSecurityGroupInput{SecurityGroupID: securityGroupID}
	res, err := callSKS(ctx, s, id.PublishSubscribe, id.PublishSubscribeGetSecurityGroup, get.Pack())
	if err != nil {
		return nil, fmt.Errorf("fxcm: GetSecurityGroup %q: %w", securityGroupID, err)
	}
	if st := res.StatusCode; st == ua.StatusBadNoMatch || st == ua.StatusBadNotFound {
		// §8.3.3 Bad_NoMatch: there is no such SecurityGroup (Bad_NotFound
		// from SKSs that answer so).
		return nil, nil
	}
	var out uamethod.PubSubKeyServiceTypeGetSecurityGroupOutput
	if bad(res.StatusCode) || out.Unpack(res.OutputArguments) != nil || out.SecurityGroupNodeID == nil {
		return nil, fmt.Errorf("fxcm: GetSecurityGroup %q: %w", securityGroupID, orBad(res.StatusCode))
	}
	return out.SecurityGroupNodeID, nil
}

// browseSKS returns the References of a node of an SKS, all of them, with the
// local TargetNodes.
func browseSKS(ctx context.Context, s Session, n *ua.NodeID, dir ua.BrowseDirection, refType uint32) ([]*ua.ReferenceDescription, error) {
	res, err := s.Browse(ctx, &ua.BrowseRequest{NodesToBrowse: []*ua.BrowseDescription{{
		NodeID: n, BrowseDirection: dir, ReferenceTypeID: ua.NewNumericNodeID(0, refType), IncludeSubtypes: true,
		NodeClassMask: uint32(ua.NodeClassObject), ResultMask: uint32(ua.BrowseResultMaskBrowseName | ua.BrowseResultMaskReferenceTypeID),
	}}})
	switch {
	case err != nil:
	case len(res.Results) != 1 || res.Results[0] == nil:
		err = ua.StatusBadUnexpectedError
	case bad(res.Results[0].StatusCode):
		err = res.Results[0].StatusCode
	case len(res.Results[0].ContinuationPoint) > 0:
		// Not all of them: what is looked for may be among the others.
		err = ua.StatusBadTooManyMatches
	}
	if err != nil {
		return nil, fmt.Errorf("fxcm: Browse of %s of the SKS: %w", n, err)
	}
	return slices.DeleteFunc(res.Results[0].References, func(r *ua.ReferenceDescription) bool {
		return nodeids.Target(r) == nil || r.BrowseName == nil
	}), nil
}

// folderNode is the NodeId of the folder with the path below the root folder of
// SecurityGroups or push targets, which organize their folders (OPC 10000-14
// §8.5.1, §8.7.1).
func folderNode(ctx context.Context, s Session, root uint32, path []string) (*ua.NodeID, error) {
	n := ua.NewNumericNodeID(0, root)
	for _, name := range path {
		refs, err := browseSKS(ctx, s, n, ua.BrowseDirectionForward, id.Organizes)
		if err != nil {
			return nil, err
		}
		i := slices.IndexFunc(refs, func(r *ua.ReferenceDescription) bool { return r.BrowseName.Name == name })
		if i < 0 {
			return nil, fmt.Errorf("fxcm: the SKS has no folder %q: %w", path, ua.StatusBadNotFound)
		}
		n = nodeids.Target(refs[i])
	}
	return n, nil
}

// parentNode is the folder of a SecurityGroup or push target, which "is referenced
// only from one folder" (OPC 10000-14 §8.5.1, §8.7.1), nil when the SKS does not
// say.
func parentNode(ctx context.Context, s Session, n *ua.NodeID) (*ua.NodeID, error) {
	refs, err := browseSKS(ctx, s, n, ua.BrowseDirectionInverse, id.HasComponent)
	if err != nil || len(refs) == 0 {
		return nil, err
	}
	return nodeids.Target(refs[0]), nil
}

// inFolder is an error if the SecurityGroup or push target n, which the SKS had
// before, is not in the folder. Library interpretation: the folder is one of the
// parameters that have to match (OPC 10000-14 §8.5.2, §8.7.2).
func inFolder(ctx context.Context, s Session, n, folder *ua.NodeID) error {
	have, err := parentNode(ctx, s, n)
	if err == nil && !folder.Equal(have) {
		err = fmt.Errorf("fxcm: %s is in another folder of the SKS: %w", n, ua.StatusBadNodeIDExists)
	}
	return err
}

// callFolder calls a Method of a folder, nil for the root folder, which has the
// Method rootMethod; the others have typeMethod of their type.
func callFolder(ctx context.Context, s Session, folder *ua.NodeID, root, rootMethod, typeMethod uint32, in []*ua.Variant) (*ua.CallMethodResult, error) {
	if folder == nil || folder.Equal(ua.NewNumericNodeID(0, root)) {
		return callSKS(ctx, s, root, rootMethod, in)
	}
	return s.Call(ctx, &ua.CallMethodRequest{ObjectID: folder, MethodID: ua.NewNumericNodeID(0, typeMethod), InputArguments: in})
}

// orBad is st, or Bad_UnexpectedError for a Good result without the
// output a Method has.
func orBad(st ua.StatusCode) ua.StatusCode {
	if bad(st) {
		return st
	}
	return ua.StatusBadUnexpectedError
}

// groupConfig is the SecurityGroupConfig of g, checked by checkGroup.
func groupConfig(g *ua.SecurityGroupDataType) (security.SecurityGroupConfig, error) {
	if err := checkGroup(g); err != nil {
		return security.SecurityGroupConfig{}, err
	}
	return security.SecurityGroupConfig{
		SecurityGroupID:   groupID(g),
		SecurityPolicyURI: g.SecurityPolicyURI,
		KeyLifetime:       time.Duration(g.KeyLifetime * float64(time.Millisecond)),
		MaxFutureKeyCount: g.MaxFutureKeyCount,
		MaxPastKeyCount:   g.MaxPastKeyCount,

		SecurityGroupFolder: g.SecurityGroupFolder,
		RolePermissions:     g.RolePermissions,
		GroupProperties:     g.GroupProperties,
	}, nil
}

// noKey tells whether a property has no key.
func noKey(p *ua.KeyValuePair) bool { return p == nil || p.Key == nil || p.Key.Name == "" }

// groupID is the SecurityGroupId of g: its Name when it has none (OPC
// 10000-14 §6.2.12.2: "The SecurityGroupId shall match the Name field").
func groupID(g *ua.SecurityGroupDataType) string {
	if g.SecurityGroupID != "" {
		return g.SecurityGroupID
	}
	return g.Name
}

// checkGroup checks a SecurityGroup of a set: a Name, a SecurityGroupId
// that is empty or the Name (OPC 10000-14 §6.2.12.2), a KeyLifetime the SKS
// can take, and no folder, role or property without a name.
func checkGroup(g *ua.SecurityGroupDataType) error {
	switch {
	case g == nil || g.Name == "":
		return configError(ua.StatusBadConfigurationError, "a SecurityGroup without a Name")
	case g.SecurityGroupID != "" && g.SecurityGroupID != g.Name:
		return configError(ua.StatusBadConfigurationError, "the SecurityGroupId %q of the SecurityGroup %q is not its Name (OPC 10000-14 §6.2.12.2)", g.SecurityGroupID, g.Name)
	case math.IsNaN(g.KeyLifetime) || g.KeyLifetime <= 0 || g.KeyLifetime > float64(math.MaxInt64/int64(time.Millisecond)):
		return configError(ua.StatusBadConfigurationError, "the KeyLifetime %v of the SecurityGroup %q", g.KeyLifetime, g.Name)
	case slices.Contains(g.SecurityGroupFolder, ""):
		return configError(ua.StatusBadConfigurationError, "a SecurityGroupFolder of the SecurityGroup %q without a name", g.Name)
	case slices.ContainsFunc(g.RolePermissions, func(p *ua.RolePermissionType) bool {
		return p == nil || p.RoleID == nil || p.RoleID.Equal(ua.NewTwoByteNodeID(0))
	}):
		return configError(ua.StatusBadConfigurationError, "RolePermissions of the SecurityGroup %q without a RoleId", g.Name)
	case slices.ContainsFunc(g.GroupProperties, noKey):
		return configError(ua.StatusBadConfigurationError, "a property of the SecurityGroup %q without a key", g.Name)
	}
	return nil
}

// checkPlain refuses a SecurityGroup that needs SecurityGroupOptions, folders
// tells whether a SecurityGroupFolder does not. Library interpretation:
// AddSecurityGroup has no argument for RolePermissions and GroupProperties (OPC
// 10000-14 §8.5.2); a SecurityGroup with any of them is Bad_NotSupported rather than
// added without them.
func checkPlain(g *ua.SecurityGroupDataType, folders bool) error {
	if len(g.RolePermissions) > 0 || len(g.GroupProperties) > 0 || len(g.SecurityGroupFolder) > 0 && !folders {
		return configError(ua.StatusBadNotSupported, "the SecurityGroup %q has RolePermissions, GroupProperties or a SecurityGroupFolder", g.Name)
	}
	return nil
}

// takesGroupOptions reports whether sks implements SecurityGroupOptions.
func takesGroupOptions(sks SecurityKeyServer) bool {
	o, ok := sks.(SecurityGroupOptions)
	return ok && o.TakesSecurityGroupOptions()
}

// sameGroup reports whether a has the parameters of b (OPC 10000-14
// §8.5.2), and the RolePermissions and GroupProperties if b has any.
func sameGroup(a, b security.SecurityGroupConfig) bool {
	return a.SecurityPolicyURI == b.SecurityPolicyURI && a.KeyLifetime == b.KeyLifetime &&
		a.MaxFutureKeyCount == b.MaxFutureKeyCount && a.MaxPastKeyCount == b.MaxPastKeyCount &&
		slices.Equal(a.SecurityGroupFolder, b.SecurityGroupFolder) &&
		(len(b.RolePermissions) == 0 || sameElements(a.RolePermissions, b.RolePermissions)) &&
		(len(b.GroupProperties) == 0 || sameElements(a.GroupProperties, b.GroupProperties))
}

// sameElements reports whether a and b, which the KeyService takes, have the same
// elements.
func sameElements[T any](a, b []*T) bool {
	return slices.EqualFunc(a, b, func(x, y *T) bool {
		ex, err := ua.Encode(x)
		ey, err2 := ua.Encode(y)
		return err == nil && err2 == nil && bytes.Equal(ex, ey)
	})
}

// sksAddress is the SecurityKeyServerAddress of the current values of the
// SecurityKeyServer of a set (§9.3, §10.45).
func sksAddress(c *uafx.SecurityKeyServerAddressConf) uafx.SecurityKeyServerAddress {
	return uafx.SecurityKeyServerAddress{Address: c.Address, SecurityPolicyURI: c.SecurityPolicyURI, ServerURI: c.ServerURI, UsePushModel: c.UsePushModel}
}

func sksKey(address, serverURI, securityGroupID string) string {
	return "sks/" + hashKey(address, serverURI, securityGroupID)
}

func (r SecurityGroupRecord) key() string { return sksKey(r.Address, r.ServerURI, r.SecurityGroupID) }

// sksOf returns the SecurityKeyServer of the set c when the Manager
// configures one for it: a SecurityKeyServer with SecurityGroups or
// PubSubKeyPushTargets (§6.7.3.2: an empty entry is skipped).
func (m *Manager) sksOf(c *Config) *uafx.SecurityKeyServerAddressConf {
	s := c.conf.SecurityKeyServer
	if m.opts.SecurityKeyServer == nil || nullSKS(s) || len(s.SecurityGroups) == 0 && len(s.PubSubKeyPushTargets) == 0 {
		return nil
	}
	return s
}

// sksAt returns the SecurityKeyServer of the set c if it is the SKS with
// the Address and ServerUri, nil otherwise. A LocalSKS (local) is the SKS of
// every set, whatever its address.
func sksAt(c *Config, local bool, address, serverURI string) *uafx.SecurityKeyServerAddressConf {
	s := c.conf.SecurityKeyServer
	if nullSKS(s) || !local && (s.Address != address || s.ServerURI != serverURI) {
		return nil
	}
	return s
}

// lists reports whether the set c has the SecurityGroup r on its SKS.
func lists(c *Config, local bool, r SecurityGroupRecord) bool {
	s := sksAt(c, local, r.Address, r.ServerURI)
	return s != nil && slices.ContainsFunc(s.SecurityGroups, func(g *ua.SecurityGroupDataType) bool { return g != nil && groupID(g) == r.SecurityGroupID })
}

// SecurityGroups returns the SecurityGroups the Manager added to an SKS and
// has not removed (with a Store also those of before a restart), sorted.
func (m *Manager) SecurityGroups() []SecurityGroupRecord {
	m.sksMu.Lock()
	defer m.sksMu.Unlock()
	out := make([]SecurityGroupRecord, 0, len(m.sks))
	for _, r := range m.sks {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].key() < out[j].key() })
	return out
}

// own records r as added by the Manager, durably with a Store.
func (m *Manager) own(r SecurityGroupRecord, on bool) error {
	return ownSKS(m, &m.sks, r.key(), r, on, &sksRecord{Address: r.Address, SecurityPolicyURI: r.SecurityPolicyURI, ServerURI: r.ServerURI, SecurityGroupID: r.SecurityGroupID})
}

// ownSKS puts r in the records in of the Manager with the key k, or removes
// it, durably with a Store, where it is the record rec.
func ownSKS[R any](m *Manager, in *map[string]R, k string, r R, on bool, rec any) error {
	if m.p != nil {
		b := fxstore.Batch{Deletes: []string{k}}
		var err error
		if on {
			var v []byte
			v, err = encodeRecord(rec)
			b = fxstore.Batch{Puts: map[string][]byte{k: v}}
		}
		o := fxstore.NotCommitted
		if err == nil {
			o, err = m.p.write(b, 0)
		}
		if o != fxstore.Committed {
			return storeError(o, err)
		}
	}
	m.sksMu.Lock()
	defer m.sksMu.Unlock()
	if on {
		(*in)[k] = r
	} else {
		delete(*in, k)
	}
	return nil
}

// sksFailure is the Failure of an error of the SKS step.
func sksFailure(err error) uafx.FxError {
	var ce *statusError
	switch {
	case errors.Is(err, ErrSKSConnection):
		return uafx.FxErrorExternalSksConnectionError
	case errors.As(err, &ce) && ce.sentinel == ErrConfig:
		return uafx.FxErrorConnectionConfigurationSetInvalid
	case errors.Is(err, errStore):
		return uafx.FxErrorRuntimeError
	}
	return uafx.FxErrorExternalSksProcessingError
}

// failAll fails every endpoint of the run with err: the SKS of a set is
// the set's, so its failure affects every Connection (§10.19 NOTE).
func (x *run) failAll(err error) {
	fx := sksFailure(err)
	for _, ep := range x.eps {
		x.failErr(ep, err, fx)
	}
}

// configureSKS is the SKS step of a run before it calls an
// AutomationComponent, and reports whether the run may go on. It checks the
// SecurityGroups and PubSubKeyPushTargets of the set, and in the pull model
// adds the SecurityGroups (§6.7.3.2; E.5). In the push model pushKeys adds
// both at the end of the run.
func (x *run) configureSKS(ctx context.Context) bool {
	conf := x.m.sksOf(x.cfg)
	if conf == nil {
		return true
	}
	if err := x.m.checkSKS(conf); err != nil {
		x.failAll(err)
		return false
	}
	if conf.UsePushModel {
		return true
	}
	if err := x.m.sksStep.acquire(ctx); err != nil {
		x.failAll(fmt.Errorf("fxcm: waiting for the SKS step of another run: %w", err))
		return false
	}
	defer x.m.sksStep.release()
	created, err := x.addGroups(ctx, conf)
	if err != nil {
		x.failAll(err)
		return false
	}
	x.newGroups = created
	return true
}

// checkSKS checks the SecurityGroups and the PubSubKeyPushTargets of a set.
// "If FALSE, use the SKS pull model" (§9.3): library interpretation, a set
// with PubSubKeyPushTargets and UsePushModel FALSE is refused, not
// configured without its targets.
func (m *Manager) checkSKS(conf *uafx.SecurityKeyServerAddressConf) error {
	switch {
	case conf.UsePushModel:
		if m.keyPushServer() == nil {
			return errNoPush
		}
	case len(conf.PubSubKeyPushTargets) > 0:
		return configError(ua.StatusBadNotSupported, "PubSubKeyPushTargets without UsePushModel")
	}
	_, remote := m.opts.SecurityKeyServer.(*RemoteSKS)
	for _, g := range conf.SecurityGroups {
		if err := checkGroup(g); err != nil {
			return err
		}
		if !takesGroupOptions(m.opts.SecurityKeyServer) {
			if err := checkPlain(g, remote); err != nil {
				return err
			}
		}
	}
	_, local := m.opts.SecurityKeyServer.(*LocalSKS)
	for _, t := range conf.PubSubKeyPushTargets {
		if err := checkTarget(t, local || remote, local); err != nil {
			return err
		}
	}
	return nil
}

// addGroups adds the SecurityGroups of the set to its SKS and returns those
// the SKS did not have. The caller holds sksStep.
func (x *run) addGroups(ctx context.Context, conf *uafx.SecurityKeyServerAddressConf) (map[string]bool, error) {
	at := sksAddress(conf)
	added := map[string]bool{}
	for _, g := range conf.SecurityGroups {
		cctx, cancel := context.WithTimeout(ctx, x.m.opts.CallTimeout)
		created, err := x.m.opts.SecurityKeyServer.AddSecurityGroup(cctx, at, g)
		cancel()
		if err == nil && created {
			err = x.m.own(SecurityGroupRecord{Address: at.Address, SecurityPolicyURI: at.SecurityPolicyURI, ServerURI: at.ServerURI, SecurityGroupID: groupID(g)}, true)
		}
		if err != nil {
			return nil, err
		}
		if created {
			added[groupID(g)] = true
		}
		x.m.log.Debug("fxcm: SecurityGroup on the SKS", "set", x.r.key.String(), "run", x.r.id, "sks", at.Address, "group", groupID(g), "created", created)
	}
	return added, nil
}

// removeSKS removes from their SKS the push targets and the SecurityGroups
// the Manager added that no other set in use lists (§6.7.3.3), after a
// remove run of x's set that removed all its endpoints. A set is in use
// while it has endpoints or a run. A failure fails the run with
// ExternalSksConnectionError or ExternalSksProcessingError; the record
// stays, and a later remove run tries again.
func (x *run) removeSKS(ctx context.Context) {
	if x.m.opts.SecurityKeyServer == nil {
		return
	}
	if err := x.m.sksStep.acquire(ctx); err != nil {
		// The records stay: a later remove run tries again.
		x.m.log.Warn("fxcm: the SecurityGroups and push targets are not removed: waiting for the SKS step of another run", "error", err)
		return
	}
	defer x.m.sksStep.release()
	owned, targets := x.m.SecurityGroups(), x.m.PushTargets()
	if len(owned) == 0 && len(targets) == 0 {
		return
	}
	x.m.mu.Lock()
	others := make([]*set, 0, len(x.m.sets))
	for _, s := range x.m.sets {
		if s != x.s {
			others = append(others, s)
		}
	}
	x.m.mu.Unlock()
	var cfgs []*Config
	for _, s := range others {
		s.mu.Lock()
		if !s.removed && (len(s.records) > 0 || s.current != nil) {
			cfgs = append(cfgs, s.cfg)
		}
		s.mu.Unlock()
	}
	_, local := x.m.opts.SecurityKeyServer.(*LocalSKS)
	// A failure fails the run and leaves the record.
	done := func(what, address, name string, err error) {
		if err != nil {
			x.m.log.Warn("fxcm: not removed from the SKS: "+what, "set", x.r.key.String(), "run", x.r.id, "sks", address, "name", name, "error", err)
			x.extraFailure(failureOf(err, sksFailure(err)))
			return
		}
		x.m.log.Debug("fxcm: removed from the SKS: "+what, "set", x.r.key.String(), "run", x.r.id, "sks", address, "name", name)
	}
	for _, r := range targets {
		if need, used := needs(cfgs, local, r); !used || len(minus(r.SecurityGroups, need)) > 0 {
			done("PubSubKeyPushTarget", r.Address, r.ApplicationURI, x.m.removeTarget(ctx, r, need, used))
		}
	}
	for _, r := range owned {
		if slices.ContainsFunc(cfgs, func(c *Config) bool { return lists(c, local, r) }) {
			continue
		}
		at := uafx.SecurityKeyServerAddress{Address: r.Address, SecurityPolicyURI: r.SecurityPolicyURI, ServerURI: r.ServerURI}
		cctx, cancel := context.WithTimeout(ctx, x.m.opts.CallTimeout)
		err := x.m.opts.SecurityKeyServer.RemoveSecurityGroup(cctx, at, r.SecurityGroupID)
		cancel()
		if err == nil {
			err = x.m.own(r, false)
		}
		done("SecurityGroup", r.Address, r.SecurityGroupID, err)
	}
}

// securityKeyService is the element of the SecurityKeyServices of the
// groups of a set that pull their keys from its SKS (OPC 10000-14 §6.2.5.4
// Table 40): no EndpointUrl, the ServerUri as the ApplicationUri, the
// Address as the DiscoveryUrl, ApplicationType SERVER for the pull model,
// SignAndEncrypt and the SecurityPolicyUri.
func securityKeyService(c *uafx.SecurityKeyServerAddressConf) *ua.EndpointDescription {
	return &ua.EndpointDescription{
		Server: &ua.ApplicationDescription{
			ApplicationURI: c.ServerURI, ApplicationType: ua.ApplicationTypeServer, DiscoveryURLs: []string{c.Address},
		},
		SecurityMode:      ua.MessageSecurityModeSignAndEncrypt,
		SecurityPolicyURI: c.SecurityPolicyURI,
	}
}

// fillSecurityKeyServices sets the SecurityKeyServices of the secured
// WriterGroups, ReaderGroups and DataSetReaders of cfg whose
// SecurityGroupId is one of the set's and that name no SKS of their own to
// the SKS of the set (E.5). Without an Address the ConnectionManager has
// no SKS to name (a co-located SKS, §9.3), and in the push model the
// AutomationComponents call none: the configuration is left as it is.
func (m *Manager) fillSecurityKeyServices(c *Config, cfg *ua.PubSubConfiguration2DataType) {
	conf := m.sksOf(c)
	if conf == nil || conf.Address == "" || conf.UsePushModel {
		return
	}
	ids := map[string]bool{}
	for _, g := range conf.SecurityGroups {
		if g != nil {
			ids[groupID(g)] = true
		}
	}
	fill := func(mode ua.MessageSecurityMode, gid string, eps *[]*ua.EndpointDescription) {
		if (mode == ua.MessageSecurityModeSign || mode == ua.MessageSecurityModeSignAndEncrypt) && ids[gid] && len(*eps) == 0 {
			*eps = []*ua.EndpointDescription{securityKeyService(conf)}
		}
	}
	for _, cn := range cfg.Connections {
		if cn == nil {
			continue
		}
		for _, g := range cn.WriterGroups {
			if g != nil {
				fill(g.SecurityMode, g.SecurityGroupID, &g.SecurityKeyServices)
			}
		}
		for _, g := range cn.ReaderGroups {
			if g == nil {
				continue
			}
			fill(g.SecurityMode, g.SecurityGroupID, &g.SecurityKeyServices)
			for _, r := range g.DataSetReaders {
				if r != nil {
					fill(r.SecurityMode, r.SecurityGroupID, &r.SecurityKeyServices)
				}
			}
		}
	}
}
