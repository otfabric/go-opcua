// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"maps"
	"math"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/otfabric/go-opcua/id"
	pubsubsec "github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/ua"
)

// maxFolderDepth is the longest path of SecurityGroupFolders or push target
// folders CloseAndUpdate makes.
const maxFolderDepth = 32

// The kinds of a configPath that is no component of the runtime.
const (
	pathSecurityGroup = iota + 1
	pathPushTarget
)

// sksUpdate stages the operations of CloseAndUpdate on SecurityGroups and
// PubSubKeyPushTargets (Part 14 §6.2.12.2, §6.2.12.3, §9.1.3.7.2), which
// KeyService.UpdateConfiguration makes as one after the PubSub configuration
// was changed.
type sksUpdate struct {
	h *SecurityKeyService
	// authorize checks an operation on a SecurityGroup as a call of the
	// Method (its NodeId) of the Object that makes it would.
	authorize func(op pubsubsec.Operation, securityGroupID string, object *ua.NodeID, method uint32) ua.StatusCode

	// The SecurityGroups and push targets after the operations staged, and
	// the folders of both before.
	groups      map[string]pubsubsec.SecurityGroupConfig
	targets     map[string]pubsubsec.StoredTarget
	folders     map[string]bool
	pushFolders map[string]bool

	changed bool
	u       pubsubsec.ConfigurationUpdate
}

// newSKSUpdate returns the staging of an update by the caller of ctx, nil
// when the server is no Security Key Service.
func (f *configFile) newSKSUpdate(ctx context.Context) *sksUpdate {
	h := f.m.s.ps.sks.Load()
	if h == nil || h.closed() {
		return nil
	}
	return h.newUpdate(func(op pubsubsec.Operation, gid string, object *ua.NodeID, method uint32) ua.StatusCode {
		return f.authorizeSKS(ctx, h, op, gid, object, method)
	})
}

// authorizeSKS checks what a call of a Method of an Object of the SKS by the caller
// of ctx would: the channel and the Authorizer of the KeyService ("may require
// different user credentials", Part 14 §9.1.3.7.2), and the AccessController,
// the RolePermissions and AccessRestrictions of the Object and of the Method, its
// Executable Attributes and the Guards.
func (f *configFile) authorizeSKS(ctx context.Context, h *SecurityKeyService, op pubsubsec.Operation, gid string, object *ua.NodeID, method uint32) ua.StatusCode {
	c := sksCaller(ctx)
	if err := h.ks.Authorize(ctx, c, op, gid); err != nil {
		return pubsubsec.StatusCode(err)
	}
	sess, _ := f.m.callerSession(ctx)
	if sess == nil {
		return ua.StatusBadSessionIDInvalid
	}
	mid := ua.NewNumericNodeID(0, method)
	if sc := f.m.s.mayCall(ctx, sess, object, mid); sc != ua.StatusOK {
		return sc
	}
	sc, done := f.m.s.guardCall(ctx, sess, object, mid)
	done()
	return sc
}

// folderObject returns the Object of a SecurityGroupFolder. One that does not exist
// yet is below the last of its path that does, the root folder at the end, where
// AddSecurityGroupFolder is called to make it.
func (h *SecurityKeyService) folderObject(path []string) *ua.NodeID {
	h.mu.Lock()
	defer h.mu.Unlock()
	at := h.folders[""]
	for i := range path {
		n := h.folders[folderKey(path[:i+1])]
		if n == nil {
			break
		}
		at = n
	}
	return at.ID()
}

// groupObject returns the Object of a SecurityGroup, that of its folder for one
// that does not exist yet.
func (h *SecurityKeyService) groupObject(securityGroupID string, folder []string) *ua.NodeID {
	if n, ok := h.SecurityGroupNodeID(securityGroupID); ok {
		return n
	}
	return h.folderObject(folder)
}

// pushFolderObject is folderObject for a folder of push targets.
func (h *SecurityKeyService) pushFolderObject(path []string) *ua.NodeID {
	h.mu.Lock()
	defer h.mu.Unlock()
	at := h.push.root
	for i := range path {
		n := h.pushFolderLocked(path[:i+1])
		if n == nil {
			break
		}
		at = n
	}
	return at.ID()
}

// targetObject is groupObject for a push target.
func (h *SecurityKeyService) targetObject(uri string, folder []string) *ua.NodeID {
	h.mu.Lock()
	t := h.push.targets[uri]
	h.mu.Unlock()
	if t != nil {
		return t.node.ID()
	}
	return h.pushFolderObject(folder)
}

func (h *SecurityKeyService) newUpdate(authorize func(pubsubsec.Operation, string, *ua.NodeID, uint32) ua.StatusCode) *sksUpdate {
	x := &sksUpdate{
		h: h, authorize: authorize,
		groups: map[string]pubsubsec.SecurityGroupConfig{}, targets: map[string]pubsubsec.StoredTarget{},
		folders: map[string]bool{"": true}, pushFolders: map[string]bool{"": true},
	}
	for _, g := range h.ks.SecurityGroups() {
		x.groups[g.SecurityGroupID] = g
	}
	h.mu.Lock()
	for key := range h.folders {
		x.folders[key] = true
	}
	h.mu.Unlock()
	if h.push != nil {
		for _, t := range h.push.p.PushTargets() {
			x.targets[t.ApplicationURI] = pubsubsec.StoredTarget{PushTarget: t.PushTarget, SecurityGroups: t.SecurityGroups}
		}
		for _, p := range h.push.p.Folders() {
			x.pushFolders[folderKey(p)] = true
		}
	}
	return x
}

// pusher is the KeyPusher of the service, nil for none.
func (x *sksUpdate) pusher() *pubsubsec.KeyPusher {
	if x.h.push != nil {
		return x.h.push.p
	}
	return nil
}

// content is the one of the server after commit.
func (x *sksUpdate) content() *sksContent {
	return &sksContent{groups: shownGroups(slices.Collect(maps.Values(x.groups))), targets: shownTargets(slices.Collect(maps.Values(x.targets)))}
}

// check reports whether commit can make the operations staged, which it does
// not.
func (x *sksUpdate) check() error { return x.h.ks.CheckUpdate(x.pusher(), x.u) }

// commit makes the operations staged; undo makes them undone.
func (x *sksUpdate) commit() (undo func() error, err error) {
	return x.h.ks.UpdateConfiguration(x.pusher(), x.u)
}

// settle writes the SecurityGroups and push targets again after a commit, or the
// undo of one, that failed and may be in a store.
func (x *sksUpdate) settle() error { return x.h.ks.SettleUpdate(x.pusher()) }

// all is the first of the StatusCodes that is not Good.
func all(checks ...func() ua.StatusCode) ua.StatusCode {
	for _, check := range checks {
		if sc := check(); sc != ua.StatusOK {
			return sc
		}
	}
	return ua.StatusOK
}

// may is authorize as a check of all.
func (x *sksUpdate) may(op pubsubsec.Operation, gid string, object *ua.NodeID, method uint32) func() ua.StatusCode {
	return func() ua.StatusCode { return x.authorize(op, gid, object, method) }
}

// inRoot returns the Method of the root folder, or the one of the type for a
// folder below it.
func inRoot(folder []string, root, other uint32) uint32 {
	if len(folder) == 0 {
		return root
	}
	return other
}

// checkFolderPath checks the path of a folder that may be new.
func checkFolderPath(path []string) ua.StatusCode {
	if len(path) > maxFolderDepth {
		return ua.StatusBadResourceUnavailable
	}
	for _, name := range path {
		if name == "" || len(name) > maxFolderName || !utf8.ValidString(name) {
			return ua.StatusBadInvalidArgument
		}
	}
	return ua.StatusOK
}

// mayMakeFolders checks the authorization for the folders of a path that do
// not exist.
func (x *sksUpdate) mayMakeFolders(have map[string]bool, path []string, op pubsubsec.Operation, object *ua.NodeID, method uint32) func() ua.StatusCode {
	return func() ua.StatusCode {
		if have[folderKey(path)] {
			return ua.StatusOK
		}
		return x.authorize(op, "", object, method)
	}
}

func madeFolders(have map[string]bool, path []string) {
	for i := range path {
		have[folderKey(path[:i+1])] = true
	}
}

// sksResult is the result of an operation on a SecurityGroup or push target:
// the name is the one it has.
func sksResult(kind int, name string, op ua.PubSubConfigurationRefMask) (ua.StatusCode, configPath, *ua.PubSubConfigurationValueDataType) {
	if op == ua.PubSubConfigurationRefMaskElementRemove {
		return ua.StatusOK, configPath{}, nil
	}
	path := configPath{sks: kind, names: []string{name}}
	if op == ua.PubSubConfigurationRefMaskElementAdd {
		// "A null Identifier" (Part 14 §9.1.3.7.4).
		return ua.StatusOK, path, configValue(name)
	}
	return ua.StatusOK, path, nil
}

// securityGroup stages an operation on a SecurityGroup. The Name is the key.
func (x *sksUpdate) securityGroup(file *ua.PubSubConfiguration2DataType, r *ua.PubSubConfigurationRefDataType, op ua.PubSubConfigurationRefMask) (ua.StatusCode, configPath, *ua.PubSubConfigurationValueDataType) {
	fail := func(sc ua.StatusCode) (ua.StatusCode, configPath, *ua.PubSubConfigurationValueDataType) {
		return sc, configPath{}, nil
	}
	in, ok := fileElem(file.SecurityGroups, r.ElementIndex)
	if !ok {
		return fail(ua.StatusBadInvalidArgument)
	}
	name := in.Name
	if name == "" {
		name = in.SecurityGroupID
	}
	have, exists := x.groups[name]
	mayRemove := x.may(pubsubsec.OpRemoveSecurityGroup, name, x.h.folderObject(have.SecurityGroupFolder), inRoot(have.SecurityGroupFolder,
		id.PublishSubscribeSecurityGroupsRemoveSecurityGroup, id.SecurityGroupFolderTypeRemoveSecurityGroup))
	if op == ua.PubSubConfigurationRefMaskElementRemove {
		if sc := mayRemove(); sc != ua.StatusOK {
			return fail(sc)
		}
		if !exists {
			return fail(ua.StatusBadNoMatch)
		}
		delete(x.groups, name)
		for uri, t := range x.targets { // §8.5.3: it is disconnected
			t.SecurityGroups = slices.DeleteFunc(slices.Clone(t.SecurityGroups), func(g string) bool { return g == name })
			x.targets[uri] = t
		}
		x.u.RemoveGroups = append(x.u.RemoveGroups, name)
		x.changed = true
		return sksResult(pathSecurityGroup, name, op)
	}
	add := op == ua.PubSubConfigurationRefMaskElementAdd
	if add && name == "" {
		name = uniqueName("SecurityGroup", func(n string) bool { _, taken := x.groups[n]; return taken })
	}
	folder := x.h.folderObject(in.SecurityGroupFolder)
	mayAdd := []func() ua.StatusCode{
		x.may(pubsubsec.OpAddSecurityGroup, name, folder, inRoot(in.SecurityGroupFolder,
			id.PublishSubscribeSecurityGroupsAddSecurityGroup, id.SecurityGroupFolderTypeAddSecurityGroup)),
		x.mayMakeFolders(x.folders, in.SecurityGroupFolder, pubsubsec.OpConfigureSecurityGroupFolders, folder, id.SecurityGroupFolderTypeAddSecurityGroupFolder),
	}
	if !add {
		mayAdd = append([]func() ua.StatusCode{mayRemove}, mayAdd...)
	}
	if sc := all(append([]func() ua.StatusCode{func() ua.StatusCode { return checkFolderPath(in.SecurityGroupFolder) }}, mayAdd...)...); sc != ua.StatusOK {
		return fail(sc)
	}
	if exists && add {
		return fail(ua.StatusBadBrowseNameDuplicated)
	}
	if !exists && !add {
		return fail(ua.StatusBadNoMatch)
	}
	cfg, sc := securityGroupConfig(in, name, have)
	if sc != ua.StatusOK {
		return fail(sc)
	}
	if add {
		x.u.AddGroups = append(x.u.AddGroups, cfg)
	} else {
		if cfg.SecurityPolicyURI != have.SecurityPolicyURI || cfg.KeyLifetime != have.KeyLifetime {
			// "all existing keys of the SecurityGroup are invalidated"
			// (§6.2.12.2)
			if sc := x.authorize(pubsubsec.OpInvalidateKeys, name, x.h.groupObject(name, have.SecurityGroupFolder), id.SecurityGroupTypeInvalidateKeys); sc != ua.StatusOK {
				return fail(sc)
			}
		}
		x.u.ModifyGroups = append(x.u.ModifyGroups, cfg)
	}
	x.groups[name] = cfg
	madeFolders(x.folders, cfg.SecurityGroupFolder)
	x.changed = true
	return sksResult(pathSecurityGroup, name, op)
}

// securityGroupConfig returns the configuration of the SecurityGroup with a
// name and the parameters in, adjusted as those of AddSecurityGroup (Part 14
// §8.5.2) unless they are those of have, the group before.
func securityGroupConfig(in *ua.SecurityGroupDataType, name string, have pubsubsec.SecurityGroupConfig) (pubsubsec.SecurityGroupConfig, ua.StatusCode) {
	var none pubsubsec.SecurityGroupConfig
	switch {
	case in.SecurityGroupID != "" && in.SecurityGroupID != name:
		// "The SecurityGroupId shall match the Name field" (§6.2.12.2)
		return none, ua.StatusBadInvalidArgument
	case math.IsNaN(in.KeyLifetime):
		return none, ua.StatusBadInvalidArgument
	}
	cfg := pubsubsec.SecurityGroupConfig{
		SecurityGroupID:     name,
		SecurityPolicyURI:   in.SecurityPolicyURI,
		KeyLifetime:         revisedKeyLifetime(in.KeyLifetime),
		MaxFutureKeyCount:   revisedFutureKeys(in.MaxFutureKeyCount),
		SecurityGroupFolder: slices.Clone(in.SecurityGroupFolder),
		RolePermissions:     slices.Clone(in.RolePermissions),
		GroupProperties:     keptProperties(in.GroupProperties, have.GroupProperties),
	}
	if have.SecurityGroupID != "" {
		if in.KeyLifetime == durationMS(have.KeyLifetime) {
			cfg.KeyLifetime = have.KeyLifetime
		}
		if in.MaxFutureKeyCount == have.MaxFutureKeyCount {
			cfg.MaxFutureKeyCount = have.MaxFutureKeyCount
		}
	}
	if cfg.SecurityPolicyURI == "" {
		cfg.SecurityPolicyURI = pubsubsec.PolicyURIAes256CTR
	}
	cfg.MaxPastKeyCount = min(in.MaxPastKeyCount, maxSecurityGroupKeys-cfg.MaxFutureKeyCount)
	if err := pubsubsec.CheckSecurityGroup(cfg); err != nil {
		return none, ua.StatusBadInvalidArgument
	}
	return cfg, ua.StatusOK
}

// pushTarget stages an operation on a push target. The ApplicationUri, the
// only name it has, is the key.
func (x *sksUpdate) pushTarget(file *ua.PubSubConfiguration2DataType, r *ua.PubSubConfigurationRefDataType, op ua.PubSubConfigurationRefMask) (ua.StatusCode, configPath, *ua.PubSubConfigurationValueDataType) {
	fail := func(sc ua.StatusCode) (ua.StatusCode, configPath, *ua.PubSubConfigurationValueDataType) {
		return sc, configPath{}, nil
	}
	if x.h.push == nil {
		return fail(ua.StatusBadNotSupported)
	}
	in, ok := fileElem(file.PubSubKeyPushTargets, r.ElementIndex)
	if !ok {
		return fail(ua.StatusBadInvalidArgument)
	}
	uri := in.ApplicationURI
	have, exists := x.targets[uri]
	mayRemove := x.may(pubsubsec.OpConfigurePushTargets, "", x.h.pushFolderObject(have.Folder), inRoot(have.Folder,
		id.PublishSubscribeKeyPushTargetsRemovePushTarget, id.PubSubKeyPushTargetFolderTypeRemovePushTarget))
	if op == ua.PubSubConfigurationRefMaskElementRemove {
		if sc := mayRemove(); sc != ua.StatusOK {
			return fail(sc)
		}
		if !exists {
			return fail(ua.StatusBadNoMatch)
		}
		delete(x.targets, uri)
		x.u.RemoveTargets = append(x.u.RemoveTargets, uri)
		x.changed = true
		return sksResult(pathPushTarget, uri, op)
	}
	add := op == ua.PubSubConfigurationRefMaskElementAdd
	folder := x.h.pushFolderObject(in.PushTargetFolder)
	at := in.PushTargetFolder
	if exists {
		at = have.Folder
	}
	target := x.h.targetObject(uri, at)
	checks := []func() ua.StatusCode{
		func() ua.StatusCode { return checkFolderPath(in.PushTargetFolder) },
		x.may(pubsubsec.OpConfigurePushTargets, "", folder, inRoot(in.PushTargetFolder,
			id.PublishSubscribeKeyPushTargetsAddPushTarget, id.PubSubKeyPushTargetFolderTypeAddPushTarget)),
		x.mayMakeFolders(x.pushFolders, in.PushTargetFolder, pubsubsec.OpConfigurePushTargets, folder, id.PubSubKeyPushTargetFolderTypeAddPushTargetFolder),
	}
	if !add {
		checks = append(checks, mayRemove)
	}
	for _, g := range in.SecurityGroups {
		checks = append(checks, x.may(pubsubsec.OpConnectSecurityGroup, g, target, id.PubSubKeyPushTargetTypeConnectSecurityGroups))
	}
	for _, g := range have.SecurityGroups {
		if !add && !slices.Contains(in.SecurityGroups, g) {
			checks = append(checks, x.may(pubsubsec.OpDisconnectSecurityGroup, g, target, id.PubSubKeyPushTargetTypeDisconnectSecurityGroups))
		}
	}
	if sc := all(checks...); sc != ua.StatusOK {
		return fail(sc)
	}
	if exists && add {
		return fail(ua.StatusBadBrowseNameDuplicated)
	}
	if !exists && !add {
		return fail(ua.StatusBadNoMatch)
	}
	t, sc := x.storedTarget(in, have, exists)
	if sc != ua.StatusOK {
		return fail(sc)
	}
	if add {
		x.u.AddTargets = append(x.u.AddTargets, t)
	} else {
		x.u.ModifyTargets = append(x.u.ModifyTargets, t)
	}
	x.targets[uri] = t
	madeFolders(x.pushFolders, t.Folder)
	x.changed = true
	return sksResult(pathPushTarget, uri, op)
}

// storedTarget returns the push target with the parameters in, as
// AddPushTarget takes them (Part 14 §8.7.2); have is the one before.
func (x *sksUpdate) storedTarget(in *ua.PubSubKeyPushTargetDataType, have pubsubsec.StoredTarget, exists bool) (pubsubsec.StoredTarget, ua.StatusCode) {
	var none pubsubsec.StoredTarget
	retry, _ := msDuration(in.RetryInterval) // 0, which is refused, if invalid
	if exists && in.RetryInterval == durationMS(have.RetryInterval) {
		retry = have.RetryInterval
	}
	t := pubsubsec.StoredTarget{
		PushTarget: pubsubsec.PushTarget{
			ApplicationURI:    in.ApplicationURI,
			EndpointURL:       in.EndpointURL,
			SecurityPolicyURI: in.SecurityPolicyURI,
			UserTokenType:     in.UserTokenType, // nil: "The default is Anonymous"
			RequestedKeyCount: in.RequestedKeyCount,
			RetryInterval:     retry,
			Folder:            slices.Clone(in.PushTargetFolder),
			Properties:        keptProperties(in.PushTargetProperties, have.Properties),
		},
		SecurityGroups: slices.Clone(in.SecurityGroups),
	}
	if err := x.h.push.p.CheckPushTarget(t.PushTarget); err != nil {
		return none, ua.StatusBadInvalidArgument
	}
	for _, g := range t.SecurityGroups {
		if _, ok := x.groups[g]; !ok {
			return none, ua.StatusBadConfigurationError
		}
	}
	return t, ua.StatusOK
}

// nodeOf returns the Object of a SecurityGroup or push target.
func (h *SecurityKeyService) nodeOf(kind int, name string) (*ua.NodeID, bool) {
	if kind == pathSecurityGroup {
		return h.SecurityGroupNodeID(name)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if t := h.push.targets[name]; t != nil {
		return t.node.ID(), true
	}
	return nil, false
}

// securityGroups returns the SecurityGroups as the configuration file has
// them: without keys.
func (h *SecurityKeyService) securityGroups() []*ua.SecurityGroupDataType {
	return shownGroups(h.ks.SecurityGroups())
}

func shownGroups(groups []pubsubsec.SecurityGroupConfig) (out []*ua.SecurityGroupDataType) {
	for _, g := range groups {
		out = append(out, &ua.SecurityGroupDataType{
			Name:                g.SecurityGroupID,
			SecurityGroupFolder: g.SecurityGroupFolder,
			KeyLifetime:         durationMS(g.KeyLifetime),
			SecurityPolicyURI:   g.SecurityPolicyURI,
			MaxFutureKeyCount:   g.MaxFutureKeyCount,
			MaxPastKeyCount:     g.MaxPastKeyCount,
			SecurityGroupID:     g.SecurityGroupID,
			RolePermissions:     g.RolePermissions,
			GroupProperties:     shownProperties(g.GroupProperties),
		})
	}
	return out
}

// pushTargets returns the push targets as the configuration file has them.
func (h *SecurityKeyService) pushTargets() []*ua.PubSubKeyPushTargetDataType {
	if h.push == nil {
		return nil
	}
	var ts []pubsubsec.StoredTarget
	for _, t := range h.push.p.PushTargets() {
		ts = append(ts, pubsubsec.StoredTarget{PushTarget: t.PushTarget, SecurityGroups: t.SecurityGroups})
	}
	return shownTargets(ts)
}

func shownTargets(targets []pubsubsec.StoredTarget) (out []*ua.PubSubKeyPushTargetDataType) {
	for _, t := range targets {
		out = append(out, &ua.PubSubKeyPushTargetDataType{
			ApplicationURI:    t.ApplicationURI,
			PushTargetFolder:  t.Folder,
			EndpointURL:       t.EndpointURL,
			SecurityPolicyURI: t.SecurityPolicyURI,
			UserTokenType:     t.UserTokenType,
			RequestedKeyCount: t.RequestedKeyCount,
			RetryInterval:     durationMS(t.RetryInterval),
			SecurityGroups:    t.SecurityGroups,

			PushTargetProperties: shownProperties(t.Properties),
		})
	}
	return out
}

// shownProperties returns props as the configuration file has them: without
// those that are named as a credential (isSecretProperty).
func shownProperties(props []*ua.KeyValuePair) []*ua.KeyValuePair {
	return slices.DeleteFunc(slices.Clone(props), func(p *ua.KeyValuePair) bool { return isSecretProperty(p.Key.Name) })
}

// keptProperties returns the properties of an element that had those of have
// and is modified with in: of have, those the file does not show (shownProperties)
// stay unless in has the key, with a null value to delete one, as §9.1.3.7.6
// says of the ConfigurationProperties (library interpretation).
func keptProperties(in, have []*ua.KeyValuePair) []*ua.KeyValuePair {
	out := slices.Clone(in)
	for _, h := range have {
		if isSecretProperty(h.Key.Name) && !slices.ContainsFunc(in, func(p *ua.KeyValuePair) bool { return p != nil && p.Key != nil && sameEncoding(p.Key, h.Key) }) {
			out = append(out, h)
		}
	}
	return slices.DeleteFunc(out, func(p *ua.KeyValuePair) bool {
		return p != nil && p.Key != nil && isSecretProperty(p.Key.Name) && (p.Value == nil || p.Value.Value() == nil)
	})
}

// touchConfigFile notes that the content of the PubSubConfiguration file
// changed, other than by CloseAndUpdate, as with SecurityGroups or push targets
// maybe.
func (s *Server) touchConfigFile() {
	s.ps.mu.Lock()
	m := s.ps.model
	s.ps.mu.Unlock()
	if m == nil || m.file == nil {
		return
	}
	m.file.modified.Store(time.Now().UnixNano())
	go m.file.changed()
}

// checkVersion reports whether there is a ConfigurationVersion for a change of the
// SecurityGroups or push targets, which the PubSubConfiguration file has.
func (h *SecurityKeyService) checkVersion() ua.StatusCode {
	s := h.srv
	if s.PubSub() == nil {
		return ua.StatusOK
	}
	if sc := s.beginPubSubCall(context.Background()); sc != ua.StatusOK {
		return sc
	}
	defer s.ps.txn.end()
	return statusOf(s.checkPubSubVersion(lastPubSubVersion))
}

// revertError is the error of the undo of an update of the SKS.
func revertError(err error) error {
	if errors.Is(err, pubsubsec.ErrConfigurationChanged) {
		return ErrPubSubChanged
	}
	return err
}
