// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/methodargs"
	"github.com/otfabric/go-opcua/internal/pushhook"
	pubsubsec "github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
)

// pushMethods are the Methods of the push model on the types that declare
// them and on PublishSubscribe.KeyPushTargets.
var pushMethods = []uint32{
	id.PublishSubscribeKeyPushTargetsAddPushTarget,
	id.PublishSubscribeKeyPushTargetsRemovePushTarget,
	id.PubSubKeyPushTargetFolderTypeAddPushTarget,
	id.PubSubKeyPushTargetFolderTypeRemovePushTarget,
	id.PubSubKeyPushTargetFolderTypeAddPushTargetFolder,
	id.PubSubKeyPushTargetFolderTypeRemovePushTargetFolder,
	id.PubSubKeyPushTargetTypeConnectSecurityGroups,
	id.PubSubKeyPushTargetTypeDisconnectSecurityGroups,
	id.PubSubKeyPushTargetTypeTriggerKeyUpdate,
}

// pushTargets are the push targets of a SecurityKeyService. The nodes
// follow the KeyPusher, which has the state; mu of the service guards them.
type pushTargets struct {
	p      *pubsubsec.KeyPusher
	cancel func()
	root   *Node

	folders []*pushFolder
	targets map[string]*pushTargetNode // by ApplicationUri
}

// pushFolder is the node of a folder of push targets; path is empty for
// PublishSubscribe.KeyPushTargets.
type pushFolder struct {
	path []string
	node *Node
}

// pushTargetNode is the node of a push target.
type pushTargetNode struct {
	cfg    pubsubsec.PushTarget
	node   *Node
	times  []*Node          // LastPushExecutionTime, LastPushErrorTime
	groups map[string]*Node // the SecurityGroups referenced
}

// enablePush publishes the push targets of p below
// PublishSubscribe.KeyPushTargets.
func (h *SecurityKeyService) enablePush(p *pubsubsec.KeyPusher) {
	s := h.srv
	s.restrictSKSMethods(pushMethods)
	root := s.ownNode(id.PublishSubscribeKeyPushTargets)
	h.mu.Lock()
	h.push = &pushTargets{p: p, root: root, folders: []*pushFolder{{node: root}}, targets: make(map[string]*pushTargetNode)}
	h.mu.Unlock()
	h.change(root, id.PublishSubscribeKeyPushTargetsAddPushTarget, h.addPushTarget)
	h.change(root, id.PublishSubscribeKeyPushTargetsRemovePushTarget, h.removePushTarget)
	h.addPushFolderMethods(root)
	h.push.cancel = pushhook.OnChange(p, h.pushChanged) // native: the model follows at once
	h.pushChanged("")
}

// restrictSKSMethods gives the Methods of SecurityGroups or push targets the
// AccessRestrictions and RolePermissions of the first of them, that of the
// instance of the NodeSet: "at least a signed communication channel" (Part
// 14 §8.4.2 to §8.7.3) and SecurityKeyServerAdmin (§8.8). The NodeSet has
// neither on the Methods of the types, which the instances below use.
func (s *Server) restrictSKSMethods(methods []uint32) {
	var perms []*ua.RolePermissionType
	for _, m := range methods {
		n := s.ownNode(m)
		n.mu.Lock()
		n.setAttr(ua.AttributeIDAccessRestrictions, DataValueFromValue(uint16(ua.AccessRestrictionTypeSigningRequired)))
		if perms == nil {
			perms = n.rolePermissions
		}
		if len(n.rolePermissions) == 0 {
			n.rolePermissions = perms
		}
		n.setMinimum()
		n.permissionsChanged()
		n.mu.Unlock()
	}
}

// method registers the handler of a Method that changes an Object of the
// service, after which the PubSub configuration has another ConfigurationVersion
// if it changed. None of these Methods has a key among its arguments. A Method of
// the keys alone works on a closed service too; see change.
func (h *SecurityKeyService) method(n *Node, method uint32, f MethodHandler) {
	h.srv.registerAuditedModuleMethod(n.ID(), ua.NewNumericNodeID(0, method), func(ctx context.Context, obj, mid *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		out, st := f(ctx, obj, mid, args)
		h.srv.notePubSub(ctx)
		return out, st
	}, nil)
}

// change is method for a Method that changes the SecurityGroups, the push targets
// or their folders. On a closed service it changes nothing and is
// Bad_NotSupported, "the Method is not supported for the Object instance" (OPC
// 10000-4 §5.12.2.4 Table 61): what it changes no longer is in the address space.
func (h *SecurityKeyService) change(n *Node, method uint32, f MethodHandler) {
	h.method(n, method, func(ctx context.Context, obj, mid *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		if !h.begin() {
			return nil, ua.StatusBadNotSupported
		}
		defer h.end()
		return f(ctx, obj, mid, args)
	})
}

func (h *SecurityKeyService) addPushFolderMethods(n *Node) {
	h.change(n, id.PubSubKeyPushTargetFolderTypeAddPushTarget, h.addPushTarget)
	h.change(n, id.PubSubKeyPushTargetFolderTypeRemovePushTarget, h.removePushTarget)
	h.change(n, id.PubSubKeyPushTargetFolderTypeAddPushTargetFolder, h.addPushTargetFolder)
	h.change(n, id.PubSubKeyPushTargetFolderTypeRemovePushTargetFolder, h.removePushTargetFolder)
	methods := []uint32{id.PubSubKeyPushTargetFolderTypeAddPushTargetFolder, id.PubSubKeyPushTargetFolderTypeRemovePushTargetFolder}
	if n != h.push.root { // which has those two of its own
		methods = append(methods, id.PubSubKeyPushTargetFolderTypeAddPushTarget, id.PubSubKeyPushTargetFolderTypeRemovePushTarget)
	}
	for _, m := range methods {
		h.srv.addMethodRef(n, m)
	}
}

// pushChanged makes the nodes those of the KeyPusher, after a change of the
// target with the given ApplicationUri.
func (h *SecurityKeyService) pushChanged(applicationURI string) {
	var changed bool
	var times []*Node
	func() {
		// The nodes that change report model changes, whose events reach
		// application code: h.mu is released with defer.
		h.mu.Lock()
		defer h.mu.Unlock()
		changed = h.syncPushLocked()
		if t := h.push.targets[applicationURI]; t != nil {
			times = t.times
		}
	}()
	for _, n := range times {
		h.srv.notifyLater(n.ID())
	}
	if changed {
		h.srv.touchConfigFile()
		h.srv.notePubSubSoon()
	}
}

// syncPushLocked reports whether it changed the push targets or the
// SecurityGroups connected to them.
func (h *SecurityKeyService) syncPushLocked() (changed bool) {
	// The state is read under h.mu: of two changes at the same time, the
	// later reader sees both.
	folders, targets := h.push.p.Folders(), h.push.p.PushTargets()
	want := make(map[string]*pubsubsec.PushTargetState, len(targets))
	for i := range targets {
		want[targets[i].ApplicationURI] = &targets[i]
	}
	// A node is forgotten after it was removed: the removal reports model
	// changes, whose events reach application code, and one that does not
	// return is made again by the next sync.
	for uri, t := range h.push.targets {
		if w := want[uri]; w == nil || !samePushTarget(w.PushTarget, t.cfg) {
			h.removeWithMethods(t.node, pushMethods)
			delete(h.push.targets, uri)
			changed = true
		}
	}
	for _, f := range slices.Clone(h.push.folders) {
		if len(f.path) > 0 && !slices.ContainsFunc(folders, func(p []string) bool { return slices.Equal(p, f.path) }) {
			h.removeWithMethods(f.node, pushMethods)
			h.push.folders = slices.DeleteFunc(h.push.folders, func(g *pushFolder) bool { return g == f })
		}
	}
	for _, path := range folders {
		h.addPushFolderLocked(path)
	}
	for i := range targets {
		changed = h.addPushTargetLocked(&targets[i]) || changed
	}
	return changed
}

// pushFolderLocked returns the node of a folder of push targets.
func (h *SecurityKeyService) pushFolderLocked(path []string) *Node {
	i := slices.IndexFunc(h.push.folders, func(f *pushFolder) bool { return slices.Equal(f.path, path) })
	if i < 0 {
		return nil
	}
	return h.push.folders[i].node
}

// addPushFolderLocked adds the node of a folder if it has none; that of its
// parent exists.
func (h *SecurityKeyService) addPushFolderLocked(path []string) {
	if h.pushFolderLocked(path) != nil {
		return
	}
	last := len(path) - 1
	n := h.addObject("PushTargetFolder/"+folderKey(path), path[last], id.PubSubKeyPushTargetFolderType)
	h.addPushFolderMethods(n)
	linkChild(h.pushFolderLocked(path[:last]), n, id.Organizes)
	h.push.folders = append(h.push.folders, &pushFolder{path: path, node: n})
}

// addPushTargetLocked adds the node of a push target if it has none, and
// makes its HasPushedSecurityGroup references those of its state. It reports
// whether it changed anything.
func (h *SecurityKeyService) addPushTargetLocked(st *pubsubsec.PushTargetState) (changed bool) {
	uri := st.ApplicationURI
	t := h.push.targets[uri]
	if t == nil {
		base := "PushTarget/" + url.PathEscape(uri)
		t = &pushTargetNode{cfg: st.PushTarget, groups: make(map[string]*Node)}
		t.node = h.addObject(base, uri, id.PubSubKeyPushTargetType)
		for _, p := range []struct {
			name     string
			dataType uint32
			value    any
		}{
			{"ApplicationUri", id.String, uri},
			{"EndpointUrl", id.String, st.EndpointURL},
			{"SecurityPolicyUri", id.String, st.SecurityPolicyURI},
			{"UserTokenType", id.UserTokenPolicy, ua.NewExtensionObject(st.UserTokenType)},
			{"RequestedKeyCount", id.UInt16, st.RequestedKeyCount},
			{"RetryInterval", id.Duration, durationMS(st.RetryInterval)},
		} {
			dv := DataValueFromValue(p.value)
			h.addProperty(t.node, base, p.name, p.dataType, func() *ua.DataValue { return dv })
		}
		for name, at := range map[string]func(pubsubsec.PushTargetState) time.Time{
			"LastPushExecutionTime": func(s pubsubsec.PushTargetState) time.Time { return s.LastPushExecutionTime },
			"LastPushErrorTime":     func(s pubsubsec.PushTargetState) time.Time { return s.LastPushErrorTime },
		} {
			t.times = append(t.times, h.addProperty(t.node, base, name, id.DateTime, func() *ua.DataValue {
				s, _ := h.push.p.PushTarget(uri)
				return DataValueFromValue(at(s))
			}))
		}
		h.change(t.node, id.PubSubKeyPushTargetTypeConnectSecurityGroups, h.connectSecurityGroups)
		h.change(t.node, id.PubSubKeyPushTargetTypeDisconnectSecurityGroups, h.disconnectSecurityGroups)
		h.method(t.node, id.PubSubKeyPushTargetTypeTriggerKeyUpdate, h.triggerKeyUpdate)
		for _, m := range []uint32{
			id.PubSubKeyPushTargetTypeConnectSecurityGroups,
			id.PubSubKeyPushTargetTypeDisconnectSecurityGroups,
			id.PubSubKeyPushTargetTypeTriggerKeyUpdate,
		} {
			h.srv.addMethodRef(t.node, m)
		}
		linkChild(h.pushFolderLocked(st.Folder), t.node, id.HasComponent)
		h.push.targets[uri] = t
		changed = true
	}
	for g, n := range t.groups {
		// Also the reference to the node of a SecurityGroup that was removed,
		// and may have been added again with the same NodeId.
		if !slices.Contains(st.SecurityGroups, g) || h.groups[g] != n {
			changed = true
			delete(t.groups, g)
			t.node.RemoveRef(ua.NewExpandedNodeID(n.ID(), "", 0), ua.NewNumericNodeID(0, id.HasPushedSecurityGroup), true)
		}
	}
	for _, g := range st.SecurityGroups {
		if n := h.groups[g]; n != nil && t.groups[g] != n {
			t.groups[g] = n
			t.node.AddRef(n, RefType(id.HasPushedSecurityGroup), true)
			changed = true
		}
	}
	return changed
}

// removeWithMethods removes the node of an Object of the service and its
// handlers of the methods.
func (h *SecurityKeyService) removeWithMethods(n *Node, methods []uint32) {
	for _, m := range methods {
		h.srv.unregisterMethod(n.ID(), ua.NewNumericNodeID(0, m))
	}
	h.removeObject(n)
}

// samePushTarget reports whether a and b have the arguments of AddPushTarget
// (Part 14 §8.7.2) and the same folder.
func samePushTarget(a, b pubsubsec.PushTarget) bool {
	return a.ApplicationURI == b.ApplicationURI && a.EndpointURL == b.EndpointURL &&
		a.SecurityPolicyURI == b.SecurityPolicyURI && *a.UserTokenType == *b.UserTokenType &&
		a.RequestedKeyCount == b.RequestedKeyCount && a.RetryInterval == b.RetryInterval &&
		slices.Equal(a.Folder, b.Folder)
}

// signedCall checks the channel of a call of a Method that needs "at least a
// signed communication channel" (Part 14 §8.4.2 to §8.7.3) and unpacks its
// arguments (a nil m: none), as methodargs.Unpack does.
func signedCall(ctx context.Context, m *uamethod.Method, args []*ua.Variant, in methodargs.Input, defaults ...string) (*pubsubsec.Caller, ua.StatusCode) {
	c := sksCaller(ctx)
	if c == nil || c.SecurityMode != ua.MessageSecurityModeSign && c.SecurityMode != ua.MessageSecurityModeSignAndEncrypt {
		return nil, ua.StatusBadSecurityModeInsufficient
	}
	if m == nil {
		return c, ua.StatusOK
	}
	return c, methodargs.Unpack(ctx, m, args, in, defaults...)
}

// folderOf returns the path of a folder of push targets.
func (h *SecurityKeyService) folderOf(n *ua.NodeID) ([]string, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, f := range h.push.folders {
		if f.node.ID().Equal(n) {
			return f.path, true
		}
	}
	return nil, false
}

// targetOf returns the ApplicationUri of the push target with a NodeId.
func (h *SecurityKeyService) targetOf(n *ua.NodeID) (string, []string, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for uri, t := range h.push.targets {
		if t.node.ID().Equal(n) {
			return uri, t.cfg.Folder, true
		}
	}
	return "", nil, false
}

// groupOf returns the SecurityGroupId of the SecurityGroup with a NodeId.
func (h *SecurityKeyService) groupOf(n *ua.NodeID) (string, bool) {
	if n == nil {
		return "", false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	g, ok := h.byNode[n.String()]
	return g, ok
}

// notOfType is the StatusCode of a NodeId that is not that of an Object of
// the kind a Method takes: Bad_NodeIdInvalid for another node,
// Bad_NodeIdUnknown for none (Part 14 §8.5.3, §8.6.3, §8.6.4, §8.7.3).
func (h *SecurityKeyService) notOfType(n *ua.NodeID) ua.StatusCode {
	if n != nil && h.srv.Node(n) != nil {
		return ua.StatusBadNodeIDInvalid
	}
	return ua.StatusBadNodeIDUnknown
}

// addPushTarget is AddPushTarget (Part 14 §8.7.2).
func (h *SecurityKeyService) addPushTarget(ctx context.Context, folder, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	defer h.limitLog()()
	var in uamethod.PubSubKeyPushTargetFolderTypeAddPushTargetInput
	c, st := signedCall(ctx, uamethod.PubSubKeyPushTargetFolderTypeAddPushTarget, args, &in, "UserTokenType")
	if st != ua.StatusOK {
		return nil, st
	}
	path, ok := h.folderOf(folder)
	if !ok {
		return nil, ua.StatusBadNodeIDUnknown
	}
	if err := h.ks.Authorize(ctx, c, pubsubsec.OpConfigurePushTargets, ""); err != nil {
		return nil, pubsubsec.StatusCode(err)
	}
	if in.UserTokenType == nil { // "The default is Anonymous"
		in.UserTokenType = &ua.UserTokenPolicy{TokenType: ua.UserTokenTypeAnonymous}
	}
	retry, _ := msDuration(in.RetryInterval) // 0, which is refused, if invalid
	t := pubsubsec.PushTarget{
		ApplicationURI:    in.ApplicationURI,
		EndpointURL:       in.EndpointURL,
		SecurityPolicyURI: in.SecurityPolicyURI,
		UserTokenType:     in.UserTokenType,
		RequestedKeyCount: in.RequestedKeyCount,
		RetryInterval:     retry,
		Folder:            path,
	}
	if st := h.checkVersion(); st != ua.StatusOK {
		return nil, st
	}
	status := ua.StatusOK
	if err := h.push.p.AddPushTarget(t); err != nil {
		var bad *pubsubsec.PushTargetError
		if errors.As(err, &bad) {
			return nil, methodargs.OutOfRange(ctx, ua.StatusBadInvalidArgument, uamethod.PubSubKeyPushTargetFolderTypeAddPushTarget, bad.Arguments...)
		}
		have, ok := h.push.p.PushTarget(t.ApplicationURI)
		if !errors.Is(err, ua.StatusBadNodeIDExists) || !ok || !samePushTarget(have.PushTarget, t) {
			return nil, pubsubsec.StatusCode(err)
		}
		// "A Object with the configuration already exists and was returned
		// without adding a new Object."
		status = ua.StatusGoodDataIgnored
	}
	h.mu.Lock()
	n := h.push.targets[t.ApplicationURI]
	h.mu.Unlock()
	if n == nil { // removed meanwhile
		return nil, ua.StatusBadInternalError
	}
	out := uamethod.PubSubKeyPushTargetFolderTypeAddPushTargetOutput{PushTargetID: n.node.ID()}
	return out.Pack(), status
}

// removePushTarget is RemovePushTarget (Part 14 §8.7.3).
func (h *SecurityKeyService) removePushTarget(ctx context.Context, folder, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	var in uamethod.PubSubKeyPushTargetFolderTypeRemovePushTargetInput
	c, st := signedCall(ctx, uamethod.PubSubKeyPushTargetFolderTypeRemovePushTarget, args, &in)
	if st != ua.StatusOK {
		return nil, st
	}
	if err := h.ks.Authorize(ctx, c, pubsubsec.OpConfigurePushTargets, ""); err != nil {
		return nil, pubsubsec.StatusCode(err)
	}
	uri, at, ok := h.targetOf(in.PushTargetID)
	if !ok {
		return nil, h.notOfType(in.PushTargetID)
	}
	// "remove a PubSubKeyPushTarget from the PushTargetFolder"
	if path, ok := h.folderOf(folder); !ok || !slices.Equal(path, at) {
		return nil, ua.StatusBadNodeIDUnknown
	}
	if st := h.checkVersion(); st != ua.StatusOK {
		return nil, st
	}
	return nil, pushStatus(h.push.p.RemovePushTarget(uri))
}

// pushStatus is the StatusCode of an operation on a push target: one that
// was removed meanwhile is Bad_NodeIdUnknown.
func pushStatus(err error) ua.StatusCode {
	if errors.Is(err, ua.StatusBadNotFound) {
		return ua.StatusBadNodeIDUnknown
	}
	return pubsubsec.StatusCode(err)
}

// addPushTargetFolder is AddPushTargetFolder (Part 14 §8.7.4).
func (h *SecurityKeyService) addPushTargetFolder(ctx context.Context, folder, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	defer h.limitLog()()
	var in uamethod.PubSubKeyPushTargetFolderTypeAddPushTargetFolderInput
	c, st := signedCall(ctx, uamethod.PubSubKeyPushTargetFolderTypeAddPushTargetFolder, args, &in)
	if st != ua.StatusOK {
		return nil, st
	}
	path, ok := h.folderOf(folder)
	if !ok {
		return nil, ua.StatusBadNodeIDUnknown
	}
	if err := h.ks.Authorize(ctx, c, pubsubsec.OpConfigurePushTargets, ""); err != nil {
		return nil, pubsubsec.StatusCode(err)
	}
	path = append(slices.Clone(path), in.Name)
	if err := h.push.p.AddFolder(path...); err != nil {
		if errors.Is(err, ua.StatusBadInvalidArgument) {
			return nil, InvalidArguments(ctx, []ua.StatusCode{ua.StatusBadOutOfRange})
		}
		return nil, pubsubsec.StatusCode(err)
	}
	h.mu.Lock()
	n := h.pushFolderLocked(path)
	h.mu.Unlock()
	if n == nil { // removed meanwhile
		return nil, ua.StatusBadInternalError
	}
	out := uamethod.PubSubKeyPushTargetFolderTypeAddPushTargetFolderOutput{PushTargetFolderNodeID: n.ID()}
	return out.Pack(), ua.StatusOK
}

// removePushTargetFolder is RemovePushTargetFolder (Part 14 §8.7.5).
func (h *SecurityKeyService) removePushTargetFolder(ctx context.Context, folder, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	var in uamethod.PubSubKeyPushTargetFolderTypeRemovePushTargetFolderInput
	c, st := signedCall(ctx, uamethod.PubSubKeyPushTargetFolderTypeRemovePushTargetFolder, args, &in)
	if st != ua.StatusOK {
		return nil, st
	}
	if err := h.ks.Authorize(ctx, c, pubsubsec.OpConfigurePushTargets, ""); err != nil {
		return nil, pubsubsec.StatusCode(err)
	}
	parent, ok := h.folderOf(folder)
	path, found := h.folderOf(in.PushTargetFolderNodeID)
	if !ok || !found || len(path) != len(parent)+1 || !slices.Equal(path[:len(parent)], parent) {
		return nil, ua.StatusBadNodeIDUnknown
	}
	if st := h.checkVersion(); st != ua.StatusOK {
		return nil, st
	}
	return nil, pushStatus(h.push.p.RemoveFolder(path...))
}

// groupCall checks a call of ConnectSecurityGroups or
// DisconnectSecurityGroups: the caller, the target and, for every
// SecurityGroup, its authorization. It returns the SecurityGroupIds, and
// the StatusCode of each NodeId that is not that of a SecurityGroup.
func (h *SecurityKeyService) groupCall(ctx context.Context, c *pubsubsec.Caller, op pubsubsec.Operation, target *ua.NodeID, nodes []*ua.NodeID) (uri string, groups []string, results []ua.StatusCode, st ua.StatusCode) {
	uri, _, ok := h.targetOf(target)
	if !ok {
		return "", nil, nil, ua.StatusBadNodeIDUnknown
	}
	groups, results = make([]string, len(nodes)), make([]ua.StatusCode, len(nodes))
	ops := []string{""} // a call without SecurityGroups is authorized too
	for i, n := range nodes {
		if g, ok := h.groupOf(n); ok {
			groups[i] = g
			ops = append(ops, g)
		} else {
			results[i] = h.notOfType(n)
		}
	}
	if len(ops) > 1 {
		ops = ops[1:]
	}
	for _, g := range ops {
		if err := h.ks.Authorize(ctx, c, op, g); err != nil {
			return "", nil, nil, pubsubsec.StatusCode(err)
		}
	}
	return uri, groups, results, ua.StatusOK
}

// connectSecurityGroups is ConnectSecurityGroups (Part 14 §8.6.3).
func (h *SecurityKeyService) connectSecurityGroups(ctx context.Context, target, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	var in uamethod.PubSubKeyPushTargetTypeConnectSecurityGroupsInput
	c, st := signedCall(ctx, uamethod.PubSubKeyPushTargetTypeConnectSecurityGroups, args, &in)
	if st != ua.StatusOK {
		return nil, st
	}
	uri, groups, results, st := h.groupCall(ctx, c, pubsubsec.OpConnectSecurityGroup, target, in.SecurityGroupIDs)
	if st == ua.StatusOK {
		st = h.checkVersion()
	}
	if st != ua.StatusOK {
		return nil, st
	}
	for i, g := range groups {
		if g == "" {
			continue
		}
		replaced, err := h.push.p.ConnectSecurityGroup(uri, g)
		if results[i] = pushStatus(err); replaced {
			results[i] = ua.StatusGoodEntryReplaced
		}
	}
	out := uamethod.PubSubKeyPushTargetTypeConnectSecurityGroupsOutput{ConnectResults: results}
	return out.Pack(), ua.StatusOK
}

// disconnectSecurityGroups is DisconnectSecurityGroups (Part 14 §8.6.4).
func (h *SecurityKeyService) disconnectSecurityGroups(ctx context.Context, target, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	var in uamethod.PubSubKeyPushTargetTypeDisconnectSecurityGroupsInput
	c, st := signedCall(ctx, uamethod.PubSubKeyPushTargetTypeDisconnectSecurityGroups, args, &in)
	if st != ua.StatusOK {
		return nil, st
	}
	uri, groups, results, st := h.groupCall(ctx, c, pubsubsec.OpDisconnectSecurityGroup, target, in.SecurityGroupIDs)
	if st == ua.StatusOK {
		st = h.checkVersion()
	}
	if st != ua.StatusOK {
		return nil, st
	}
	for i, g := range groups {
		if g != "" {
			results[i] = pushStatus(h.push.p.DisconnectSecurityGroup(uri, g))
		}
	}
	out := uamethod.PubSubKeyPushTargetTypeDisconnectSecurityGroupsOutput{DisconnectResults: results}
	return out.Pack(), ua.StatusOK
}

// triggerKeyUpdate is TriggerKeyUpdate (Part 14 §8.6.5).
func (h *SecurityKeyService) triggerKeyUpdate(ctx context.Context, target, _ *ua.NodeID, _ []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	c, st := signedCall(ctx, nil, nil, nil)
	if st != ua.StatusOK {
		return nil, st
	}
	uri, _, ok := h.targetOf(target)
	if !ok {
		return nil, ua.StatusBadNodeIDUnknown
	}
	if err := h.ks.Authorize(ctx, c, pubsubsec.OpConfigurePushTargets, ""); err != nil {
		return nil, pubsubsec.StatusCode(err)
	}
	return nil, pushStatus(h.push.p.TriggerKeyUpdate(uri))
}
