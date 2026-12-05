// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"slices"
	"unicode/utf8"

	"github.com/otfabric/go-opcua/id"
	pubsubsec "github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
)

// maxFolderName is the longest name of a SecurityGroupFolder, in bytes
// ("The Name may be too long", Part 14 §8.5.4), that of a push target
// folder.
const maxFolderName = 512

// securityGroupMethods are the Methods of SecurityGroups and their folders
// on PublishSubscribe.SecurityGroups and on the types that declare them.
var securityGroupMethods = []uint32{
	id.PublishSubscribeSecurityGroupsAddSecurityGroup,
	id.PublishSubscribeSecurityGroupsRemoveSecurityGroup,
	id.SecurityGroupFolderTypeAddSecurityGroup,
	id.SecurityGroupFolderTypeRemoveSecurityGroup,
	id.SecurityGroupFolderTypeAddSecurityGroupFolder,
	id.SecurityGroupFolderTypeRemoveSecurityGroupFolder,
	id.SecurityGroupTypeInvalidateKeys,
	id.SecurityGroupTypeForceKeyRotation,
}

// addFolderMethods serves the Methods of SecurityGroupFolderType (Part 14
// §8.5.1) on a folder.
func (h *SecurityKeyService) addFolderMethods(n *Node) {
	h.change(n, id.SecurityGroupFolderTypeAddSecurityGroup, h.addSecurityGroup)
	h.change(n, id.SecurityGroupFolderTypeRemoveSecurityGroup, h.removeSecurityGroup)
	h.change(n, id.SecurityGroupFolderTypeAddSecurityGroupFolder, h.addSecurityGroupFolder)
	h.change(n, id.SecurityGroupFolderTypeRemoveSecurityGroupFolder, h.removeSecurityGroupFolder)
	methods := []uint32{id.SecurityGroupFolderTypeAddSecurityGroupFolder, id.SecurityGroupFolderTypeRemoveSecurityGroupFolder}
	if n != h.folders[""] { // which has those two of its own
		methods = append(methods, id.SecurityGroupFolderTypeAddSecurityGroup, id.SecurityGroupFolderTypeRemoveSecurityGroup)
	}
	for _, m := range methods {
		h.srv.addMethodRef(n, m)
	}
}

// addSecurityGroupFolder is AddSecurityGroupFolder (Part 14 §8.5.4). The
// clause names no channel; SecurityGroups has the AccessRestrictions
// SigningRequired in the NodeSet.
func (h *SecurityKeyService) addSecurityGroupFolder(ctx context.Context, folder, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	defer h.limitLog()()
	var in uamethod.SecurityGroupFolderTypeAddSecurityGroupFolderInput
	c, st := signedCall(ctx, uamethod.SecurityGroupFolderTypeAddSecurityGroupFolder, args, &in)
	if st != ua.StatusOK {
		return nil, st
	}
	path, ok := h.folderPath(folder)
	if !ok {
		return nil, ua.StatusBadNodeIDUnknown
	}
	if err := h.ks.Authorize(ctx, c, pubsubsec.OpConfigureSecurityGroupFolders, ""); err != nil {
		return nil, pubsubsec.StatusCode(err)
	}
	if in.Name == "" || len(in.Name) > maxFolderName || !utf8.ValidString(in.Name) {
		return nil, InvalidArguments(ctx, []ua.StatusCode{ua.StatusBadOutOfRange})
	}
	path = append(path, in.Name)
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.folders[folderKey(path)]; ok {
		return nil, ua.StatusBadBrowseNameDuplicated
	}
	// Under h.mu, which holds the place while the folder is made. The root
	// is not one.
	if limit := h.ks.Limits().SecurityGroupFolders; len(h.folders)-1 >= limit {
		h.folderRefusals.Add(1)
		return nil, ua.StatusBadResourceUnavailable
	}
	out := uamethod.SecurityGroupFolderTypeAddSecurityGroupFolderOutput{SecurityGroupFolderNodeID: h.folderLocked(path).ID()}
	return out.Pack(), ua.StatusOK
}

// removeSecurityGroupFolder is RemoveSecurityGroupFolder (Part 14 §8.5.5):
// it "removes recursively all contained SecurityGroupType Objects and all
// contained SecurityGroupFolderType Objects", and the caller must be allowed
// to remove each of those SecurityGroups.
func (h *SecurityKeyService) removeSecurityGroupFolder(ctx context.Context, folder, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	var in uamethod.SecurityGroupFolderTypeRemoveSecurityGroupFolderInput
	c, st := signedCall(ctx, uamethod.SecurityGroupFolderTypeRemoveSecurityGroupFolder, args, &in)
	if st != ua.StatusOK {
		return nil, st
	}
	if err := h.ks.Authorize(ctx, c, pubsubsec.OpConfigureSecurityGroupFolders, ""); err != nil {
		return nil, pubsubsec.StatusCode(err)
	}
	parent, ok := h.folderPath(folder)
	path, found := h.folderPath(in.SecurityGroupFolderNodeID)
	// "remove a SecurityGroupFolderType Object from the parent"
	if !ok || !found || len(path) != len(parent)+1 || !inFolder(path, parent) {
		return nil, ua.StatusBadNodeIDUnknown
	}
	if st := h.checkVersion(); st != ua.StatusOK {
		return nil, st
	}
	for {
		groups := h.groupsIn(path)
		for _, g := range groups {
			if err := h.ks.Authorize(ctx, c, pubsubsec.OpRemoveSecurityGroup, g); err != nil {
				return nil, pubsubsec.StatusCode(err)
			}
		}
		for _, g := range groups {
			// Bad_NotFound: it was removed meanwhile.
			if err := h.ks.RemoveSecurityGroup(g); err != nil && !errors.Is(err, ua.StatusBadNotFound) {
				return nil, pubsubsec.StatusCode(err)
			}
		}
		if h.removeFolders(path) {
			return nil, ua.StatusOK
		}
	}
}

// inFolder reports whether path is the folder itself or in it.
func inFolder(path, folder []string) bool {
	return len(path) >= len(folder) && slices.Equal(path[:len(folder)], folder)
}

// groupsIn returns the SecurityGroupIds of the SecurityGroups in a folder and
// the folders in it.
func (h *SecurityKeyService) groupsIn(folder []string) []string {
	var out []string
	for _, cfg := range h.ks.SecurityGroups() {
		if inFolder(cfg.SecurityGroupFolder, folder) {
			out = append(out, cfg.SecurityGroupID)
		}
	}
	return out
}

// removeFolders removes the nodes of a folder and the folders in it, unless a
// SecurityGroup is in them: one that is added later makes them again.
func (h *SecurityKeyService) removeFolders(path []string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.groupsIn(path)) > 0 {
		return false
	}
	for key, n := range h.folders {
		if inFolder(splitFolderKey(key), path) {
			delete(h.folders, key)
			h.removeWithMethods(n, securityGroupMethods)
		}
	}
	return true
}

// invalidateKeys is InvalidateKeys (Part 14 §8.4.2).
func (h *SecurityKeyService) invalidateKeys(ctx context.Context, group, _ *ua.NodeID, _ []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	return nil, h.rekey(ctx, group, pubsubsec.OpInvalidateKeys, h.ks.InvalidateKeys)
}

// forceKeyRotation is ForceKeyRotation (Part 14 §8.4.3).
func (h *SecurityKeyService) forceKeyRotation(ctx context.Context, group, _ *ua.NodeID, _ []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	return nil, h.rekey(ctx, group, pubsubsec.OpForceKeyRotation, h.ks.ForceKeyRotation)
}

// rekey calls f for the SecurityGroup of an Object.
func (h *SecurityKeyService) rekey(ctx context.Context, group *ua.NodeID, op pubsubsec.Operation, f func(securityGroupID string) error) ua.StatusCode {
	c, st := signedCall(ctx, nil, nil, nil)
	if st != ua.StatusOK {
		return st
	}
	gid, ok := h.groupOf(group)
	if !ok {
		return ua.StatusBadNodeIDUnknown
	}
	if err := h.ks.Authorize(ctx, c, op, gid); err != nil {
		return pubsubsec.StatusCode(err)
	}
	return pushStatus(f(gid)) // Bad_NodeIdUnknown: it was removed meanwhile
}
