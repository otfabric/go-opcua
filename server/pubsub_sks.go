// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"math"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/channelsec"
	"github.com/otfabric/go-opcua/internal/keyservices"
	"github.com/otfabric/go-opcua/internal/methodargs"
	pubsubsec "github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/server/attrs"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
)

// DefaultSKSNamespaceURI is the namespace the nodes of SecurityGroups are
// created in unless SKSNamespace selects another one.
const DefaultSKSNamespaceURI = "urn:otfabric:go-opcua:pubsub:sks"

// SKSOption configures EnableSecurityKeyService and EnableSecurityKeyPush.
type SKSOption func(*sksOptions)

type sksOptions struct {
	ns         *NodeNameSpace
	authorizer pubsubsec.Authorizer
	pusher     *pubsubsec.KeyPusher
	config     func() *ua.PubSubConfigurationDataType
	defaults   func() []*ua.EndpointDescription // of config; nil: none
	pushed     *keyPushes                       // of EnableSecurityKeyPush
}

// SKSNamespace selects the namespace the SecurityGroup and
// SecurityGroupFolder nodes are created in (default: a namespace with the
// URI DefaultSKSNamespaceURI).
func SKSNamespace(ns *NodeNameSpace) SKSOption {
	return func(o *sksOptions) { o.ns = ns }
}

// SKSAuthorizer sets the Authorizer of SetSecurityKeys for
// EnableSecurityKeyPush (default pubsubsec.DefaultAuthorizer). The methods
// of EnableSecurityKeyService use the Authorizer of the KeyService.
func SKSAuthorizer(a pubsubsec.Authorizer) SKSOption {
	return func(o *sksOptions) { o.authorizer = a }
}

// SKSKeyPusher publishes the push targets of a KeyPusher in the address
// space of EnableSecurityKeyService: the push model of Part 14 §8.6 and
// §8.7. p is a KeyPusher of the same KeyService. The application closes it.
func SKSKeyPusher(p *pubsubsec.KeyPusher) SKSOption {
	return func(o *sksOptions) { o.pusher = p }
}

// SKSConfiguration sets the PubSub configuration EnableSecurityKeyPush
// compares the caller of SetSecurityKeys with, for rings of a PubSub runtime
// that is not the one of the server: config is called at every call,
// (*pubsub.PubSub).Configuration of that runtime for example. The default
// is the runtime of the server ([WithPubSub]).
func SKSConfiguration(config func() *ua.PubSubConfigurationDataType) SKSOption {
	return func(o *sksOptions) { o.config = config }
}

// SecurityKeyService is a KeyService published in the address space of a
// server by [Server.EnableSecurityKeyService].
type SecurityKeyService struct {
	srv    *Server
	ks     *pubsubsec.KeyService
	ns     *NodeNameSpace
	cancel func()
	push   *pushTargets // nil without SKSKeyPusher

	// closing: Close was called. calls are the Methods that change the service
	// and are in progress: the last one ends what Close began. Under life.
	life    sync.Mutex
	closing bool
	calls   int
	kept    atomic.Pointer[sksContent] // of a closed service, see Close
	// limitLogged is when refusals at the limits of ks were logged last
	// (UnixNano), see limitLog.
	limitLogged atomic.Int64
	// folderRefusals are the AddSecurityGroupFolder refused at the limit
	// of pubsubsec.WithMaxSecurityGroupFolders.
	folderRefusals atomic.Uint64

	mu      sync.Mutex
	groups  map[string]*Node // SecurityGroupId -> SecurityGroup node
	folders map[string]*Node // escaped folder path -> SecurityGroupFolder node
	byNode  map[string]string
}

// EnableSecurityKeyService makes the server a Security Key Service (Part 14
// §8) for the SecurityGroups of ks. It implements the methods of the
// standard PublishSubscribe object (i=14443):
//
//   - GetSecurityKeys (i=15215): in SecurityGroupId String, StartingTokenId
//     IntegerId, RequestedKeyCount UInt32; out SecurityPolicyUri String,
//     FirstTokenId IntegerId, Keys ByteString[], TimeToNextKey Duration,
//     KeyLifetime Duration.
//   - GetSecurityGroup (i=15440): in SecurityGroupId String; out
//     SecurityGroupNodeId NodeId.
//   - SecurityGroups.AddSecurityGroup (i=15444, and SecurityGroupFolderType
//     AddSecurityGroup i=15461 on every SecurityGroupFolder): in
//     SecurityGroupName String, KeyLifetime Duration, SecurityPolicyUri
//     String, MaxFutureKeyCount UInt32, MaxPastKeyCount UInt32; out
//     SecurityGroupId String, SecurityGroupNodeId NodeId.
//   - SecurityGroups.RemoveSecurityGroup (i=15447, and i=15464 on every
//     SecurityGroupFolder): in SecurityGroupNodeId NodeId.
//   - AddSecurityGroupFolder (i=25312) and RemoveSecurityGroupFolder
//     (i=25315) of SecurityGroups and every SecurityGroupFolder: in Name
//     String, out SecurityGroupFolderNodeId NodeId; in
//     SecurityGroupFolderNodeId NodeId. Removing a folder removes the
//     SecurityGroups and folders in it.
//   - InvalidateKeys (i=25624) and ForceKeyRotation (i=25625) of every
//     SecurityGroup, without arguments: KeyService.InvalidateKeys and
//     KeyService.ForceKeyRotation.
//
// Every SecurityGroup of ks gets a SecurityGroupType node below
// PublishSubscribe.SecurityGroups (or the SecurityGroupFolder of its
// SecurityGroupFolder path) with the properties SecurityGroupId,
// KeyLifetime, SecurityPolicyUri, MaxFutureKeyCount and MaxPastKeyCount;
// nodes follow groups added or removed later through ks. A folder stays
// when the last SecurityGroup in it is removed.
//
// AddSecurityGroup adjusts a MaxPastKeyCount + MaxFutureKeyCount above 65534
// (see pubsubsec.SecurityGroupConfig) and a KeyLifetime below 100 ms or above
// 292 years to the limit, and takes a KeyLifetime of 0 as 1 hour, a
// MaxFutureKeyCount of 0 as 2 and a null or empty SecurityPolicyUri as that of
// PubSub-Aes256-CTR, the first of the SupportedSecurityPolicyUris of
// PublishSubscribe.SecurityGroups (§8.5.1). Above the limits of ks
// (pubsubsec.Limits) AddSecurityGroup, AddSecurityGroupFolder, AddPushTarget
// and AddPushTargetFolder are Bad_ResourceUnavailable and add nothing; the
// server logs such refusals at Warn, at most once a minute.
//
// GetSecurityKeys and GetSecurityGroup only run over an encrypted
// channel (§8.3.2), the other methods, which carry no keys, over a Sign channel too
// ("at least a signed communication channel", §8.4.2, §8.4.3, §8.5.2,
// §8.5.3; Bad_SecurityModeInsufficient); all of them only for callers the
// Authorizer of ks allows (Bad_UserAccessDenied). Call it once, before
// Start.
//
// With the option [SKSKeyPusher] it implements the push model too: the
// Methods AddPushTarget, RemovePushTarget, AddPushTargetFolder and
// RemovePushTargetFolder of PublishSubscribe.KeyPushTargets (i=25440) and of
// every folder below it, and a PubSubKeyPushTargetType node per push target
// with its Properties, ConnectSecurityGroups, DisconnectSecurityGroups and
// TriggerKeyUpdate, and a HasPushedSecurityGroup reference to every
// SecurityGroup connected to it. These Methods also run over a Sign channel
// (§8.6.3 to §8.7.3).
//
// On a server with [WithPubSub] the PubSubConfiguration file has the
// SecurityGroups and push targets, and CloseAndUpdate changes them (§9.1.3.7.2,
// §9.1.3.7.6), with the demands of the Methods above for each element. ks and
// the KeyPusher then call the functions of their OnChange within the PubSub
// transaction: those do not change the PubSub configuration of the server.
func (s *Server) EnableSecurityKeyService(ks *pubsubsec.KeyService, opts ...SKSOption) (*SecurityKeyService, error) {
	if ks == nil {
		return nil, errors.New("server: EnableSecurityKeyService: nil KeyService")
	}
	o := s.sksOptions(opts)
	if o.pusher != nil && o.pusher.KeyService() != ks {
		return nil, errors.New("server: EnableSecurityKeyService: the KeyPusher is of another KeyService")
	}
	h := &SecurityKeyService{
		srv:     s,
		ks:      ks,
		ns:      o.ns,
		groups:  make(map[string]*Node),
		folders: make(map[string]*Node),
		byNode:  make(map[string]string),
	}
	root := s.Node(ua.NewNumericNodeID(0, id.PublishSubscribeSecurityGroups))
	if root == nil {
		return nil, errors.New("server: EnableSecurityKeyService: no PublishSubscribe.SecurityGroups node")
	}
	h.folders[""] = root

	pubSub := ua.NewNumericNodeID(0, id.PublishSubscribe)
	s.registerModuleMethod(pubSub, ua.NewNumericNodeID(0, id.PublishSubscribeGetSecurityKeys), h.reportedSecurityKeys)
	s.registerModuleMethod(pubSub, ua.NewNumericNodeID(0, id.PublishSubscribeGetSecurityGroup), h.getSecurityGroup)
	s.restrictSKSMethods(securityGroupMethods)
	h.change(root, id.PublishSubscribeSecurityGroupsAddSecurityGroup, h.addSecurityGroup)
	h.change(root, id.PublishSubscribeSecurityGroupsRemoveSecurityGroup, h.removeSecurityGroup)
	h.addFolderMethods(root)
	// "The Property shall be provided at the root SecurityGroupFolder. The
	// default SecurityPolicyUri is the first array element" (§8.5.1).
	policies := DataValueFromValue([]string{pubsubsec.PolicyURIAes256CTR, pubsubsec.PolicyURIAes128CTR})
	h.addTo(s.ns0(), root, ua.NewNumericNodeID(0, id.PublishSubscribeSecurityGroupsSupportedSecurityPolicyURIs),
		"SupportedSecurityPolicyUris", id.String, 1, func() *ua.DataValue { return policies })

	h.cancel = ks.OnChange(func(ev pubsubsec.GroupEvent) {
		switch {
		case ev.Modified:
			h.modifyGroupNode(ev.Config.SecurityGroupID)
		case ev.Added:
			h.addGroupNode(ev.Config)
		default:
			h.removeGroupNode(ev.Config.SecurityGroupID)
		}
		s.touchConfigFile()
		s.notePubSubSoon()
	})
	for _, cfg := range ks.SecurityGroups() {
		h.addGroupNode(cfg)
	}
	if o.pusher != nil {
		h.enablePush(o.pusher)
	}
	s.ps.sks.Store(h)
	return h, nil
}

// EnableSecurityKeyPush makes the server a target of SetSecurityKeys (Part
// 14 §9.1.3.3, PublishSubscribe.SetSecurityKeys i=17364): an SKS pushes the
// keys of a SecurityGroup to the KeyRing registered in rings under its
// SecurityGroupId. Arguments: SecurityGroupId String, SecurityPolicyUri
// String, CurrentTokenId IntegerId, CurrentKey ByteString, FutureKeys
// ByteString[], TimeToNextKey Duration, KeyLifetime Duration.
//
// The method only runs over an encrypted channel (§9.1.3.3) and for
// callers the SKSAuthorizer allows. Unknown groups are Bad_NotFound, a
// policy other than the ring's Bad_SecurityPolicyRejected and keys of the
// wrong length Bad_SecurityChecksFailed (as open62541). Call it before
// Start.
//
// "The OPC UA Client calling this Method shall be the SKS application with
// the ApplicationUri that matches the ApplicationUri in the
// SecurityKeyServices parameter of the WriterGroup, ReaderGroup or
// DataSetReader objects using the SecurityGroupId" (§9.1.3.3): on a server
// with a PubSub runtime ([WithPubSub]), or with the option
// [SKSConfiguration], the client certificate of the secure channel must be
// for the ApplicationUri of an element of the SecurityKeyServices of a
// WriterGroup, ReaderGroup or DataSetReader of the configuration that
// secures messages with the SecurityGroupId (a DataSetReader without
// SecurityKeyServices has those of its ReaderGroup, §6.2.9.11, and a group
// without has the DefaultSecurityKeyServices of the server, §6.2.12.4), else the
// call is Bad_UserAccessDenied: also when the configuration has no such
// object, or none of them names an SKS. Where they name several Security Key Services,
// which a runtime refuses (pubsub.Validate), it is Bad_UserAccessDenied too: the
// keys of one never replace those of another. When the configuration names another
// SKS than the one that pushed the keys of a KeyRing, the first push of the new one
// replaces all of them. Without either there is no
// configuration to compare with, and the Authorizer alone decides.
//
// It creates no nodes, but the namespace DefaultSKSNamespaceURI if the server
// does not have it, as EnableSecurityKeyService does, whose index the indexes of
// the namespaces added later follow. With SKSNamespace it creates none.
func (s *Server) EnableSecurityKeyPush(rings *pubsubsec.KeyRings, opts ...SKSOption) error {
	if rings == nil {
		return errors.New("server: EnableSecurityKeyPush: nil KeyRings")
	}
	o := s.sksOptions(opts)
	if o.config == nil && s.cfg.pubsub != nil {
		o.config, o.defaults = s.pubsubConfiguration, s.PubSubDefaultSecurityKeyServices
	}
	o.pushed = &keyPushes{}
	method := ua.NewNumericNodeID(0, id.PublishSubscribeSetSecurityKeys)
	s.registerAuditedModuleMethod(ua.NewNumericNodeID(0, id.PublishSubscribe), method,
		func(ctx context.Context, _, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
			return setSecurityKeys(ctx, rings, &o, args)
		}, func(args []*ua.Variant) []*ua.Variant {
			if validateMethodInputs(s, method, args) != nil {
				return withoutArguments(args) // any of them may be a key
			}
			args[3], args[4] = ua.MustVariant(nil), ua.MustVariant(nil) // CurrentKey and FutureKeys
			return args
		})
	return nil
}

// pubsubConfiguration returns the configuration of the PubSub runtime, nil
// without one.
func (s *Server) pubsubConfiguration() *ua.PubSubConfigurationDataType {
	rt := s.PubSub()
	if rt == nil {
		return nil
	}
	return rt.Configuration()
}

// securityKeyServers returns the ApplicationUris of the Security Key Service of the WriterGroups, ReaderGroups and DataSetReaders of cfg that
// secure messages with the SecurityGroup gid, whose SecurityKeyServices are defaults
// where there are none (§6.2.12.4). "The main key for the identification of the SKS
// is the ApplicationUri" (Part 14 §6.2.5.4): the rest of an element, such as its
// ApplicationType, is not looked at. It returns none where they name several
// Security Key Services, which a configuration that was checked does not
// (pubsub.Validate): the keys of one must not replace those of another.
func securityKeyServers(cfg *ua.PubSubConfigurationDataType, defaults []*ua.EndpointDescription, gid string) []string {
	uses := slices.DeleteFunc(keyservices.Uses(cfg, defaults), func(u keyservices.Use) bool { return u.SecurityGroupID != gid })
	if keyservices.Check(uses) != nil {
		return nil
	}
	var uris []string
	for _, u := range uses {
		for _, ep := range u.Services {
			if ep != nil && ep.Server != nil && ep.Server.ApplicationURI != "" {
				uris = append(uris, ep.Server.ApplicationURI)
			}
		}
	}
	return uris
}

// securityKeyServer returns which of the Security Key Servers of a SecurityGroup of
// the configuration the caller is, "" for none (Part 14 §9.1.3.3). Its
// ApplicationUri is the one of its certificate, whose key the secure channel proved,
// and which CreateSession compared with its ApplicationDescription.
func securityKeyServer(ctx context.Context, servers []string) string {
	mc, ok := callerOf(ctx)
	if !ok {
		return ""
	}
	for _, uri := range servers {
		if certificateHasURI(mc.ClientCertificate, uri) {
			return uri
		}
	}
	return ""
}

func (s *Server) sksOptions(opts []SKSOption) sksOptions {
	var o sksOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	if o.ns == nil {
		for _, ns := range s.Namespaces() {
			if nns, ok := ns.(*NodeNameSpace); ok && nns.Name() == DefaultSKSNamespaceURI {
				o.ns = nns
			}
		}
		if o.ns == nil {
			o.ns = NewNodeNameSpace(s, DefaultSKSNamespaceURI)
		}
	}
	return o
}

// Close detaches the server from the KeyService and the KeyPusher: groups
// and push targets added or removed later no longer change the address
// space, and CloseAndUpdate does not change them. The PubSubConfiguration
// file keeps those it has, with its ConfigurationVersion, "the time of the
// last configuration change" (Part 14 §9.1.3.2). The Methods that change
// SecurityGroups, push targets or their folders are Bad_NotSupported from then
// on, and change nothing; those in progress end as before. GetSecurityKeys,
// GetSecurityGroup, InvalidateKeys, ForceKeyRotation and TriggerKeyUpdate go on,
// and the KeyPusher stays open.
func (h *SecurityKeyService) Close() {
	h.life.Lock()
	idle := !h.closing && h.calls == 0
	h.closing = true
	h.life.Unlock()
	if idle {
		h.detach()
	}
}

// begin begins a call that changes the service, false if it is closed.
func (h *SecurityKeyService) begin() bool {
	h.life.Lock()
	defer h.life.Unlock()
	if h.closing {
		return false
	}
	h.calls++
	return true
}

// end ends a call that began.
func (h *SecurityKeyService) end() {
	h.life.Lock()
	h.calls--
	last := h.closing && h.calls == 0
	h.life.Unlock()
	if last {
		h.detach()
	}
}

// closed reports whether Close was called.
func (h *SecurityKeyService) closed() bool {
	h.life.Lock()
	defer h.life.Unlock()
	return h.closing
}

// detach ends what Close says, once no Method changes the service.
func (h *SecurityKeyService) detach() {
	if h.cancel != nil {
		h.cancel()
	}
	if h.push != nil {
		h.push.cancel()
	}
	c := h.live()
	h.kept.Store(c)
	// A CloseAndUpdate that committed before this is in live, one that commits
	// later stores its own (keep).
	h.kept.CompareAndSwap(c, h.live())
	h.srv.notePubSubSoon() // what changed before
}

// content is what the PubSubConfiguration file has of the service.
func (h *SecurityKeyService) content() *sksContent {
	if c := h.kept.Load(); c != nil {
		return c
	}
	return h.live()
}

// live is content of the KeyService and the KeyPusher now.
func (h *SecurityKeyService) live() *sksContent {
	return &sksContent{groups: h.securityGroups(), targets: h.pushTargets()}
}

// keep makes c what a closed service keeps, after a CloseAndUpdate that began
// before Close or the Revert of one.
func (h *SecurityKeyService) keep(c *sksContent) {
	if h.kept.Load() != nil {
		h.kept.Store(c)
	}
}

// KeyService returns the KeyService of the server.
func (h *SecurityKeyService) KeyService() *pubsubsec.KeyService { return h.ks }

// SecurityGroupNodeID returns the NodeId of the node of a SecurityGroup.
func (h *SecurityKeyService) SecurityGroupNodeID(securityGroupID string) (*ua.NodeID, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	n, ok := h.groups[securityGroupID]
	if !ok {
		return nil, false
	}
	return n.ID(), true
}

// SecurityGroupFolderNodeID returns the NodeId of a SecurityGroupFolder by
// its path below PublishSubscribe.SecurityGroups (empty: SecurityGroups).
// Folders are created for the SecurityGroupFolder paths of the groups and
// by AddSecurityGroupFolder.
func (h *SecurityKeyService) SecurityGroupFolderNodeID(path ...string) (*ua.NodeID, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	n, ok := h.folders[folderKey(path)]
	if !ok {
		return nil, false
	}
	return n.ID(), true
}

func folderKey(path []string) string {
	esc := make([]string, len(path))
	for i, p := range path {
		esc[i] = url.PathEscape(p)
	}
	return strings.Join(esc, "/")
}

// sksCaller converts the MethodCaller of a call for the security package.
func sksCaller(ctx context.Context) *pubsubsec.Caller {
	mc, ok := callerOf(ctx)
	if !ok {
		return nil
	}
	return &pubsubsec.Caller{
		SessionID:         mc.SessionID,
		SecurityPolicyURI: mc.SecurityPolicyURI,
		SecurityMode:      mc.SecurityMode,
		Identity:          mc.Identity,
		Roles:             mc.Roles,
	}
}

// requireEncryption rejects calls over channels that are not encrypted
// before anything else is looked at.
func requireEncryption(ctx context.Context, c *pubsubsec.Caller) ua.StatusCode {
	if c == nil || !channelsec.Encrypted(ctx, c.SecurityMode) {
		return ua.StatusBadSecurityModeInsufficient
	}
	return ua.StatusOK
}

// reportedSecurityKeys is getSecurityKeys, reported to the SecurityObserver:
// the SecurityGroupId, the kind of user identity of the caller and, for keys
// handed out, the first TokenId and how many; never a key.
func (h *SecurityKeyService) reportedSecurityKeys(ctx context.Context, object, method *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	out, st := h.getSecurityKeys(ctx, object, method, args)
	if h.srv.secq == nil {
		return out, st
	}
	detail := map[string]string{}
	if len(args) > 0 && args[0] != nil {
		if gid, ok := args[0].Value().(string); ok {
			detail["SecurityGroupId"] = gid
		}
	}
	if mc, ok := callerOf(ctx); ok && mc != nil {
		detail["IdentityType"] = tokenTypeOf(mc.Identity).String()
	}
	if st == ua.StatusOK && len(out) > 2 {
		if first, ok := out[1].Value().(uint32); ok {
			detail["FirstTokenId"] = strconv.FormatUint(uint64(first), 10)
		}
		if keys, ok := out[2].Value().([][]byte); ok {
			detail["KeyCount"] = strconv.Itoa(len(keys))
		}
	}
	h.srv.securityMethod(ctx, "GetSecurityKeys", "GetSecurityKeys", method, st, detail)
	return out, st
}

func (h *SecurityKeyService) getSecurityKeys(ctx context.Context, _, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	c := sksCaller(ctx)
	if st := requireEncryption(ctx, c); st != ua.StatusOK {
		return nil, st
	}
	in, sc := unpackArguments[uamethod.PubSubKeyServiceTypeGetSecurityKeysInput](ctx, uamethod.PubSubKeyServiceTypeGetSecurityKeys, args)
	if sc != ua.StatusOK {
		return nil, sc
	}
	gid := in.SecurityGroupID
	if _, ok := h.ks.SecurityGroup(gid); !ok {
		return nil, ua.StatusBadNotFound
	}
	// "... the Call Permission set for the RolePermissions parameter for the
	// related SecurityGroupType Object" (§8.3.2): the parameter is part of the
	// configuration, which the KeyService checks, and the Object may have
	// RolePermissions as any other node. They are checked once more with the
	// keys in hand: what allows the call is there at its end. A group added after
	// Close has no Object.
	mayCall := func() (has bool, sc ua.StatusCode) {
		nid, ok := h.SecurityGroupNodeID(gid)
		if !ok {
			return false, ua.StatusOK
		}
		return true, h.srv.checkRolePermission(&session{roles: c.Roles}, nid, ua.PermissionTypeCall)
	}
	had, before := mayCall()
	r, err := h.ks.AuthorizedSecurityKeys(ctx, c, gid, in.StartingTokenID, in.RequestedKeyCount)
	if err != nil {
		return nil, pubsubsec.StatusCode(err)
	}
	has, after := mayCall()
	switch {
	case before != ua.StatusOK:
		return nil, before
	case had && !has: // it was removed meanwhile
		return nil, ua.StatusBadNotFound
	case after != ua.StatusOK:
		return nil, after
	}
	out := uamethod.PubSubKeyServiceTypeGetSecurityKeysOutput{
		SecurityPolicyURI: r.SecurityPolicyURI,
		FirstTokenID:      r.FirstTokenID,
		Keys:              r.Keys,
		TimeToNextKey:     durationMS(r.TimeToNextKey),
		KeyLifetime:       durationMS(r.KeyLifetime),
	}
	return out.Pack(), ua.StatusOK
}

func (h *SecurityKeyService) getSecurityGroup(ctx context.Context, _, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	c := sksCaller(ctx)
	if st := requireEncryption(ctx, c); st != ua.StatusOK {
		return nil, st
	}
	in, sc := unpackArguments[uamethod.PubSubKeyServiceTypeGetSecurityGroupInput](ctx, uamethod.PubSubKeyServiceTypeGetSecurityGroup, args)
	if sc != ua.StatusOK {
		return nil, sc
	}
	gid := in.SecurityGroupID
	nid, ok := h.SecurityGroupNodeID(gid)
	if !ok {
		// "The SecurityGroupId cannot be found in the Server." (§8.3.3)
		return nil, ua.StatusBadNoMatch
	}
	if err := h.ks.Authorize(ctx, c, pubsubsec.OpGetSecurityGroup, gid); err != nil {
		return nil, pubsubsec.StatusCode(err)
	}
	out := uamethod.PubSubKeyServiceTypeGetSecurityGroupOutput{SecurityGroupNodeID: nid}
	return out.Pack(), ua.StatusOK
}

const (
	// defaultKeyLifetime is the KeyLifetime of a SecurityGroup: "If 0 is
	// passed in, the SKS sets the default KeyLifetime" (Part 14 §8.5.2).
	defaultKeyLifetime = time.Hour
	// minKeyLifetime and maxKeyLifetime are the limits of a KeyLifetime: "If
	// the requested value exceeds the limits defined by the SKS, the value is
	// adjusted by the SKS" (Part 14 §8.5.2). The least one is the least time
	// between two pushes of a SecurityGroup (pubsubsec.KeyPusher).
	minKeyLifetime = 100 * time.Millisecond
	maxKeyLifetime = math.MaxInt64 / time.Millisecond * time.Millisecond
	// defaultFutureKeys is the MaxFutureKeyCount of a SecurityGroup: "If 0 is
	// passed in, the SKS sets the default MaxFutureKeyCount" (§8.5.2). With
	// the current key they are the keys of the smallest push
	// (pubsubsec.MinRequestedKeyCount).
	defaultFutureKeys = pubsubsec.MinRequestedKeyCount - 1
	// maxSecurityGroupKeys is the most past and future keys a SecurityGroup
	// has beside the current one (pubsubsec.KeyService.AddSecurityGroup).
	maxSecurityGroupKeys = 0xfffe
)

// limitLogInterval is the least time between two logs of refusals at the
// limits of the KeyService of a SecurityKeyService.
const limitLogInterval = time.Minute

// limitLog returns a function, for a Method that may add SecurityGroups,
// SecurityGroupFolders, push targets or push target folders, that logs the
// refusals at the limits of the KeyService (pubsubsec.ErrSecurityGroupLimit,
// pubsubsec.ErrPushTargetLimit, pubsubsec.WithMaxSecurityGroupFolders) since,
// at most once per limitLogInterval. The Method runs it after it released
// its locks. h may be nil.
func (h *SecurityKeyService) limitLog() func() {
	if h == nil || h.ks == nil {
		return func() {}
	}
	refusals := func() uint64 { return h.ks.LimitRefusals() + h.folderRefusals.Load() }
	before := refusals()
	return func() {
		n := refusals()
		if n == before {
			return
		}
		now, last := time.Now().UnixNano(), h.limitLogged.Load()
		if last != 0 && now-last < int64(limitLogInterval) || !h.limitLogged.CompareAndSwap(last, now) {
			return
		}
		h.srv.cfg.logger.Warn("pubsub: SKS configuration refused at the limits of the KeyService (pubsubsec.Limits)",
			"refused_total", n)
	}
}

// addSecurityGroup is AddSecurityGroup (Part 14 §8.5.2): "If a null or empty
// String is passed in, the SKS sets the default SecurityPolicyUri", that of
// PubSub-Aes256-CTR. A SecurityPolicyUri that "is not supported by the SKS" is
// Bad_InvalidArgument.
func (h *SecurityKeyService) addSecurityGroup(ctx context.Context, folder, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	defer h.limitLog()()
	var in uamethod.SecurityGroupFolderTypeAddSecurityGroupInput
	c, st := signedCall(ctx, uamethod.SecurityGroupFolderTypeAddSecurityGroup, args, &in)
	if st != ua.StatusOK {
		return nil, st
	}
	path, ok := h.folderPath(folder)
	if !ok {
		return nil, ua.StatusBadNodeIDUnknown
	}
	name, uri := in.SecurityGroupName, in.SecurityPolicyURI
	if err := h.ks.Authorize(ctx, c, pubsubsec.OpAddSecurityGroup, name); err != nil {
		return nil, pubsubsec.StatusCode(err)
	}
	if uri == "" {
		uri = pubsubsec.PolicyURIAes256CTR
	}
	var bad []string
	if name == "" || len(name) > pubsubsec.MaxSecurityGroupIDLength {
		bad = append(bad, "SecurityGroupName")
	}
	if math.IsNaN(in.KeyLifetime) {
		bad = append(bad, "KeyLifetime")
	}
	if _, err := pubsubsec.PolicyByURI(uri); err != nil {
		bad = append(bad, "SecurityPolicyUri")
	}
	if bad != nil {
		return nil, methodargs.OutOfRange(ctx, ua.StatusBadInvalidArgument, uamethod.SecurityGroupFolderTypeAddSecurityGroup, bad...)
	}
	maxFuture := revisedFutureKeys(in.MaxFutureKeyCount)
	cfg := pubsubsec.SecurityGroupConfig{
		SecurityGroupID:     name,
		SecurityPolicyURI:   uri,
		KeyLifetime:         revisedKeyLifetime(in.KeyLifetime),
		MaxFutureKeyCount:   maxFuture,
		MaxPastKeyCount:     min(in.MaxPastKeyCount, maxSecurityGroupKeys-maxFuture),
		SecurityGroupFolder: path,
	}
	if st := h.checkVersion(); st != ua.StatusOK {
		return nil, st
	}
	status := ua.StatusOK
	if err := h.ks.AddSecurityGroup(cfg); err != nil {
		st := pubsubsec.StatusCode(err)
		have, ok := h.ks.SecurityGroup(name)
		if st != ua.StatusBadNodeIDExists || !ok || !sameSecurityGroup(have, cfg) {
			return nil, st
		}
		// Part 14 §8.5.2: a SecurityGroup with these parameters exists;
		// it is returned without adding a new one.
		status = ua.StatusGoodDataIgnored
	}
	nid, ok := h.SecurityGroupNodeID(name)
	if !ok { // removed meanwhile
		return nil, ua.StatusBadInternalError
	}
	out := uamethod.SecurityGroupFolderTypeAddSecurityGroupOutput{SecurityGroupID: name, SecurityGroupNodeID: nid}
	return out.Pack(), status
}

// revisedKeyLifetime is the KeyLifetime of a SecurityGroup for which
// AddSecurityGroup asked for one of ms milliseconds.
func revisedKeyLifetime(ms float64) time.Duration {
	if ms == 0 {
		return defaultKeyLifetime
	}
	if ms < durationMS(minKeyLifetime) {
		return minKeyLifetime
	}
	if ms >= durationMS(maxKeyLifetime) {
		return maxKeyLifetime
	}
	return time.Duration(ms * float64(time.Millisecond))
}

// revisedFutureKeys is the MaxFutureKeyCount of a SecurityGroup for which
// AddSecurityGroup asked for one of n.
func revisedFutureKeys(n uint32) uint32 {
	if n == 0 {
		return defaultFutureKeys
	}
	return min(n, maxSecurityGroupKeys)
}

// sameSecurityGroup reports whether a and b have the parameters of
// AddSecurityGroup (Part 14 §8.5.2) and the same SecurityGroupFolder.
func sameSecurityGroup(a, b pubsubsec.SecurityGroupConfig) bool {
	return a.SecurityPolicyURI == b.SecurityPolicyURI && a.KeyLifetime == b.KeyLifetime &&
		a.MaxFutureKeyCount == b.MaxFutureKeyCount && a.MaxPastKeyCount == b.MaxPastKeyCount &&
		slices.Equal(a.SecurityGroupFolder, b.SecurityGroupFolder)
}

// removeSecurityGroup is RemoveSecurityGroup (Part 14 §8.5.3). The Authorizer
// decides first, for a node that is no SecurityGroup as well.
func (h *SecurityKeyService) removeSecurityGroup(ctx context.Context, _, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	var in uamethod.SecurityGroupFolderTypeRemoveSecurityGroupInput
	c, st := signedCall(ctx, uamethod.SecurityGroupFolderTypeRemoveSecurityGroup, args, &in)
	if st != ua.StatusOK {
		return nil, st
	}
	gid, ok := h.groupOf(in.SecurityGroupNodeID)
	if err := h.ks.Authorize(ctx, c, pubsubsec.OpRemoveSecurityGroup, gid); err != nil {
		return nil, pubsubsec.StatusCode(err)
	}
	if !ok {
		return nil, h.notOfType(in.SecurityGroupNodeID)
	}
	if st := h.checkVersion(); st != ua.StatusOK {
		return nil, st
	}
	return nil, pushStatus(h.ks.RemoveSecurityGroup(gid)) // Bad_NodeIdUnknown: it was removed meanwhile
}

func setSecurityKeys(ctx context.Context, rings *pubsubsec.KeyRings, o *sksOptions, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	c := sksCaller(ctx)
	if st := requireEncryption(ctx, c); st != ua.StatusOK {
		return nil, st
	}
	in, sc := unpackArguments[uamethod.PublishSubscribeTypeSetSecurityKeysInput](ctx, uamethod.PublishSubscribeTypeSetSecurityKeys, args)
	if sc != ua.StatusOK {
		return nil, sc
	}
	gid, uri, tokenID := in.SecurityGroupID, in.SecurityPolicyURI, in.CurrentTokenID
	current, future, ttnk, lifetime := in.CurrentKey, in.FutureKeys, in.TimeToNextKey, in.KeyLifetime
	ring, ok := rings.Get(gid)
	if !ok {
		return nil, ua.StatusBadNotFound
	}
	if err := pubsubsec.Authorize(ctx, o.authorizer, c, pubsubsec.OpSetSecurityKeys, gid); err != nil {
		return nil, pubsubsec.StatusCode(err)
	}
	var servers []string
	var caller string
	if o.config != nil {
		var defaults []*ua.EndpointDescription
		if o.defaults != nil {
			defaults = o.defaults()
		}
		servers = securityKeyServers(o.config(), defaults, gid)
		if caller = securityKeyServer(ctx, servers); caller == "" {
			return nil, ua.StatusBadUserAccessDenied
		}
	}
	ttnkD, ok1 := msDuration(ttnk)
	lifeD, ok2 := msDuration(lifetime)
	var bad []string
	if tokenID == 0 { // "It starts at 1"
		bad = append(bad, "CurrentTokenId")
	}
	if !ok1 {
		bad = append(bad, "TimeToNextKey")
	}
	if !ok2 {
		bad = append(bad, "KeyLifetime")
	}
	if bad != nil {
		return nil, methodargs.OutOfRange(ctx, ua.StatusBadInvalidArgument, uamethod.PublishSubscribeTypeSetSecurityKeys, bad...)
	}
	keys := append([][]byte{current}, future...)
	err := o.pushed.set(ring, servers, caller, func(f setKeys) error { return f(uri, tokenID, keys, ttnkD, lifeD) })
	if err != nil {
		return nil, pubsubsec.StatusCode(err)
	}
	return nil, ua.StatusOK
}

// setKeys is KeyRing.SetKeys or ReplaceKeys.
type setKeys func(policyURI string, firstTokenID uint32, keys [][]byte, timeToNextKey, keyLifetime time.Duration) error

// keyPushes remember which Security Key Server pushed the keys of a KeyRing last.
type keyPushes struct {
	mu   sync.Mutex
	last map[*pubsubsec.KeyRing]string
}

// set gives ring the keys that caller pushes, one of servers, those of the SKS of the
// SecurityGroup: as the continuation of the list it has, if that is of the same SKS
// ("each Server in the redundant set", Part 14 §6.2.5.4), else in its place. The token
// ids of two SKSs have nothing to do with one another, so that one known from the
// first continues nothing (§9.1.3.3 replaces a list whose CurrentTokenId is unknown).
// Without servers there is no configuration to tell.
func (p *keyPushes) set(ring *pubsubsec.KeyRing, servers []string, caller string, push func(setKeys) error) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	var f setKeys = ring.SetKeys
	if last, ok := p.last[ring]; ok && caller != "" && !slices.Contains(servers, last) {
		f = ring.ReplaceKeys
	}
	if err := push(f); err != nil {
		return err
	}
	if caller != "" {
		if p.last == nil {
			p.last = map[*pubsubsec.KeyRing]string{}
		}
		p.last[ring] = caller
	}
	return nil
}

// durationMS returns d in milliseconds, the unit of Duration.
func durationMS(d time.Duration) float64 {
	return float64(d) / float64(time.Millisecond)
}

// msDuration converts a Duration in milliseconds; it rejects negative, NaN
// and out of range values.
func msDuration(ms float64) (time.Duration, bool) {
	if math.IsNaN(ms) || ms < 0 || ms > float64(math.MaxInt64/int64(time.Millisecond)) {
		return 0, false
	}
	return time.Duration(ms * float64(time.Millisecond)), true
}

// folderPath returns the SecurityGroupFolder path of a folder node.
func (h *SecurityKeyService) folderPath(folder *ua.NodeID) ([]string, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for key, n := range h.folders {
		if n.ID().Equal(folder) {
			return splitFolderKey(key), true
		}
	}
	return nil, false
}

// splitFolderKey returns the path of a folderKey.
func splitFolderKey(key string) []string {
	if key == "" {
		return nil
	}
	parts := strings.Split(key, "/")
	for i, p := range parts {
		parts[i], _ = url.PathUnescape(p)
	}
	return parts
}

// folderLocked returns the SecurityGroupFolder node of a path, creating
// the missing folders.
func (h *SecurityKeyService) folderLocked(path []string) *Node {
	parent := h.folders[""]
	for i := range path {
		key := folderKey(path[:i+1])
		f, ok := h.folders[key]
		if !ok {
			f = h.addObject("SecurityGroupFolder/"+key, path[i], id.SecurityGroupFolderType)
			linkChild(parent, f, id.Organizes) // §8.5.1 Table 216
			h.addFolderMethods(f)
			h.folders[key] = f
		}
		parent = f
	}
	return parent
}

func (h *SecurityKeyService) addGroupNode(cfg pubsubsec.SecurityGroupConfig) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.groups[cfg.SecurityGroupID]; ok {
		return
	}
	parent := h.folderLocked(cfg.SecurityGroupFolder)
	base := "SecurityGroup/" + url.PathEscape(cfg.SecurityGroupID)
	g := h.addObject(base, cfg.SecurityGroupID, id.SecurityGroupType)

	for _, p := range []struct {
		name     string
		dataType uint32
		value    func(pubsubsec.SecurityGroupConfig) any
	}{
		{"SecurityGroupId", id.String, func(c pubsubsec.SecurityGroupConfig) any { return c.SecurityGroupID }},
		{"KeyLifetime", id.Duration, func(c pubsubsec.SecurityGroupConfig) any { return durationMS(c.KeyLifetime) }},
		{"SecurityPolicyUri", id.String, func(c pubsubsec.SecurityGroupConfig) any { return c.SecurityPolicyURI }},
		{"MaxFutureKeyCount", id.UInt32, func(c pubsubsec.SecurityGroupConfig) any { return c.MaxFutureKeyCount }},
		{"MaxPastKeyCount", id.UInt32, func(c pubsubsec.SecurityGroupConfig) any { return c.MaxPastKeyCount }},
	} {
		h.addProperty(g, base, p.name, p.dataType, func() *ua.DataValue {
			if now, ok := h.ks.SecurityGroup(cfg.SecurityGroupID); ok {
				return DataValueFromValue(p.value(now))
			}
			return DataValueFromValue(p.value(cfg)) // it is being removed
		})
	}
	for m, f := range map[uint32]MethodHandler{
		id.SecurityGroupTypeInvalidateKeys:   h.invalidateKeys,
		id.SecurityGroupTypeForceKeyRotation: h.forceKeyRotation,
	} {
		h.method(g, m, f)
		h.srv.addMethodRef(g, m)
	}
	linkChild(parent, g, id.HasComponent)
	h.groups[cfg.SecurityGroupID] = g
	h.byNode[g.ID().String()] = cfg.SecurityGroupID
	if h.push != nil { // a push target may have the group already
		h.syncPushLocked()
	}
}

// addProperty adds a read-only scalar Property to the Object n, whose
// NodeId has the identifier base.
func (h *SecurityKeyService) addProperty(n *Node, base, name string, dataType uint32, value func() *ua.DataValue) *Node {
	return h.addTo(h.ns, n, ua.NewStringNodeID(h.ns.ID(), base+"/"+name), name, dataType, -1, value)
}

// addTo adds a read-only Property with the NodeId nid in ns to the Object n.
func (h *SecurityKeyService) addTo(ns interface{ AddNode(*Node) *Node }, n *Node, nid *ua.NodeID, name string, dataType uint32, rank int32, value func() *ua.DataValue) *Node {
	pn := NewNode(nid, Attributes{
		ua.AttributeIDNodeClass:       DataValueFromValue(uint32(ua.NodeClassVariable)),
		ua.AttributeIDBrowseName:      DataValueFromValue(&ua.QualifiedName{NamespaceIndex: 0, Name: name}),
		ua.AttributeIDDisplayName:     DataValueFromValue(attrs.DisplayName(name, "")),
		ua.AttributeIDDescription:     DataValueFromValue(&ua.LocalizedText{}),
		ua.AttributeIDDataType:        DataValueFromValue(ua.NewNumericExpandedNodeID(0, dataType)),
		ua.AttributeIDValueRank:       DataValueFromValue(rank),
		ua.AttributeIDAccessLevel:     DataValueFromValue(byte(ua.AccessLevelTypeCurrentRead)),
		ua.AttributeIDUserAccessLevel: DataValueFromValue(byte(ua.AccessLevelTypeCurrentRead)),
	}, nil, value)
	ns.AddNode(pn)
	h.addTypeDefinition(pn, id.PropertyType)
	linkChild(n, pn, id.HasProperty)
	return pn
}

// addObject adds the Object of a SecurityGroup, a push target or a folder,
// without a parent. Its BrowseName is in the namespace of the service.
func (h *SecurityKeyService) addObject(identifier, name string, typeDef uint32) *Node {
	n := NewNode(ua.NewStringNodeID(h.ns.ID(), identifier), Attributes{
		ua.AttributeIDNodeClass:     DataValueFromValue(uint32(ua.NodeClassObject)),
		ua.AttributeIDBrowseName:    DataValueFromValue(&ua.QualifiedName{NamespaceIndex: h.ns.ID(), Name: name}),
		ua.AttributeIDDisplayName:   DataValueFromValue(attrs.DisplayName(name, "")),
		ua.AttributeIDDescription:   DataValueFromValue(&ua.LocalizedText{}),
		ua.AttributeIDEventNotifier: DataValueFromValue(byte(0)),
	}, nil, nil)
	h.ns.AddNode(n)
	h.addTypeDefinition(n, typeDef)
	return n
}

// removeObject removes an Object of addObject with its Properties and the
// reference of its parent.
func (h *SecurityKeyService) removeObject(n *Node) {
	for _, ref := range n.refsSnapshot() {
		if ref == nil || ref.NodeID == nil || ref.ReferenceTypeID == nil {
			continue
		}
		switch t := standardID(ref.ReferenceTypeID); {
		case ref.IsForward && t == id.HasProperty:
			_ = h.ns.DeleteNode(ref.NodeID.NodeID)
		case !ref.IsForward && (t == id.HasComponent || t == id.Organizes):
			if parent := h.srv.Node(ref.NodeID.NodeID); parent != nil {
				parent.RemoveRef(ua.NewExpandedNodeID(n.ID(), "", 0), ua.NewNumericNodeID(0, t), true)
			}
		}
	}
	_ = h.ns.DeleteNode(n.ID())
	h.srv.ChangeNotification(n.ID())
}

// modifyGroupNode brings the node of a SecurityGroup to its folder after a
// modification and notifies its Properties, whose values are those of the
// KeyService.
func (h *SecurityKeyService) modifyGroupNode(securityGroupID string) {
	for _, p := range h.moveGroupNode(securityGroupID) {
		h.srv.ChangeNotification(p)
	}
}

// moveGroupNode brings the node of a SecurityGroup to its folder and returns
// its Properties. h.mu is released with defer: the references that change
// report model changes, whose events reach application code. The node is in
// its folder also when one of them did not return: the next change completes
// the move (linkChild adds no reference twice).
func (h *SecurityKeyService) moveGroupNode(securityGroupID string) []*ua.NodeID {
	h.mu.Lock()
	defer h.mu.Unlock()
	g, ok := h.groups[securityGroupID]
	cfg, exists := h.ks.SecurityGroup(securityGroupID)
	if !ok || !exists { // removed meanwhile
		return nil
	}
	parent := h.folderLocked(cfg.SecurityGroupFolder)
	linkChild(parent, g, id.HasComponent)
	var props []*ua.NodeID
	for _, ref := range g.refsSnapshot() {
		switch t := standardID(ref.ReferenceTypeID); {
		case ref.IsForward && t == id.HasProperty:
			props = append(props, ref.NodeID.NodeID)
		case !ref.IsForward && t == id.HasComponent && !ref.NodeID.NodeID.Equal(parent.ID()):
			if old := h.srv.Node(ref.NodeID.NodeID); old != nil {
				old.RemoveRef(ua.NewExpandedNodeID(g.ID(), "", 0), ua.NewNumericNodeID(0, t), true)
			}
			g.RemoveRef(ref.NodeID, ua.NewNumericNodeID(0, t), false)
		}
	}
	return props
}

func (h *SecurityKeyService) removeGroupNode(securityGroupID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	g, ok := h.groups[securityGroupID]
	if !ok {
		return
	}
	delete(h.groups, securityGroupID)
	delete(h.byNode, g.ID().String())
	h.removeWithMethods(g, securityGroupMethods)
}

// addTypeDefinition adds the HasTypeDefinition reference of a node.
func (h *SecurityKeyService) addTypeDefinition(n *Node, typeDef uint32) {
	if t := h.srv.Node(ua.NewNumericNodeID(0, typeDef)); t != nil {
		n.AddRef(t, RefType(id.HasTypeDefinition), true)
	}
}

// linkChild adds the forward reference parent -> child and its inverse.
func linkChild(parent, child *Node, refType uint32) {
	parent.AddRef(child, RefType(refType), true)
	child.AddRef(parent, RefType(refType), false)
}
