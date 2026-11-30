// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"unicode/utf8"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/methodargs"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
)

// The push model of KeyCredentials (OPC 10000-12 §8.6).

// WithManagedKeyCredentials is [WithKeyCredentials] with the Methods of the push
// model (OPC 10000-12 §8.6): CreateCredential of the KeyCredentialConfiguration
// folder (§8.6.3), and UpdateCredential (§8.6.7) and DeleteCredential (§8.6.8) of
// each KeyCredential.
//
// They are for the SecurityAdmin role over an encrypted channel, else
// Bad_UserAccessDenied and Bad_SecurityModeInsufficient, whatever the
// AccessController. save is called with all KeyCredentials, their secrets
// included, before a change takes effect, one call at a time; it keeps them, as
// the server has them in memory only, and the application gives them to the
// option again when it restarts. For an error of save there is no change and the
// result is its StatusCode, Bad_InternalError without one; the server does not
// log it. save does not call [Server.SetKeyCredential].
//
// A KeyCredential that CreateCredential added has no CredentialId and is not used
// before UpdateCredential; one given to the option may have none either. The
// secret is plain inside the encrypted channel: GetEncryptingKey (§8.6.6), which
// is optional, is not served, and UpdateCredential with a SecurityPolicyUri is
// Bad_SecurityPolicyRejected. The CredentialId and the secret are UTF-8 without
// NUL, as the protocols need them.
//
// A connection that is open stays so after UpdateCredential and DeleteCredential,
// also when its transport reconnects; it needs the new KeyCredential when the
// PubSubConnection is opened the next time.
//
// With auditing on ([WithAuditing]) the calls, those that are refused included,
// report an AuditUpdateMethodEventType, KeyCredentialUpdatedAuditEventType
// (§8.6.9) or KeyCredentialDeletedAuditEventType (§8.6.10) event without the
// secret. They are for "Clients which are authorized to view such information":
// the option needs an AccessController that is an [EventAccessController], which
// the [RBACAccessController] is.
func WithManagedKeyCredentials(save func(ctx context.Context, creds []KeyCredential) error, creds ...KeyCredential) Option {
	return func(c *serverConfig) error {
		if save == nil {
			return errors.New("server: WithManagedKeyCredentials: no save function")
		}
		var err error
		c.keyCredentials, err = newKeyCredentials("WithManagedKeyCredentials", creds, save)
		return err
	}
}

// serveCredentials serves CreateCredential and gives the Methods and the audit
// EventTypes the permissions namespace 0 has for CreateCredential and for
// AuditUpdateMethodEventType only.
func (m *pubsubModel) serveCredentials() error {
	for _, l := range []struct {
		from uint32
		to   []uint32
	}{
		{id.KeyCredentialConfigurationCreateCredential, []uint32{id.KeyCredentialConfigurationTypeUpdateCredential, id.KeyCredentialConfigurationTypeDeleteCredential}},
		{id.AuditUpdateMethodEventType, []uint32{id.KeyCredentialAuditEventType, id.KeyCredentialUpdatedAuditEventType, id.KeyCredentialDeletedAuditEventType}},
	} {
		def, ok := DefaultNodePermissions[l.from]
		if !ok || len(def.RolePermissions) == 0 || m.s.Node(ua.NewNumericNodeID(0, l.from)) == nil {
			return fmt.Errorf("server: pubsub: no i=%d in namespace 0", l.from)
		}
		for _, nid := range l.to {
			n := m.s.ownNode(nid)
			if n == nil {
				return fmt.Errorf("server: pubsub: no i=%d in namespace 0", nid)
			}
			n.mu.Lock()
			n.rolePermissions = make([]*ua.RolePermissionType, len(def.RolePermissions))
			for i, rp := range def.RolePermissions {
				n.rolePermissions[i] = &rp
			}
			if def.AccessRestrictions != 0 {
				n.setAttr(ua.AttributeIDAccessRestrictions, DataValueFromValue(uint16(def.AccessRestrictions)))
			}
			n.setMinimum()
			n.mu.Unlock()
		}
	}
	m.registerCredentialMethod(m.credentials.ID(), id.KeyCredentialConfigurationCreateCredential,
		uamethod.KeyCredentialConfigurationFolderTypeCreateCredential, id.AuditUpdateMethodEventType, nil, m.createCredential, withoutPasswords)
	return nil
}

// serveCredential serves the Methods of the Object of a KeyCredential.
func (m *pubsubModel) serveCredential(c *psComp, kc *credential) {
	for _, x := range []struct {
		m         *uamethod.Method
		eventType uint32
		h         func(context.Context, *credential, []*ua.Variant) ua.StatusCode
		redact    func([]*ua.Variant)
	}{
		{uamethod.KeyCredentialConfigurationTypeUpdateCredential, id.KeyCredentialUpdatedAuditEventType, m.updateCredential,
			func(args []*ua.Variant) { args[1] = ua.MustVariant(nil) }}, // CredentialSecret
		{uamethod.KeyCredentialConfigurationTypeDeleteCredential, id.KeyCredentialDeletedAuditEventType, m.deleteCredential, func([]*ua.Variant) {}},
	} {
		m.s.addMethodRef(c.obj, x.m.ID)
		m.registerCredentialMethod(c.obj.ID(), x.m.ID, x.m, x.eventType, kc, func(ctx context.Context, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
			return nil, x.h(ctx, kc, args)
		}, x.redact)
		c.methods = append(c.methods, [2]*ua.NodeID{c.obj.ID(), x.m.NodeID(0)})
	}
}

// registerCredentialMethod serves the Method nid of the Object object, with the
// contract x, for the SecurityAdmin role and an encrypted channel. Each call
// reports an audit event of eventType, with the ResourceUri of kc (OPC 10000-12
// §8.5.8) if it is not nil. redact makes the valid arguments null that must not
// be in the event.
func (m *pubsubModel) registerCredentialMethod(object *ua.NodeID, nid uint32, x *uamethod.Method, eventType uint32, kc *credential,
	h func(context.Context, []*ua.Variant) ([]*ua.Variant, ua.StatusCode), redact func([]*ua.Variant)) {
	s, method := m.s, ua.NewNumericNodeID(0, nid)
	report := func(ctx context.Context, object, method *ua.NodeID, args, out []*ua.Variant, sc ua.StatusCode) {
		if !s.auditing.Load() {
			return
		}
		if validateMethodInputs(s, method, args) != nil {
			args = withoutArguments(args) // any of them may be the secret
		} else {
			args = slices.Clone(args)
			redact(args)
		}
		subject := "KeyCredentialConfiguration"
		if kc != nil {
			subject = kc.Name
		}
		ev := s.methodAuditEvent(ctx, eventType, method, object, subject, args, out, sc)
		ev.Message = ua.NewLocalizedTextWithLocale(x.Name+" of "+subject+failure(sc), "en")
		if kc != nil {
			ev.Fields["ResourceUri"] = ua.MustVariant(kc.ResourceURI)
		}
		s.emitAudit(ev)
	}
	s.RegisterSerialMethod(object, method, func(ctx context.Context, object, method *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		var out []*ua.Variant
		sc := s.credentialCaller(ctx, method)
		if sc == ua.StatusOK {
			out, sc = h(ctx, args)
		}
		report(ctx, object, method, args, out, sc)
		return out, sc
	})
	s.AuditRefusedCalls(object, method, func(ctx context.Context, object, method *ua.NodeID, args []*ua.Variant, sc ua.StatusCode) {
		report(ctx, object, method, args, nil, sc)
	})
}

// credentialCaller checks the caller: "This Method shall be called from an
// encrypted SecureChannel and from a Client that has access to the SecurityAdmin
// Role" (OPC 10000-12 §8.6.3, §8.6.7, §8.6.8), or to a Role that was given its privileges
// (configuredRole). A call without a Session, such as
// that of a PubSub Action, has neither.
func (s *Server) credentialCaller(ctx context.Context, method *ua.NodeID) ua.StatusCode {
	if sc := requireEncryption(ctx, sksCaller(ctx)); sc != ua.StatusOK {
		return sc
	}
	if mc, _ := MethodCallerFromContext(ctx); mc.SessionID == nil ||
		!callerHasRole(mc, ua.RoleSecurityAdmin) && !s.configuredRole(mc.Roles, method, ua.PermissionTypeCall) {
		return ua.StatusBadUserAccessDenied
	}
	return ua.StatusOK
}

// withoutPasswords makes the URIs of CreateCredential null that have a user, or
// are none.
func withoutPasswords(args []*ua.Variant) {
	for _, i := range []int{1, 2} {
		if s, _ := args[i].Value().(string); !credentialURI(s) {
			args[i] = ua.MustVariant(nil)
		}
	}
	if urls, _ := args[3].Value().([]string); slices.Contains((&KeyCredential{KeyCredential: pubsub.KeyCredential{EndpointURLs: urls}}).invalid(), "EndpointUrls") {
		args[3] = ua.MustVariant(nil)
	}
}

// saveCredentials calls save with the KeyCredentials change makes of them.
// k.change is held.
func (k *keyCredentials) saveCredentials(ctx context.Context, change func([]KeyCredential) []KeyCredential) ua.StatusCode {
	creds := make([]KeyCredential, len(k.creds))
	for i, c := range k.creds {
		creds[i] = c.KeyCredential
		creds[i].EndpointURLs = slices.Clone(c.EndpointURLs)
	}
	if err := k.save(ctx, change(creds)); err != nil {
		var sc ua.StatusCode
		if errors.As(err, &sc) && isBad(sc) {
			return sc
		}
		return ua.StatusBadInternalError
	}
	return ua.StatusOK
}

// createCredential is CreateCredential (OPC 10000-12 §8.6.3).
func (m *pubsubModel) createCredential(ctx context.Context, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	x := uamethod.KeyCredentialConfigurationFolderTypeCreateCredential
	in, sc := unpackArguments[uamethod.KeyCredentialConfigurationFolderTypeCreateCredentialInput](ctx, x, args)
	if sc != ua.StatusOK {
		return nil, sc
	}
	c := &credential{KeyCredential: KeyCredential{Name: in.Name, KeyCredential: pubsub.KeyCredential{
		ResourceURI: in.ResourceURI, ProfileURI: in.ProfileURI, EndpointURLs: in.EndpointURLs,
	}}}
	bad := c.invalid()
	k := m.s.cfg.keyCredentials
	k.change.Lock()
	defer k.change.Unlock()
	if bad == nil {
		bad = k.taken(&c.KeyCredential)
	}
	if bad != nil {
		return nil, methodargs.OutOfRange(ctx, ua.StatusBadInvalidArgument, x, bad...)
	}
	if sc := k.saveCredentials(ctx, func(creds []KeyCredential) []KeyCredential {
		kc := c.KeyCredential
		kc.EndpointURLs = slices.Clone(kc.EndpointURLs)
		return append(creds, kc)
	}); sc != ua.StatusOK {
		return nil, sc
	}
	k.mu.Lock()
	k.creds = append(k.creds, c)
	k.mu.Unlock()
	m.s.ps.mu.Lock()
	defer m.s.ps.mu.Unlock()
	m.addCredential(c)
	out := uamethod.KeyCredentialConfigurationFolderTypeCreateCredentialOutput{CredentialNodeID: c.comp.obj.ID()}
	return out.Pack(), ua.StatusOK
}

// updateCredential is UpdateCredential (OPC 10000-12 §8.6.7).
func (m *pubsubModel) updateCredential(ctx context.Context, c *credential, args []*ua.Variant) ua.StatusCode {
	x := uamethod.KeyCredentialConfigurationTypeUpdateCredential
	in, sc := unpackArguments[uamethod.KeyCredentialConfigurationTypeUpdateCredentialInput](ctx, x, args)
	if sc != ua.StatusOK {
		return sc
	}
	if in.SecurityPolicyURI != "" {
		return ua.StatusBadSecurityPolicyRejected
	}
	var bad []string
	for name, v := range map[string][]byte{"CredentialId": []byte(in.CredentialID), "CredentialSecret": in.CredentialSecret} {
		if len(v) == 0 || !utf8.Valid(v) || bytes.IndexByte(v, 0) >= 0 {
			bad = append(bad, name)
		}
	}
	if in.CertificateThumbprint != "" { // "Not specified if the secret is not encrypted."
		bad = append(bad, "CertificateThumbprint")
	}
	if bad != nil {
		return methodargs.OutOfRange(ctx, ua.StatusBadInvalidArgument, x, bad...)
	}
	k := m.s.cfg.keyCredentials
	k.change.Lock()
	defer k.change.Unlock()
	i := slices.Index(k.creds, c)
	if i < 0 {
		return ua.StatusBadNodeIDUnknown
	}
	if sc := k.saveCredentials(ctx, func(creds []KeyCredential) []KeyCredential {
		creds[i].CredentialID, creds[i].Secret = in.CredentialID, string(in.CredentialSecret)
		return creds
	}); sc != ua.StatusOK {
		return sc
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	c.CredentialID, c.Secret = in.CredentialID, string(in.CredentialSecret)
	return ua.StatusOK
}

// deleteCredential is DeleteCredential (OPC 10000-12 §8.6.8).
func (m *pubsubModel) deleteCredential(ctx context.Context, c *credential, _ []*ua.Variant) ua.StatusCode {
	k := m.s.cfg.keyCredentials
	k.change.Lock()
	defer k.change.Unlock()
	i := slices.Index(k.creds, c)
	if i < 0 {
		return ua.StatusBadNodeIDUnknown
	}
	if sc := k.saveCredentials(ctx, func(creds []KeyCredential) []KeyCredential { return slices.Delete(creds, i, i+1) }); sc != ua.StatusOK {
		return sc
	}
	k.mu.Lock()
	k.creds = slices.Delete(slices.Clone(k.creds), i, i+1)
	c.Secret = ""
	k.mu.Unlock()
	m.s.ps.mu.Lock()
	defer m.s.ps.mu.Unlock()
	m.drop(c.comp)
	m.s.ChangeNotification(c.comp.obj.ID())
	return ua.StatusOK
}
