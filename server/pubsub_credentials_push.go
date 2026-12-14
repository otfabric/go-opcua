// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"cmp"
	"context"
	"crypto"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/methodargs"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
	"github.com/otfabric/go-opcua/uapolicy"
)

// The push model of KeyCredentials (OPC 10000-12 §8.6).

// WithManagedKeyCredentials is [WithKeyCredentials] with the Methods of the push
// model (OPC 10000-12 §8.6): CreateCredential of the KeyCredentialConfiguration
// folder (§8.6.3), and GetEncryptingKey (§8.6.6), UpdateCredential (§8.6.7) and
// DeleteCredential (§8.6.8) of each KeyCredential.
//
// They are for the SecurityAdmin role over an encrypted channel, else
// Bad_UserAccessDenied and Bad_SecurityModeInsufficient, whatever the
// AccessController. save is called with all KeyCredentials, their secrets
// included, before a change takes effect, one call at a time, without a lock of
// the server: a Method that waits for the change before it returns Bad_Timeout
// once the context of its call ends. save keeps them, as
// the server has them in memory only, and the application gives them to the
// option again when it restarts. For an error of save there is no change and the
// result is its StatusCode, Bad_InternalError without one; the server does not
// log it. save does not call [Server.SetKeyCredential].
//
// A KeyCredential that CreateCredential added has no CredentialId and is not used
// before UpdateCredential; one given to the option may have none either. The
// CredentialId and the secret are UTF-8 without NUL, as the protocols need them.
//
// The secret of UpdateCredential is plain inside the encrypted channel, or
// encrypted with the key of GetEncryptingKey: an RsaEncryptedSecret for an
// application instance certificate of the server, or an EccEncryptedSecret for an
// ephemeral key (OPC 10000-4 §7.40.2.4, §7.40.2.5). The SecurityPolicies are those
// of [EnableSecurity]; the ECC ones need a trust list or a validator of client
// certificates, by which the signing certificate of the secret is checked. The
// server has the last ephemeral key of a KeyCredential in memory, for one
// UpdateCredential.
//
// A connection that is open stays so after UpdateCredential and DeleteCredential,
// also when its transport reconnects; it needs the new KeyCredential when the
// PubSubConnection is opened the next time.
//
// With auditing on ([WithAuditing]) the calls, those that are refused included,
// report an AuditUpdateMethodEventType, KeyCredentialUpdatedAuditEventType
// (§8.6.9) or KeyCredentialDeletedAuditEventType (§8.6.10) event without the
// secret. They are for "Clients which are authorized to view such information":
// the RolePermissions of the EventTypes keep them from others than SecurityAdmin,
// with any AccessController; one that is an [EventAccessController] may withhold
// more.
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
		{id.KeyCredentialConfigurationCreateCredential, []uint32{id.KeyCredentialConfigurationTypeGetEncryptingKey, id.KeyCredentialConfigurationTypeUpdateCredential, id.KeyCredentialConfigurationTypeDeleteCredential}},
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
			n.permissionsChanged()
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
		h         func(context.Context, *credential, []*ua.Variant) ([]*ua.Variant, ua.StatusCode)
		redact    func([]*ua.Variant)
	}{
		{uamethod.KeyCredentialConfigurationTypeGetEncryptingKey, id.AuditUpdateMethodEventType, m.getEncryptingKey, func([]*ua.Variant) {}},
		{uamethod.KeyCredentialConfigurationTypeUpdateCredential, id.KeyCredentialUpdatedAuditEventType, m.updateCredential,
			func(args []*ua.Variant) { args[1] = ua.MustVariant(nil) }}, // CredentialSecret
		{uamethod.KeyCredentialConfigurationTypeDeleteCredential, id.KeyCredentialDeletedAuditEventType, m.deleteCredential, func([]*ua.Variant) {}},
	} {
		m.s.addMethodRef(c.obj, x.m.ID)
		m.registerCredentialMethod(c.obj.ID(), x.m.ID, x.m, x.eventType, kc, func(ctx context.Context, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
			return x.h(ctx, kc, args)
		}, x.redact)
		c.methods = append(c.methods, [2]*ua.NodeID{c.obj.ID(), x.m.NodeID(0)})
	}
}

// registerCredentialMethod serves the Method nid of the Object object, with the
// contract x, for the SecurityAdmin role and an encrypted channel. Each call
// reports an audit event of eventType, with the ResourceUri of kc if it is a
// KeyCredentialAuditEventType (OPC 10000-12 §8.5.8). redact makes the valid arguments null that must not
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
		if kc != nil && eventType != id.AuditUpdateMethodEventType {
			ev.Fields["ResourceUri"] = ua.MustVariant(kc.ResourceURI)
		}
		s.emitAudit(ev)
	}
	s.registerModuleMethod(object, method, func(ctx context.Context, object, method *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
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
// Role" (OPC 10000-12 §8.6.3, §8.6.6 to §8.6.8), or to a Role that was given its
// privileges (configuredRole). A call without a Session, such as
// that of a PubSub Action, has neither.
func (s *Server) credentialCaller(ctx context.Context, method *ua.NodeID) ua.StatusCode {
	if sc := requireEncryption(ctx, sksCaller(ctx)); sc != ua.StatusOK {
		return sc
	}
	if mc, _ := callerOf(ctx); mc.SessionID == nil ||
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
// k.change is reserved.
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
	if k.change.begin(ctx) != nil {
		return nil, ua.StatusBadTimeout
	}
	defer k.change.end()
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

// validSecret reports whether a CredentialId or a secret can be used.
func validSecret(v []byte) bool {
	return len(v) > 0 && utf8.Valid(v) && bytes.IndexByte(v, 0) < 0
}

// credentialPolicies are the SecurityPolicies of encrypted secrets, the strongest
// first: those of the endpoints. "Receivers shall validate the
// SigningCertificate" of an EccEncryptedSecret (OPC 10000-6 §6.8.3): not without
// a validator.
func (s *serverConfig) credentialPolicies() []string {
	var out []string
	for _, sec := range s.enabledSec {
		p := sec.secPolicy
		if p == ua.SecurityPolicyURINone || slices.Contains(out, p) || uapolicy.IsECC(p) && s.clientCertificateValidator == nil {
			continue
		}
		if _, _, ok := s.identityFor(p); ok {
			out = append(out, p)
		}
	}
	slices.SortStableFunc(out, func(a, b string) int {
		const mode = ua.MessageSecurityModeSignAndEncrypt
		return cmp.Compare(uapolicy.SecurityLevel(b, mode), uapolicy.SecurityLevel(a, mode))
	})
	return out
}

// getEncryptingKey is GetEncryptingKey (OPC 10000-12 §8.6.6). The PublicKey is
// that of StartRequest (§8.5.5): the DER encoded certificate for an RSA policy, an
// ephemeral key for an ECC policy. Without a suitable RequestedSecurityPolicyUri
// it is that of the channel, else the strongest one.
//
// The CredentialId is not compared with that of the KeyCredential: the
// KeyCredentialService that has the public key gives a new one (§8.5.6), and the
// server tells nobody the one it has.
func (m *pubsubModel) getEncryptingKey(ctx context.Context, c *credential, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	x := uamethod.KeyCredentialConfigurationTypeGetEncryptingKey
	in, sc := unpackArguments[uamethod.KeyCredentialConfigurationTypeGetEncryptingKeyInput](ctx, x, args)
	if sc != ua.StatusOK {
		return nil, sc
	}
	if in.CredentialID != "" && !validSecret([]byte(in.CredentialID)) {
		return nil, methodargs.OutOfRange(ctx, ua.StatusBadInvalidArgument, x, "CredentialId")
	}
	policies := m.s.cfg.credentialPolicies()
	if len(policies) == 0 {
		return nil, ua.StatusBadSecurityPolicyRejected
	}
	policy := policies[0]
	caller, _ := callerOf(ctx)
	for _, p := range []string{caller.SecurityPolicyURI, in.RequestedSecurityPolicyURI} {
		if slices.Contains(policies, p) {
			policy = p
		}
	}
	k := m.s.cfg.keyCredentials
	if k.change.begin(ctx) != nil {
		return nil, ua.StatusBadTimeout
	}
	defer k.change.end()
	if !slices.Contains(k.creds, c) {
		return nil, ua.StatusBadNodeIDUnknown
	}
	out := uamethod.KeyCredentialConfigurationTypeGetEncryptingKeyOutput{RevisedSecurityPolicyURI: policy}
	if uapolicy.IsECC(policy) {
		out.PublicKey, sc = c.newKey(policy)
	} else {
		out.PublicKey, _, _ = m.s.cfg.identityFor(policy)
	}
	return out.Pack(), sc
}

// newKey makes the ephemeral key of a KeyCredential, in place of the one it had,
// and returns its public key. k.change is reserved.
func (c *credential) newKey(policy string) ([]byte, ua.StatusCode) {
	key, err := uapolicy.NewEphemeralKey(policy)
	if err != nil {
		return nil, ua.StatusBadInternalError
	}
	c.key = key
	return key.PublicKey(), ua.StatusOK
}

// decryptSecret returns the secret of UpdateCredential (OPC 10000-12 §8.6.7,
// whose format is described in §8.5.6) and the argument that is not valid. Its
// nonce is made by the sender and "not checked by the receiver" (OPC 10000-4
// §7.40.2.4, §7.40.2.5). An ephemeral key is spent by the attempt. k.change is
// reserved.
func (m *pubsubModel) decryptSecret(c *credential, in *uamethod.KeyCredentialConfigurationTypeUpdateCredentialInput) ([]byte, ua.StatusCode, string) {
	cfg, policy := m.s.cfg, in.SecurityPolicyURI
	if !slices.Contains(cfg.credentialPolicies(), policy) {
		return nil, ua.StatusBadSecurityPolicyRejected, ""
	}
	var secret *uapolicy.Secret
	var err error
	if uapolicy.IsECC(policy) {
		if in.CertificateThumbprint != "" { // "this field is not specified"
			return nil, ua.StatusBadInvalidArgument, "CertificateThumbprint"
		}
		key := c.key
		c.key = nil
		if key == nil || key.PolicyURI() != policy {
			return nil, ua.StatusBadInvalidArgument, "CredentialSecret"
		}
		untrusted := false
		secret, err = key.DecryptSecret(in.CredentialSecret, func(cert []byte) (crypto.PublicKey, error) {
			pub, err := uapolicy.CertificatePublicKey(cert)
			if err == nil {
				err = cfg.checkClientCertificate(cert).err
			}
			untrusted = err != nil
			return pub, err
		})
		if untrusted {
			return nil, ua.StatusBadCertificateInvalid, ""
		}
	} else {
		certs := cfg.identityCerts()
		i := slices.IndexFunc(certs, func(x applicationIdentity) bool {
			return strings.EqualFold(thumbprint(x.certificate), in.CertificateThumbprint)
		})
		if i < 0 {
			return nil, ua.StatusBadCertificateInvalid, ""
		}
		secret, err = uapolicy.DecryptRSASecret(policy, certs[i].key, certs[i].certificate, in.CredentialSecret)
	}
	if err != nil {
		return nil, ua.StatusBadInvalidArgument, "CredentialSecret"
	}
	return secret.Secret, ua.StatusOK, ""
}

// updateCredential is UpdateCredential (OPC 10000-12 §8.6.7).
func (m *pubsubModel) updateCredential(ctx context.Context, c *credential, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	x := uamethod.KeyCredentialConfigurationTypeUpdateCredential
	in, sc := unpackArguments[uamethod.KeyCredentialConfigurationTypeUpdateCredentialInput](ctx, x, args)
	if sc != ua.StatusOK {
		return nil, sc
	}
	k := m.s.cfg.keyCredentials
	if k.change.begin(ctx) != nil {
		return nil, ua.StatusBadTimeout
	}
	defer k.change.end()
	i := slices.Index(k.creds, c)
	if i < 0 {
		return nil, ua.StatusBadNodeIDUnknown
	}
	var bad []string
	secret := in.CredentialSecret
	switch {
	case in.SecurityPolicyURI != "":
		var arg string
		if secret, sc, arg = m.decryptSecret(c, in); arg != "" {
			bad = append(bad, arg)
		} else if sc != ua.StatusOK {
			return nil, sc
		}
	case in.CertificateThumbprint != "": // "Not specified if the secret is not encrypted."
		bad = append(bad, "CertificateThumbprint")
	}
	if !validSecret([]byte(in.CredentialID)) {
		bad = append(bad, "CredentialId")
	}
	if sc == ua.StatusOK && !validSecret(secret) {
		bad = append(bad, "CredentialSecret")
	}
	if bad != nil {
		return nil, methodargs.OutOfRange(ctx, ua.StatusBadInvalidArgument, x, bad...)
	}
	if sc := k.saveCredentials(ctx, func(creds []KeyCredential) []KeyCredential {
		creds[i].CredentialID, creds[i].Secret = in.CredentialID, string(secret)
		return creds
	}); sc != ua.StatusOK {
		return nil, sc
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	c.CredentialID, c.Secret = in.CredentialID, string(secret)
	return nil, ua.StatusOK
}

// deleteCredential is DeleteCredential (OPC 10000-12 §8.6.8).
func (m *pubsubModel) deleteCredential(ctx context.Context, c *credential, _ []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	k := m.s.cfg.keyCredentials
	if k.change.begin(ctx) != nil {
		return nil, ua.StatusBadTimeout
	}
	defer k.change.end()
	i := slices.Index(k.creds, c)
	if i < 0 {
		return nil, ua.StatusBadNodeIDUnknown
	}
	if sc := k.saveCredentials(ctx, func(creds []KeyCredential) []KeyCredential { return slices.Delete(creds, i, i+1) }); sc != ua.StatusOK {
		return nil, sc
	}
	k.mu.Lock()
	k.creds = slices.Delete(slices.Clone(k.creds), i, i+1)
	c.Secret, c.key = "", nil
	k.mu.Unlock()
	m.s.ps.mu.Lock()
	defer m.s.ps.mu.Unlock()
	m.drop(c.comp)
	m.s.ChangeNotification(c.comp.obj.ID())
	return nil, ua.StatusOK
}
