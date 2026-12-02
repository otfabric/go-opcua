// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/amqp"
	"github.com/otfabric/go-opcua/internal/methodargs"
	"github.com/otfabric/go-opcua/internal/mqtt"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
)

var (
	credentialFolder = n0(id.KeyCredentialConfiguration)
	createCredential = n0(id.KeyCredentialConfigurationCreateCredential)
	getEncryptingKey = n0(id.KeyCredentialConfigurationTypeGetEncryptingKey)
	updateCredential = n0(id.KeyCredentialConfigurationTypeUpdateCredential)
	deleteCredential = n0(id.KeyCredentialConfigurationTypeDeleteCredential)
)

// credentialServer is a server with managed KeyCredentials.
func credentialServer(t *testing.T, save func(context.Context, []KeyCredential) error, creds ...KeyCredential) *Server {
	t.Helper()
	s, err := New(EndPoint("localhost", 0), InsecureNoSecurity(), WithPubSub(nil),
		WithAccessController(NewRBACAccessController(nil)), WithManagedKeyCredentials(save, creds...))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = s.Close() })
	require.NoError(t, s.BuildPubSubModel())
	return s
}

// credentialCall runs the handler of a Method and returns its result and the
// arguments it refused.
func credentialCall(t *testing.T, ctx context.Context, s *Server, obj, method *ua.NodeID, args ...any) ([]*ua.Variant, ua.StatusCode, []int) {
	t.Helper()
	s.mu.Lock()
	h := s.methods[methodKey(obj, method)]
	s.mu.Unlock()
	require.NotNil(t, h)
	vs := make([]*ua.Variant, len(args))
	for i, a := range args {
		vs[i] = ua.MustVariant(a)
	}
	res := &methodargs.Results{N: len(args)}
	out, sc := h(methodargs.With(ctx, res), obj, method, vs)
	var bad []int
	for i, c := range res.Codes {
		if c == ua.StatusBadOutOfRange {
			bad = append(bad, i)
		}
	}
	return out, sc, bad
}

// TestManagedCredentials_Arguments: the results of CreateCredential,
// UpdateCredential and DeleteCredential (OPC 10000-12 §8.6.3, §8.6.7, §8.6.8),
// whose changes are saved before they are made.
func TestManagedCredentials_Arguments(t *testing.T) {
	t.Parallel()
	var saved []KeyCredential
	var saveErr error
	s := credentialServer(t, func(_ context.Context, creds []KeyCredential) error {
		saved = creds
		for i := range creds {
			creds[i].EndpointURLs[0] = strings.Clone(creds[i].EndpointURLs[0])
		}
		return saveErr
	})
	ctx, _ := adminCtx(s)
	urls := []string{"mqtts://broker"}
	create := func(name string, resource, profile string, urls []string) ([]*ua.Variant, ua.StatusCode, []int) {
		return credentialCall(t, ctx, s, credentialFolder, createCredential, name, resource, profile, urls)
	}
	for _, x := range []struct {
		name, resource, profile string
		urls                    []string
		bad                     []int
	}{
		{"", "urn:r", "urn:p", urls, []int{0}},
		{"\xff", "urn:r", "urn:p", urls, []int{0}},
		{strings.Repeat("x", 513), "urn:r", "urn:p", urls, []int{0}},
		{"c", "r", "", nil, []int{1, 2, 3}},
		{"c", "mqtts://u:s3cret@broker", "urn:p", urls, []int{1}},
		{"c", "urn:r", "urn:p", []string{"mqtts://broker", "mqtts://u@broker"}, []int{3}},
	} {
		_, sc, bad := create(x.name, x.resource, x.profile, x.urls)
		require.Equal(t, ua.StatusBadInvalidArgument, sc)
		require.Equal(t, x.bad, bad, "%+v", x)
	}
	_, sc, _ := credentialCall(t, ctx, s, credentialFolder, createCredential, "c", "urn:r", "urn:p", int32(1))
	require.Equal(t, ua.StatusBadInvalidArgument, sc)
	require.Nil(t, saved)

	// Refused by save.
	for err, want := range map[error]ua.StatusCode{
		errors.New("s3cret"): ua.StatusBadInternalError,
		fmt.Errorf("disk: %w", ua.StatusBadResourceUnavailable): ua.StatusBadResourceUnavailable,
		ua.StatusOK: ua.StatusBadInternalError,
	} {
		saveErr = err
		_, sc, _ = create("c", "urn:r", "urn:p", urls)
		require.Equal(t, want, sc)
		require.Empty(t, s.KeyCredentials("urn:r"))
	}
	saveErr = nil
	out, sc, _ := create("c", "urn:r", "urn:p", urls)
	require.Equal(t, ua.StatusOK, sc)
	obj := out[0].Value().(*ua.NodeID)
	require.Equal(t, "c", s.Node(obj).BrowseName().Name)
	require.Equal(t, []KeyCredential{{Name: "c", KeyCredential: pubsub.KeyCredential{ResourceURI: "urn:r", ProfileURI: "urn:p", EndpointURLs: urls}}}, saved)
	saved[0].EndpointURLs[0] = "mqtts://other" // it has its own
	require.Equal(t, urls, s.KeyCredentials("urn:r")[0].EndpointURLs)
	_, sc, bad := create("c", "urn:other", "urn:p", urls)
	require.Equal(t, ua.StatusBadInvalidArgument, sc)
	require.Equal(t, []int{0}, bad)
	_, sc, bad = create("d", "urn:r", "urn:p", urls)
	require.Equal(t, ua.StatusBadInvalidArgument, sc)
	require.Equal(t, []int{1, 2}, bad)

	update := func(args ...any) (ua.StatusCode, []int) {
		_, sc, bad := credentialCall(t, ctx, s, obj, updateCredential, args...)
		return sc, bad
	}
	// No endpoint has a SecurityPolicy.
	sc, _ = update("u", []byte("s"), "", ua.SecurityPolicyURIBasic256Sha256)
	require.Equal(t, ua.StatusBadSecurityPolicyRejected, sc)
	_, sc, _ = credentialCall(t, ctx, s, obj, getEncryptingKey, "", "")
	require.Equal(t, ua.StatusBadSecurityPolicyRejected, sc)
	sc, _ = update("u", "s", "", "")
	require.Equal(t, ua.StatusBadInvalidArgument, sc)
	for _, x := range []struct {
		id     string
		secret []byte
		thumb  string
		bad    []int
	}{
		{"", nil, "", []int{0, 1}},
		{"u\x00", []byte("\xff"), "AB", []int{0, 1, 2}},
		{"u", []byte("s\x00"), "", []int{1}},
	} {
		sc, bad := update(x.id, x.secret, x.thumb, "")
		require.Equal(t, ua.StatusBadInvalidArgument, sc)
		require.Equal(t, x.bad, bad, "%+v", x)
	}
	saveErr = errors.New("s3cret")
	sc, _ = update("u", []byte("s"), "", "")
	require.Equal(t, ua.StatusBadInternalError, sc)
	require.Empty(t, s.KeyCredentials("urn:r")[0].CredentialID)
	_, sc, _ = credentialCall(t, ctx, s, obj, deleteCredential)
	require.Equal(t, ua.StatusBadInternalError, sc)
	require.Len(t, s.KeyCredentials("urn:r"), 1)
	saveErr = nil
	sc, _ = update("u", []byte("s"), "", "")
	require.Equal(t, ua.StatusOK, sc)
	require.Equal(t, "s", saved[0].Secret)
	got := s.KeyCredentials("urn:r")[0]
	require.Equal(t, "u", got.CredentialID)
	require.Equal(t, "s", got.Secret)

	// Two calls at once: the second one finds no KeyCredential.
	s.mu.Lock()
	upd, del := s.methods[methodKey(obj, updateCredential)], s.methods[methodKey(obj, deleteCredential)]
	s.mu.Unlock()
	_, sc, _ = credentialCall(t, ctx, s, obj, deleteCredential)
	require.Equal(t, ua.StatusOK, sc)
	require.Empty(t, saved)
	require.Empty(t, s.KeyCredentials("urn:r"))
	require.Nil(t, s.Node(obj))
	require.False(t, hasForwardRef(s.Node(credentialFolder), obj, id.HasComponent))
	_, sc = upd(ctx, obj, updateCredential, []*ua.Variant{ua.MustVariant("u"), ua.MustVariant([]byte("s")), ua.MustVariant(""), ua.MustVariant("")})
	require.Equal(t, ua.StatusBadNodeIDUnknown, sc)
	_, sc = del(ctx, obj, deleteCredential, nil)
	require.Equal(t, ua.StatusBadNodeIDUnknown, sc)
	require.NotContains(t, slices.Collect(maps.Keys(s.methods)), methodKey(obj, updateCredential))
}

// TestManagedCredentials_Encrypted: GetEncryptingKey (OPC 10000-12 §8.6.6) and the
// encrypted secrets of UpdateCredential (§8.6.7, §8.5.6).
func TestManagedCredentials_Encrypted(t *testing.T) {
	t.Parallel()
	const (
		rsaPolicy, aes = ua.SecurityPolicyURIBasic256Sha256, ua.SecurityPolicyURIAes256Sha256RsaPss
		p256, p384     = ua.SecurityPolicyURIECCNistP256, ua.SecurityPolicyURIECCNistP384
	)
	p, err := testpki.Get()
	require.NoError(t, err)
	client, stranger := p.ECC.Client[testpki.CurveP256], p.ECC.Stranger
	var saveErr error
	opts := []Option{EndPoint("localhost", 0), Certificate(p.ServerCert), PrivateKey(p.ServerKey),
		ApplicationIdentity(p.ECC.Server[testpki.CurveP256].Cert, p.ECC.Server[testpki.CurveP256].Key),
		EnableSecurity(rsaPolicy, ua.MessageSecurityModeSign), EnableSecurity(rsaPolicy, ua.MessageSecurityModeSignAndEncrypt),
		EnableSecurity(aes, ua.MessageSecurityModeSignAndEncrypt), EnableSecurity(p256, ua.MessageSecurityModeSignAndEncrypt),
		EnableSecurity(p384, ua.MessageSecurityModeSignAndEncrypt),
		WithPubSub(nil), WithAccessController(NewRBACAccessController(nil)),
		WithManagedKeyCredentials(func(context.Context, []KeyCredential) error { return saveErr },
			KeyCredential{Name: "c", KeyCredential: pubsub.KeyCredential{ResourceURI: "urn:r", ProfileURI: "urn:p", EndpointURLs: []string{"mqtts://b"}}})}
	newServer := func(more ...Option) (*Server, *credential, context.Context) {
		s, err := New(append(slices.Clone(opts), more...)...)
		require.NoError(t, err)
		cleanup.Register(t, func() { _ = s.Close() })
		require.NoError(t, s.BuildPubSubModel())
		ctx, _ := adminCtx(s)
		return s, s.cfg.keyCredentials.creds[0], ctx
	}
	s, c, ctx := newServer(WithClientTrustList(&ua.TrustListDataType{TrustedCertificates: [][]byte{client.Cert}}))
	obj := c.comp.obj.ID()
	key := func(requested string) (string, []byte) {
		t.Helper()
		out, sc, _ := credentialCall(t, ctx, s, obj, getEncryptingKey, "", requested)
		require.Equal(t, ua.StatusOK, sc)
		return out[1].Value().(string), out[0].Value().([]byte)
	}
	// nistP384 has no certificate; the strongest one is the default, the one of
	// the channel comes before it, and that of the caller before both.
	policy, _ := key("")
	require.Equal(t, p256, policy)
	mc, _ := callerOf(ctx) // the MethodCaller of the session, changed here
	mc.SecurityPolicyURI = rsaPolicy
	for _, requested := range []string{"", p384, ua.SecurityPolicyURINone, "x"} {
		policy, pub := key(requested)
		require.Equal(t, rsaPolicy, policy)
		require.Equal(t, p.ServerCert, pub)
	}
	policy, _ = key(aes)
	require.Equal(t, aes, policy)
	_, sc, bad := credentialCall(t, ctx, s, obj, getEncryptingKey, "\xff", "")
	require.Equal(t, ua.StatusBadInvalidArgument, sc)
	require.Equal(t, []int{0}, bad)
	_, sc, _ = credentialCall(t, ctx, s, obj, getEncryptingKey, int32(1), "")
	require.Equal(t, ua.StatusBadInvalidArgument, sc)

	nonce := bytes.Repeat([]byte{1}, 32)
	update := func(secret []byte, thumb, policy string) (ua.StatusCode, []int) {
		_, sc, bad := credentialCall(t, ctx, s, obj, updateCredential, "u", secret, thumb, policy)
		return sc, bad
	}
	refused := func(want ua.StatusCode, args []int, secret []byte, thumb, policy string) {
		t.Helper()
		sc, bad := update(secret, thumb, policy)
		require.Equal(t, want, sc)
		require.Equal(t, args, bad)
		require.NotEqual(t, "no", s.KeyCredentials("urn:r")[0].Secret)
	}
	rsaSecret := func(policy, secret string) []byte {
		data, err := uapolicy.EncryptRSASecret(policy, p.ServerCert, nonce, []byte(secret), time.Now())
		require.NoError(t, err)
		return data
	}
	thumb := strings.ToUpper(thumbprint(p.ServerCert))
	sc, _ = update(rsaSecret(aes, "s1"), thumb, aes)
	require.Equal(t, ua.StatusOK, sc)
	require.Equal(t, "s1", s.KeyCredentials("urn:r")[0].Secret)
	for _, th := range []string{"", thumbprint(p.ClientCert)} {
		refused(ua.StatusBadCertificateInvalid, nil, rsaSecret(aes, "no"), th, aes)
	}
	refused(ua.StatusBadInvalidArgument, []int{1}, rsaSecret(aes, "no"), thumb, rsaPolicy)
	refused(ua.StatusBadInvalidArgument, []int{1}, rsaSecret(aes, "no"), thumbprint(p.ECC.Server[testpki.CurveP256].Cert), aes)
	refused(ua.StatusBadInvalidArgument, []int{1}, []byte("no"), thumb, aes)
	refused(ua.StatusBadInvalidArgument, []int{1}, rsaSecret(aes, "no\x00"), thumb, aes)
	for _, pol := range []string{p384, ua.SecurityPolicyURINone, ua.SecurityPolicyURIBasic256, "x"} {
		refused(ua.StatusBadSecurityPolicyRejected, nil, []byte("no"), thumb, pol)
	}

	eccSecret := func(by *testpki.Identity, pub []byte, secret string) []byte {
		data, err := uapolicy.EncryptSecret(p256, by.Key, by.Cert, pub, nonce, []byte(secret), time.Now())
		require.NoError(t, err)
		return data
	}
	_, old := key(p256)
	_, pub := key(p256)
	data := eccSecret(client, pub, "s2")
	refused(ua.StatusBadInvalidArgument, []int{2}, data, thumb, p256)
	sc, _ = update(data, "", p256)
	require.Equal(t, ua.StatusOK, sc)
	require.Equal(t, "s2", s.KeyCredentials("urn:r")[0].Secret)
	refused(ua.StatusBadInvalidArgument, []int{1}, data, "", p256) // one secret for a key
	key(p256)
	refused(ua.StatusBadInvalidArgument, []int{1}, eccSecret(client, old, "no"), "", p256)
	_, pub = key(p256)
	refused(ua.StatusBadCertificateInvalid, nil, eccSecret(stranger, pub, "no"), "", p256)
	_, pub = key(p256)
	noCert := *client
	noCert.Cert = nil
	refused(ua.StatusBadCertificateInvalid, nil, eccSecret(&noCert, pub, "no"), "", p256)
	c.key, err = uapolicy.NewEphemeralKey(p384) // of another policy
	require.NoError(t, err)
	refused(ua.StatusBadInvalidArgument, []int{1}, data, "", p256)
	_, sc = c.newKey(rsaPolicy)
	require.Equal(t, ua.StatusBadInternalError, sc)

	s.mu.Lock()
	get := s.methods[methodKey(obj, getEncryptingKey)]
	s.mu.Unlock()
	key(p256)
	_, sc, _ = credentialCall(t, ctx, s, obj, deleteCredential)
	require.Equal(t, ua.StatusOK, sc)
	require.Nil(t, c.key)
	_, sc = get(ctx, obj, getEncryptingKey, []*ua.Variant{ua.MustVariant(""), ua.MustVariant("")})
	require.Equal(t, ua.StatusBadNodeIDUnknown, sc)

	// Nobody to validate the signing certificate of an ECC secret: a server
	// that accepts every client certificate without validating it.
	s, c, ctx = newServer(WithInsecureAcceptUntrustedClientCertificates())
	obj = c.comp.obj.ID()
	policy, _ = key(p256)
	require.Equal(t, aes, policy)
	refused(ua.StatusBadSecurityPolicyRejected, nil, data, "", p256)
	saveErr = errors.New("disk")
	refused(ua.StatusBadInternalError, nil, rsaSecret(aes, "no"), thumb, aes)
}

// TestManagedCredentials_Caller: the handlers refuse who is not SecurityAdmin, a
// channel that is not encrypted and a call without a Session, whatever the
// AccessController.
func TestManagedCredentials_Caller(t *testing.T) {
	t.Parallel()
	s := credentialServer(t, func(context.Context, []KeyCredential) error { return errors.New("not called") },
		KeyCredential{Name: "c", KeyCredential: pubsub.KeyCredential{ResourceURI: "urn:r", ProfileURI: "urn:p", EndpointURLs: []string{"mqtts://b"}, CredentialID: "u", Secret: "s3cret"}})
	obj := s.cfg.keyCredentials.creds[0].comp.obj.ID()
	admin := ua.RoleSecurityAdmin.NodeID()
	sign, _ := pushCallerCtx(s, ua.MessageSecurityModeSign, admin)
	user, _ := pushCallerCtx(s, ua.MessageSecurityModeSignAndEncrypt, ua.RoleConfigureAdmin.NodeID(), ua.RoleAuthenticatedUser.NodeID())
	none := context.WithValue(context.Background(), methodCallerKey{}, &MethodCaller{SecurityMode: ua.MessageSecurityModeSignAndEncrypt, Roles: []*ua.NodeID{admin}})
	for ctx, want := range map[context.Context]ua.StatusCode{
		context.Background(): ua.StatusBadSecurityModeInsufficient,
		sign:                 ua.StatusBadSecurityModeInsufficient,
		user:                 ua.StatusBadUserAccessDenied,
		none:                 ua.StatusBadUserAccessDenied,
	} {
		_, sc, _ := credentialCall(t, ctx, s, credentialFolder, createCredential, "d", "urn:d", "urn:p", []string{"mqtts://b"})
		require.Equal(t, want, sc)
		_, sc, _ = credentialCall(t, ctx, s, obj, updateCredential, "u", []byte("s"), "", "")
		require.Equal(t, want, sc)
		_, sc, _ = credentialCall(t, ctx, s, obj, deleteCredential)
		require.Equal(t, want, sc)
		_, sc, _ = credentialCall(t, ctx, s, obj, getEncryptingKey, "u", "")
		require.Equal(t, want, sc)
	}
	require.Equal(t, "s3cret", s.KeyCredentials("urn:r")[0].Secret)

	// The Methods of the target of a PublishedActionMethod have no caller.
	_, sc := s.callActionMethod(context.Background(), obj, deleteCredential, nil)
	require.Equal(t, ua.StatusBadSecurityModeInsufficient, sc)
}

// TestManagedCredentials_Audit: the events of OPC 10000-12 §8.6.9 and §8.6.10 and
// the AuditUpdateMethodEventType of CreateCredential, also those of refused
// calls. None has a secret.
func TestManagedCredentials_Audit(t *testing.T) {
	t.Parallel()
	s := credentialServer(t, func(context.Context, []KeyCredential) error { return nil })
	_, audits := auditHistory(t, s)
	ctx, _ := adminCtx(s)
	urls := []string{"mqtts://broker"}
	out, sc, _ := credentialCall(t, ctx, s, credentialFolder, createCredential, "c", "urn:r", "urn:p", urls)
	require.Equal(t, ua.StatusOK, sc)
	obj := out[0].Value().(*ua.NodeID)
	evs := audits(id.AuditUpdateMethodEventType)
	require.Len(t, evs, 1)
	require.Equal(t, "CreateCredential of KeyCredentialConfiguration", auditMessage(evs[0]))
	require.Equal(t, urls, fieldOf(evs[0], "InputArguments").([]*ua.Variant)[3].Value())
	require.Equal(t, obj, fieldOf(evs[0], "OutputArguments").([]*ua.Variant)[0].Value())
	_, sc, _ = credentialCall(t, ctx, s, credentialFolder, createCredential, "d", "mqtts://u:s3cret@b", "://s3cret", []string{"mqtts://u:s3cret@b"})
	require.Equal(t, ua.StatusBadInvalidArgument, sc)
	in := fieldOf(audits(id.AuditUpdateMethodEventType)[0], "InputArguments").([]*ua.Variant)
	require.Equal(t, "d", in[0].Value())
	for _, v := range in[1:] {
		require.Nil(t, v.Value())
	}

	args := []any{"plant", []byte("s3cret"), "", ""}
	_, sc, _ = credentialCall(t, ctx, s, obj, updateCredential, args...)
	require.Equal(t, ua.StatusOK, sc)
	evs = audits(id.KeyCredentialUpdatedAuditEventType)
	require.Len(t, evs, 1)
	require.Equal(t, "urn:r", fieldOf(evs[0], "ResourceUri"))
	require.Equal(t, true, fieldOf(evs[0], "Status"))
	in = fieldOf(evs[0], "InputArguments").([]*ua.Variant)
	require.Equal(t, "plant", in[0].Value())
	require.Nil(t, in[1].Value())
	// Refused by the handler, and before it: the secret is anywhere.
	_, sc, _ = credentialCall(t, context.Background(), s, obj, updateCredential, args...)
	require.Equal(t, ua.StatusBadSecurityModeInsufficient, sc)
	require.Nil(t, requireRefusedCredential(t, audits(id.KeyCredentialUpdatedAuditEventType))[1].Value())
	require.Equal(t, ua.StatusBadSecurityModeInsufficient, serviceCall(t, s, obj, updateCredential, args...).StatusCode)
	require.Nil(t, requireRefusedCredential(t, audits(id.KeyCredentialUpdatedAuditEventType))[1].Value())
	for _, args := range [][]any{{"s3cret"}, {[]byte("s3cret"), "s3cret", "", ""}, {"u", []byte("s"), "", "", "s3cret"}} {
		serviceCall(t, s, obj, updateCredential, args...)
		for _, v := range requireRefusedCredential(t, audits(id.KeyCredentialUpdatedAuditEventType)) {
			require.Nil(t, v.Value())
		}
	}

	_, sc, _ = credentialCall(t, ctx, s, obj, getEncryptingKey, "plant", "")
	require.Equal(t, ua.StatusBadSecurityPolicyRejected, sc)
	evs = audits(id.AuditUpdateMethodEventType)
	require.Equal(t, "GetEncryptingKey of c", strings.SplitN(auditMessage(evs[0]), ":", 2)[0][:21])
	require.Nil(t, fieldOf(evs[0], "ResourceUri"))

	_, sc, _ = credentialCall(t, ctx, s, obj, deleteCredential)
	require.Equal(t, ua.StatusOK, sc)
	evs = audits(id.KeyCredentialDeletedAuditEventType)
	require.Len(t, evs, 1)
	require.Equal(t, "urn:r", fieldOf(evs[0], "ResourceUri"))
	require.Equal(t, "DeleteCredential of c", auditMessage(evs[0]))

	s.SetAuditing(false)
	_, sc, _ = credentialCall(t, ctx, s, credentialFolder, createCredential, "e", "urn:e", "urn:p", urls)
	require.Equal(t, ua.StatusOK, sc)
	require.Empty(t, audits(id.AuditUpdateMethodEventType))
}

func requireRefusedCredential(t *testing.T, evs []*HistoricalEvent) []*ua.Variant {
	t.Helper()
	require.Len(t, evs, 1)
	require.Equal(t, false, fieldOf(evs[0], "Status"))
	require.Equal(t, "urn:r", fieldOf(evs[0], "ResourceUri"))
	return fieldOf(evs[0], "InputArguments").([]*ua.Variant)
}

// TestManagedCredentials_Namespace0: without the nodes of the push model in
// namespace 0 there is no server.
func TestManagedCredentials_Namespace0(t *testing.T) {
	t.Parallel()
	for _, nid := range []uint32{id.KeyCredentialConfiguration, id.KeyCredentialConfigurationCreateCredential, id.KeyCredentialConfigurationTypeUpdateCredential, id.KeyCredentialDeletedAuditEventType} {
		s, err := New(EndPoint("localhost", 0), InsecureNoSecurity(), WithPubSub(nil), WithAccessController(NewRBACAccessController(nil)),
			WithManagedKeyCredentials(func(context.Context, []KeyCredential) error { return nil }))
		require.NoError(t, err)
		require.Equal(t, ua.StatusOK, s.ns0().DeleteNode(n0(nid)))
		require.ErrorContains(t, s.BuildPubSubModel(), "in namespace 0", "%d", nid)
	}
}

// TestServiceStatus: the ServiceStatus of an attempt (OPC 10000-12 §8.6.5).
func TestServiceStatus(t *testing.T) {
	t.Parallel()
	for _, x := range []struct {
		err  error
		want ua.StatusCode
	}{
		{nil, ua.StatusOK},
		{errors.New("no route"), ua.StatusBadNoCommunication},
		{fmt.Errorf("open: %w", &mqtt.ConnectError{ReturnCode: mqtt.ConnRefusedBadCredentials}), ua.StatusBadIdentityTokenRejected},
		{&mqtt.ConnectError{ReturnCode: mqtt.ReasonNotAuthorized, Version: mqtt.Version5}, ua.StatusBadIdentityTokenRejected},
		{&mqtt.ConnectError{ReturnCode: mqtt.ConnRefusedServerUnavailable}, ua.StatusBadNoCommunication},
		{&amqp.ConnectError{SASL: true, SASLCode: amqp.SASLAuth}, ua.StatusBadIdentityTokenRejected},
		{&amqp.ConnectError{SASL: true, SASLCode: amqp.SASLSysTemp}, ua.StatusBadNoCommunication},
		{fmt.Errorf("connect: %w", ua.StatusBadUserAccessDenied), ua.StatusBadUserAccessDenied},
		{ua.StatusOK, ua.StatusBadNoCommunication},
	} {
		require.Equal(t, x.want, serviceStatus(x.err), "%v", x.err)
	}
}
