// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/amqp"
	"github.com/otfabric/go-opcua/internal/mqtt"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
)

// KeyCredential is a KeyCredential of a server with the Name of its
// KeyCredentialConfigurationType Object (OPC 10000-12 §8.6.5).
type KeyCredential struct {
	// Name is the BrowseName of the Object.
	Name string
	pubsub.KeyCredential
}

// keyCredentials are the KeyCredentials of a server.
type keyCredentials struct {
	// save is that of WithManagedKeyCredentials, nil for WithKeyCredentials.
	save func(ctx context.Context, creds []KeyCredential) error
	// change serialises the changes, also while they call save and the
	// validator of client certificates; it is reserved before mu and the lock
	// of the information model are taken. "k.change is reserved" in comments
	// means the caller is its holder.
	change reservation
	// mu guards creds and what is in its elements.
	mu    sync.Mutex
	creds []*credential
}

// credential is a KeyCredential and what the information model has of it.
type credential struct {
	KeyCredential
	// status is the ServiceStatus, nil before the first attempt.
	status *ua.StatusCode
	comp   *psComp
	// statusNode is the ServiceStatus Property.
	statusNode *ua.NodeID
	// key is the last ephemeral key of GetEncryptingKey, guarded by change.
	key *uapolicy.EphemeralKey
}

// WithKeyCredentials sets the KeyCredentials of the server for the brokers of
// its PubSubConnections: the ResourceUri and AuthenticationProfileUri of broker
// TransportSettings select one of them (OPC 10000-14 §6.4.2.2,
// [pubsub.WithKeyCredentials]), and for the SKS it pulls keys from (§6.2.5.4
// Table 40, [Server.KeyCredentials]). Each has an Object of
// KeyCredentialConfigurationType in the KeyCredentialConfiguration folder of
// ServerConfiguration with its ResourceUri, ProfileUri, EndpointUrls and
// ServiceStatus (OPC 10000-12 §8.6.4, §8.6.5), for the roles SecurityAdmin and
// ConfigureAdmin. The ServiceStatus is that of the last time the server opened a
// connection with the credential: Bad_IdentityTokenRejected, Bad_NoCommunication,
// or a more specific StatusCode of an SKS. The CredentialId, an optional Property,
// and the secret are in no node; the server keeps both in memory, and
// [Server.SetKeyCredential] replaces them. The Methods of the push model (§8.6.3,
// §8.6.6 to §8.6.8) are those of [WithManagedKeyCredentials].
//
// A KeyCredential needs a Name, a pair of ResourceUri and ProfileUri that no
// other one has, EndpointUrls, which limit the brokers it is sent to, and a
// CredentialId. It needs [WithPubSub].
func WithKeyCredentials(creds ...KeyCredential) Option {
	return func(c *serverConfig) error {
		for i, kc := range creds {
			if kc.CredentialID == "" {
				return fmt.Errorf("server: WithKeyCredentials: %d: no CredentialId", i)
			}
		}
		var err error
		c.keyCredentials, err = newKeyCredentials("WithKeyCredentials", creds, nil)
		return err
	}
}

// newKeyCredentials checks creds for the option.
func newKeyCredentials(option string, creds []KeyCredential, save func(context.Context, []KeyCredential) error) (*keyCredentials, error) {
	k := &keyCredentials{save: save}
	for i, kc := range creds {
		if bad := kc.invalid(); bad != nil {
			return nil, fmt.Errorf("server: %s: %d: not valid: %s", option, i, strings.Join(bad, ", "))
		}
		if bad := k.taken(&kc); bad != nil {
			return nil, fmt.Errorf("server: %s: %d: %s of another", option, i, strings.Join(bad, ", "))
		}
		kc.EndpointURLs = slices.Clone(kc.EndpointURLs)
		k.creds = append(k.creds, &credential{KeyCredential: kc})
	}
	return k, nil
}

// taken returns the arguments of CreateCredential that c has in common with
// another KeyCredential, which then could not be told apart.
func (k *keyCredentials) taken(c *KeyCredential) []string {
	for _, o := range k.creds {
		switch {
		case o.Name == c.Name:
			return []string{"Name"}
		case o.ResourceURI == c.ResourceURI && o.ProfileURI == c.ProfileURI:
			return []string{"ResourceUri", "ProfileUri"}
		}
	}
	return nil
}

// invalid returns the arguments of CreateCredential that are not valid (OPC
// 10000-12 §8.6.3: "A valid URI shall be provided", "Valid URLs shall be
// provided"). A BrowseName has at most 512 characters (OPC 10000-3 §8.3).
func (c *KeyCredential) invalid() (bad []string) {
	if c.Name == "" || !utf8.ValidString(c.Name) || utf8.RuneCountInString(c.Name) > 512 {
		bad = append(bad, "Name")
	}
	if !credentialURI(c.ResourceURI) {
		bad = append(bad, "ResourceUri")
	}
	if !credentialURI(c.ProfileURI) {
		bad = append(bad, "ProfileUri")
	}
	if len(c.EndpointURLs) == 0 || slices.ContainsFunc(c.EndpointURLs, func(s string) bool {
		u, err := url.Parse(s)
		return err != nil || u.Scheme == "" || u.Host == "" || u.User != nil
	}) {
		bad = append(bad, "EndpointUrls")
	}
	return bad
}

// credentialURI reports whether s is a URI, without a password.
func credentialURI(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" {
		return false
	}
	_, password := u.User.Password()
	return !password
}

// KeyCredentials returns the KeyCredentials of [WithKeyCredentials] or
// [WithManagedKeyCredentials] with a ResourceUri, with their secrets: the
// KeyCredentials of an sks.EndpointDialer.
func (s *Server) KeyCredentials(resourceURI string) []pubsub.KeyCredential {
	k := s.cfg.keyCredentials
	if k == nil {
		return nil
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	var out []pubsub.KeyCredential
	for _, c := range k.creds {
		if c.ResourceURI == resourceURI {
			kc := c.KeyCredential.KeyCredential
			kc.OnAttempt = func(err error) { s.credentialAttempted(c, err) }
			out = append(out, kc)
		}
	}
	return out
}

// SetKeyCredential replaces the CredentialId and the secret of the KeyCredential
// of [WithKeyCredentials] or [WithManagedKeyCredentials] called name, as
// UpdateCredential does (OPC 10000-12 §8.6.7), but without the save function. A
// connection uses them when it is opened the next time. It returns Bad_NotFound
// if there is no such KeyCredential and Bad_InvalidArgument for an empty
// CredentialId.
func (s *Server) SetKeyCredential(name, credentialID, secret string) error {
	if credentialID == "" {
		return fmt.Errorf("server: KeyCredential %q: no CredentialId: %w", name, ua.StatusBadInvalidArgument)
	}
	if k := s.cfg.keyCredentials; k != nil {
		k.change.hold()
		defer k.change.end()
		k.mu.Lock()
		defer k.mu.Unlock()
		for _, c := range k.creds {
			if c.Name == name {
				c.CredentialID, c.Secret = credentialID, secret
				return nil
			}
		}
	}
	return fmt.Errorf("server: KeyCredential %q: %w", name, ua.StatusBadNotFound)
}

// credentialAttempted is the OnAttempt of c: its result is the ServiceStatus.
func (s *Server) credentialAttempted(c *credential, err error) {
	st := serviceStatus(err)
	k := s.cfg.keyCredentials
	k.mu.Lock()
	changed := c.status == nil || *c.status != st
	c.status = &st
	node := c.statusNode
	k.mu.Unlock()
	if changed {
		s.ChangeNotification(node)
	}
}

// serviceStatus is the ServiceStatus of an attempt (OPC 10000-12 §8.6.5).
func serviceStatus(err error) ua.StatusCode {
	var mqttErr *mqtt.ConnectError
	var amqpErr *amqp.ConnectError
	var sc ua.StatusCode
	switch {
	case err == nil:
		return ua.StatusOK
	case errors.As(err, &mqttErr):
		switch mqttErr.ReturnCode {
		case mqtt.ConnRefusedBadCredentials, mqtt.ConnRefusedNotAuthorized,
			mqtt.ReasonBadUserNameOrPassword, mqtt.ReasonNotAuthorized, mqtt.ReasonBadAuthenticationMethod:
			return ua.StatusBadIdentityTokenRejected
		}
	case errors.As(err, &amqpErr):
		if amqpErr.SASL && amqpErr.SASLCode == amqp.SASLAuth {
			return ua.StatusBadIdentityTokenRejected
		}
	case errors.As(err, &sc) && isBad(sc):
		// "Where possible a more specific error code should be used."
		return sc
	}
	return ua.StatusBadNoCommunication
}

// buildKeyCredentials adds the Objects of the KeyCredentials, and the Methods of
// managed ones.
func (m *pubsubModel) buildKeyCredentials() error {
	k := m.s.cfg.keyCredentials
	if k == nil {
		return nil
	}
	m.credentials = m.s.ownNode(id.KeyCredentialConfiguration)
	if m.credentials == nil {
		return errors.New("server: pubsub: no KeyCredentialConfiguration in namespace 0")
	}
	if k.save != nil {
		if err := m.serveCredentials(); err != nil {
			return err
		}
	}
	for _, c := range k.creds {
		m.addCredential(c)
	}
	return nil
}

// addCredential adds the Object of a KeyCredential. The lock of the model is
// held.
func (m *pubsubModel) addCredential(kc *credential) {
	k := m.s.cfg.keyCredentials
	c := &psComp{parent: m.credentials, refType: id.HasComponent}
	c.obj = m.object(c, m.credentials, id.HasComponent, kc.Name, m.ns.ID(), id.KeyCredentialConfigurationType)
	m.prop(c, c.obj, "ResourceUri", id.String, -1, kc.ResourceURI)
	m.prop(c, c.obj, "ProfileUri", id.String, -1, kc.ProfileURI)
	m.prop(c, c.obj, "EndpointUrls", id.String, 1, kc.EndpointURLs)
	status := m.variable(c, c.obj, id.HasProperty, "ServiceStatus", id.StatusCode, -1, func() *ua.DataValue {
		k.mu.Lock()
		defer k.mu.Unlock()
		if kc.status == nil {
			return badValue(ua.StatusBadWaitingForInitialData)
		}
		return DataValueFromValue(*kc.status)
	})
	// ReceiveEvents is needed for the audit events, whose SourceNode is the
	// Object, and Call for its Methods (OPC 10000-3 §8.55).
	read := ua.PermissionTypeBrowse | ua.PermissionTypeReadRolePermissions | ua.PermissionTypeRead
	for _, nid := range c.nodes {
		n := m.s.Node(nid)
		n.mu.Lock()
		n.rolePermissions = []*ua.RolePermissionType{
			{RoleID: ua.RoleSecurityAdmin.NodeID(), Permissions: read | ua.PermissionTypeReceiveEvents | ua.PermissionTypeCall},
			{RoleID: ua.RoleConfigureAdmin.NodeID(), Permissions: read},
		}
		n.setMinimum()
		n.permissionsChanged()
		n.mu.Unlock()
	}
	if k.save != nil {
		m.serveCredential(c, kc)
	}
	k.mu.Lock()
	kc.comp, kc.statusNode = c, status.ID()
	k.mu.Unlock()
}
