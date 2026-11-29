// SPDX-License-Identifier: MIT

package server

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"sync"
	"unicode/utf8"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/ua"
)

// KeyCredential is a KeyCredential of a server with the Name of its
// KeyCredentialConfigurationType Object (OPC 10000-12 §8.6.5).
type KeyCredential struct {
	// Name is the BrowseName of the Object.
	Name string
	pubsub.KeyCredential
}

// keyCredentials are the KeyCredentials of WithKeyCredentials.
type keyCredentials struct {
	mu    sync.Mutex
	creds []KeyCredential
}

// WithKeyCredentials sets the KeyCredentials of the server for the brokers of
// its PubSubConnections: the ResourceUri and AuthenticationProfileUri of broker
// TransportSettings select one of them (OPC 10000-14 §6.4.2.2,
// [pubsub.WithKeyCredentials]), and for the SKS it pulls keys from (§6.2.5.4
// Table 40, [Server.KeyCredentials]). Each has an Object of
// KeyCredentialConfigurationType in the KeyCredentialConfiguration folder of
// ServerConfiguration with its ResourceUri, ProfileUri and EndpointUrls (OPC
// 10000-12 §8.6.4, §8.6.5), for the roles SecurityAdmin and ConfigureAdmin. The
// CredentialId, an optional Property, and the secret are in no node; the server
// keeps both in memory, and [Server.SetKeyCredential] replaces them. The Methods
// of the push model (§8.6.3, §8.6.6 to §8.6.8) are not served.
//
// A KeyCredential needs a Name, a pair of ResourceUri and ProfileUri that no
// other one has, EndpointUrls, which limit the brokers it is sent to, and a
// CredentialId. It needs [WithPubSub].
func WithKeyCredentials(creds ...KeyCredential) Option {
	return func(c *serverConfig) error {
		for i, kc := range creds {
			if err := kc.check(); err != nil {
				return fmt.Errorf("server: WithKeyCredentials: %d: %w", i, err)
			}
			if slices.ContainsFunc(creds[:i], func(o KeyCredential) bool {
				return o.Name == kc.Name || o.ResourceURI == kc.ResourceURI && o.ProfileURI == kc.ProfileURI
			}) {
				return fmt.Errorf("server: WithKeyCredentials: %d: the Name, or the ResourceUri and ProfileUri, of another", i)
			}
		}
		own := slices.Clone(creds)
		for i := range own {
			own[i].EndpointURLs = slices.Clone(own[i].EndpointURLs)
		}
		c.keyCredentials = &keyCredentials{creds: own}
		return nil
	}
}

// check checks the arguments of CreateCredential (OPC 10000-12 §8.6.3: "A valid
// URI shall be provided", "Valid URLs shall be provided") and the CredentialId.
func (c *KeyCredential) check() error {
	uri := func(s string) bool {
		u, err := url.Parse(s)
		return err == nil && u.Scheme != ""
	}
	switch {
	case c.Name == "" || !utf8.ValidString(c.Name):
		return errors.New("no Name")
	case !uri(c.ResourceURI):
		return errors.New("no ResourceUri")
	case !uri(c.ProfileURI):
		return errors.New("no ProfileUri")
	case c.CredentialID == "":
		return errors.New("no CredentialId")
	case len(c.EndpointURLs) == 0:
		return errors.New("no EndpointUrls")
	}
	for _, s := range c.EndpointURLs {
		if u, err := url.Parse(s); err != nil || u.Scheme == "" || u.Host == "" || u.User != nil {
			// Without the URL, which may have a password.
			return errors.New("an EndpointUrl that is no URL of a host, or has a user")
		}
	}
	return nil
}

// KeyCredentials returns the KeyCredentials of [WithKeyCredentials] with a
// ResourceUri, with their secrets: the KeyCredentials of an sks.EndpointDialer.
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
			out = append(out, c.KeyCredential)
		}
	}
	return out
}

// SetKeyCredential replaces the CredentialId and the secret of the KeyCredential
// of [WithKeyCredentials] called name, as UpdateCredential does (OPC 10000-12
// §8.6.7). A connection uses them when it is opened the next time. It returns
// Bad_NotFound if there is no such KeyCredential and Bad_InvalidArgument for an
// empty CredentialId.
func (s *Server) SetKeyCredential(name, credentialID, secret string) error {
	if credentialID == "" {
		return fmt.Errorf("server: KeyCredential %q: no CredentialId: %w", name, ua.StatusBadInvalidArgument)
	}
	if k := s.cfg.keyCredentials; k != nil {
		k.mu.Lock()
		defer k.mu.Unlock()
		for i := range k.creds {
			if c := &k.creds[i]; c.Name == name {
				c.CredentialID, c.Secret = credentialID, secret
				return nil
			}
		}
	}
	return fmt.Errorf("server: KeyCredential %q: %w", name, ua.StatusBadNotFound)
}

// buildKeyCredentials adds the Objects of the KeyCredentials.
func (m *pubsubModel) buildKeyCredentials() {
	k := m.s.cfg.keyCredentials
	if k == nil {
		return
	}
	folder := m.s.ownNode(id.KeyCredentialConfiguration)
	var c psComp
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, kc := range k.creds {
		o := m.object(&c, folder, id.HasComponent, kc.Name, m.ns.ID(), id.KeyCredentialConfigurationType)
		m.prop(&c, o, "ResourceUri", id.String, -1, kc.ResourceURI)
		m.prop(&c, o, "ProfileUri", id.String, -1, kc.ProfileURI)
		m.prop(&c, o, "EndpointUrls", id.String, 1, kc.EndpointURLs)
	}
	read := ua.PermissionTypeBrowse | ua.PermissionTypeReadRolePermissions | ua.PermissionTypeRead
	for _, nid := range c.nodes {
		n := m.s.Node(nid)
		n.mu.Lock()
		n.rolePermissions = []*ua.RolePermissionType{
			{RoleID: ua.RoleSecurityAdmin.NodeID(), Permissions: read},
			{RoleID: ua.RoleConfigureAdmin.NodeID(), Permissions: read},
		}
		n.mu.Unlock()
	}
}
