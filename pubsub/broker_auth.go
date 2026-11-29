// SPDX-License-Identifier: MIT

package pubsub

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"slices"
	"strings"

	"github.com/otfabric/go-opcua/pubsub/transport"
	"github.com/otfabric/go-opcua/ua"
)

// brokerAuth is the ResourceUri and the AuthenticationProfileUri of broker
// TransportSettings (Part 14 §6.4.2.2 to §6.4.2.6).
type brokerAuth struct{ resource, profile string }

func brokerAuthOf(eo *ua.ExtensionObject) brokerAuth {
	switch ts := eoValue(eo).(type) {
	case *ua.BrokerConnectionTransportDataType:
		return brokerAuth{ts.ResourceURI, ts.AuthenticationProfileURI}
	case *ua.BrokerWriterGroupTransportDataType:
		return brokerAuth{ts.ResourceURI, ts.AuthenticationProfileURI}
	case *ua.BrokerDataSetWriterTransportDataType:
		return brokerAuth{ts.ResourceURI, ts.AuthenticationProfileURI}
	case *ua.BrokerDataSetReaderTransportDataType:
		return brokerAuth{ts.ResourceURI, ts.AuthenticationProfileURI}
	}
	return brokerAuth{}
}

// override returns a with the values of b that are not empty (Part 14
// §6.4.2.3.2, §6.4.2.3.3, §6.4.2.5.2, §6.4.2.5.3, §6.4.2.6.2, §6.4.2.6.3).
func (a brokerAuth) override(b brokerAuth) brokerAuth {
	if b.resource != "" {
		a.resource = b.resource
	}
	if b.profile != "" {
		a.profile = b.profile
	}
	return a
}

// queueAuth is what authenticates the access to the queues of a component below
// a connection, zero for what authenticates the connection. settings are the
// TransportSettings of the connection, then those down to the component.
func queueAuth(settings ...*ua.ExtensionObject) brokerAuth {
	conn := brokerAuthOf(settings[0])
	a := conn
	for _, eo := range settings[1:] {
		a = a.override(brokerAuthOf(eo))
	}
	if a == conn {
		return brokerAuth{}
	}
	return a
}

// checkQueueAuth checks the credentials of the queues of a WriterGroup with the
// DataSetWriters writers, of a connection with the TransportSettings conn. Those
// of a DataSetWriter are "to use for authenticating access to the specified
// queue" (Part 14 §6.4.2.5.2), its QueueName or MetaDataQueueName. The requests
// and responses of Actions use the connection: credentials for them are refused.
func checkQueueAuth(path string, conn *ua.ExtensionObject, g *ua.WriterGroupDataType, writers []*ua.DataSetWriterDataType, pds dataSets) error {
	group := queueAuth(conn, g.TransportSettings)
	own, action := group != (brokerAuth{}), false
	for _, w := range writers {
		a := queueAuth(conn, g.TransportSettings, w.TransportSettings)
		own = own || a != (brokerAuth{})
		action = action || w.DataSetName != "" && pds[w.DataSetName] == dataSetAction
		ts, _ := eoValue(w.TransportSettings).(*ua.BrokerDataSetWriterTransportDataType)
		if a != group && ts.QueueName == "" && ts.MetaDataQueueName == "" {
			return configErr(fmt.Sprintf("%s: writer %q: TransportSettings", path, w.Name), "a ResourceUri or AuthenticationProfileUri without a QueueName or MetaDataQueueName")
		}
	}
	if own && action {
		return configErr(path+": TransportSettings", "credentials of the queues of Actions are not supported")
	}
	return nil
}

// errNoCredentials is the error of a connection whose TransportSettings name
// the credentials to authenticate with, and whose transport configuration has
// none.
var errNoCredentials = errors.New("pubsub: the TransportSettings have a ResourceUri or AuthenticationProfileUri and the transport has no credentials (Part 14 §6.4.2.2)")

// checkCredentials checks that a transport has credentials if the
// TransportSettings of its connection name some: "If null or empty, no
// authentication or anonymous authentication shall be assumed" (Part 14
// §6.4.2.2.1), so not otherwise, and without a suitable authentication
// mechanism "the State of the PubSubConnection is set to Error" (§6.4.2.2.2).
// [WithTransportConfig] and [WithKeyCredentials] give them.
func checkCredentials(conn *ua.ExtensionObject, cfg *transport.Config) error {
	if brokerAuthOf(conn) == (brokerAuth{}) || hasCredentials(cfg) {
		return nil
	}
	return errNoCredentials
}

// hasCredentials reports whether a transport has credentials.
func hasCredentials(cfg *transport.Config) bool {
	t := cfg.TLSConfig
	return cfg.Username != "" || cfg.Properties["username"] != "" ||
		t != nil && (len(t.Certificates) > 0 || t.GetClientCertificate != nil)
}

// The ProfileUris of a [KeyCredential] the runtime uses (Part 12 §8.6.5).
const (
	// ProfileMQTTUserName is user name and password of an MQTT broker.
	ProfileMQTTUserName = "http://opcfoundation.org/UA-Profile/Authentication/mqtt-username"
	// ProfileAMQPSASLPlain is user name and password of an AMQP broker.
	ProfileAMQPSASLPlain = "http://opcfoundation.org/UA-Profile/Authentication/amqp-sasl-plain"
	// ProfileUserNamePassword is user name and password of an SKS (§6.2.5.4
	// Table 40, sks.EndpointDialer).
	ProfileUserNamePassword = "http://opcfoundation.org/UA-Profile/Security/UserToken/Server/UserNamePassword"
)

// KeyCredential is a KeyCredential of a broker or an SKS as a
// KeyCredentialConfigurationType instance has it (Part 12 §8.6.5), with its
// secret (§8.6.7). It prints, and marshals to JSON, without the secret.
type KeyCredential struct {
	// ResourceURI "uniquely identifies the resource that accepts the
	// KeyCredentials".
	ResourceURI string
	// ProfileURI is the authentication mechanism.
	ProfileURI string
	// EndpointURLs are "the URLs that the Server uses to access the resource":
	// the credential is sent to one of these schemes, hosts and ports only
	// ([KeyCredential.IsFor]), whatever the Address of a connection with the
	// ResourceUri.
	EndpointURLs []string
	// CredentialID is the identifier, the user name.
	CredentialID string
	// Secret is the secret, the password.
	Secret string `json:"-"`
	// OnAttempt, if set, is called after each attempt to open a connection to
	// the resource with the credential, with its error (the ServiceStatus of
	// Part 12 §8.6.5 is "the result of the last attempt to communicate with the
	// resource"). A reconnect of the transport of a broker is none.
	OnAttempt func(err error) `json:"-"`
}

// String implements fmt.Stringer.
func (c KeyCredential) String() string {
	return fmt.Sprintf("KeyCredential{ResourceURI: %q, ProfileURI: %q}", c.ResourceURI, c.ProfileURI)
}

// GoString implements fmt.GoStringer.
func (c KeyCredential) GoString() string { return c.String() }

// LogValue implements slog.LogValuer.
func (c KeyCredential) LogValue() slog.Value { return slog.StringValue(c.String()) }

// defaultPorts are the default ports of the brokers and the SKS.
var defaultPorts = map[string]string{"mqtt": "1883", "mqtts": "8883", "amqp": "5672", "amqps": "5671", "opc.tcp": "4840"}

// credentialProfiles are the ProfileUris of the broker transports.
var credentialProfiles = map[string]string{
	"mqtt": ProfileMQTTUserName, "mqtts": ProfileMQTTUserName,
	"amqp": ProfileAMQPSASLPlain, "amqps": ProfileAMQPSASLPlain,
}

// endpointOf returns the scheme and the host and port of a URL, "" for one that
// is none, has a user, or has no port and a scheme without a default one.
func endpointOf(raw string) (scheme, host string) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil {
		return "", ""
	}
	port := u.Port()
	if port == "" {
		port = defaultPorts[u.Scheme]
	}
	if port == "" {
		return "", ""
	}
	return u.Scheme, net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

// IsFor reports whether the credential may be sent to the resource at url: one
// of its EndpointURLs has the scheme, host and port.
func (c KeyCredential) IsFor(url string) bool {
	scheme, host := endpointOf(url)
	return scheme != "" && slices.ContainsFunc(c.EndpointURLs, func(ep string) bool {
		s, h := endpointOf(ep)
		return s == scheme && h == host
	})
}

// openConfig is the configuration of a transport and what is told of the
// attempt to open it, nil for nothing.
type openConfig struct {
	transport.Config
	attempt func(err error)
}

// useCredential sets the first of creds that fits in cfg.
func useCredential(auth brokerAuth, creds []KeyCredential, cfg *openConfig) bool {
	scheme, _ := endpointOf(cfg.URL)
	profile := credentialProfiles[scheme]
	if profile == "" {
		return false
	}
	for _, c := range creds {
		if c.CredentialID == "" || c.ResourceURI != auth.resource || auth.profile != "" && c.ProfileURI != auth.profile ||
			c.ProfileURI != profile || !c.IsFor(cfg.URL) {
			continue
		}
		cfg.Username, cfg.Password, cfg.attempt = c.CredentialID, c.Secret, c.OnAttempt
		return true
	}
	return false
}
