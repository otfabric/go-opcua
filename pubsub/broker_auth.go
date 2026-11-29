// SPDX-License-Identifier: MIT

package pubsub

import (
	"errors"
	"fmt"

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

// checkQueueAuth checks the ResourceUri and AuthenticationProfileUri of the
// TransportSettings eo of a component below a connection with the
// TransportSettings conn. A value that is not empty "overrides" that of the
// connection "to use for authenticating access to the specified queue" (Part
// 14 §6.4.2.3.2, §6.4.2.3.3, §6.4.2.5.2, §6.4.2.5.3, §6.4.2.6.2, §6.4.2.6.3).
// The runtime authenticates a connection once, for all its queues: other
// credentials for one of them are refused.
func checkQueueAuth(path string, conn, eo *ua.ExtensionObject) error {
	have, want := brokerAuthOf(conn), brokerAuthOf(eo)
	path += ": TransportSettings"
	if want.resource != "" && want.resource != have.resource {
		return configErr(path+".ResourceUri", "credentials of a queue are not supported: %q is not the ResourceUri of the connection", want.resource)
	}
	if want.profile != "" && want.profile != have.profile {
		return configErr(path+".AuthenticationProfileUri", "credentials of a queue are not supported: %q is not the AuthenticationProfileUri of the connection", want.profile)
	}
	return nil
}

// checkGroupAuth is checkQueueAuth for a WriterGroup and its DataSetWriters.
func checkGroupAuth(path string, conn *ua.ExtensionObject, g *ua.WriterGroupDataType) error {
	if err := checkQueueAuth(path, conn, g.TransportSettings); err != nil {
		return err
	}
	for _, w := range g.DataSetWriters {
		if err := checkQueueAuth(fmt.Sprintf("%s: writer %q", path, w.Name), conn, w.TransportSettings); err != nil {
			return err
		}
	}
	return nil
}

// checkReaderAuth is checkQueueAuth for the DataSetReaders of a ReaderGroup.
func checkReaderAuth(path string, conn *ua.ExtensionObject, g *ua.ReaderGroupDataType) error {
	for _, r := range g.DataSetReaders {
		if err := checkQueueAuth(fmt.Sprintf("%s: reader %q", path, r.Name), conn, r.TransportSettings); err != nil {
			return err
		}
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
// Which credentials these URIs name is for the application, whose
// [WithTransportConfig] hook has the configuration of the connection.
func checkCredentials(conn *ua.ExtensionObject, cfg *transport.Config) error {
	if brokerAuthOf(conn) == (brokerAuth{}) || cfg.Username != "" || cfg.Properties["username"] != "" {
		return nil
	}
	if t := cfg.TLSConfig; t != nil && (len(t.Certificates) > 0 || t.GetClientCertificate != nil) {
		return nil
	}
	return errNoCredentials
}
