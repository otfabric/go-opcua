// SPDX-License-Identifier: MIT

package appcert

import (
	"crypto/x509"
	"fmt"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/uapolicy"
)

// ParseIssuers parses CA certificates to send with an application instance
// certificate: DER encoded, each element one certificate or several (OPC
// 10000-6 §6.2.6).
func ParseIssuers(der [][]byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for _, b := range der {
		certs, err := uapolicy.ParseCertificates(b)
		if err != nil || len(certs) == 0 {
			return nil, fmt.Errorf("%w: an issuer certificate cannot be parsed: %v", errors.ErrInvalidCertificate, err)
		}
		for _, c := range certs {
			if !c.BasicConstraintsValid || !c.IsCA {
				return nil, fmt.Errorf("%w: %q is not a CA certificate", errors.ErrInvalidCertificate, c.Subject.String())
			}
		}
		out = append(out, certs...)
	}
	return out, nil
}
