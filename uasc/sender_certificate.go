// SPDX-License-Identifier: MIT

package uasc

import (
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
)

// senderCertificate returns the SenderCertificate of the OpenSecureChannel
// message srv: the certificate of the channel followed by as many of its
// issuers as fit the chunk. "The process stops after the last whole
// Certificate that can be added without exceeding the MaxSenderCertificateSize
// limit" (Part 6 §6.7.2.3). That limit leaves "room for at least one byte of
// body information"; an OpenSecureChannel message is a single chunk, so the
// whole body is left room for. The certificate itself is sent whatever its
// size: a chunk that is too large for the transport is not written.
//
// "This field shall be null if the Message is not signed" (Table 58).
func (c *channelInstance) senderCertificate(typeID uint16, srv any, thumbprint []byte) []byte {
	if c.sc.cfg.SecurityPolicyURI == ua.SecurityPolicyURINone {
		return nil
	}
	cert := c.sc.cfg.Certificate
	certs, err := uapolicy.ParseCertificates(cert)
	if err != nil || len(certs) < 2 {
		return cert
	}
	body := ua.NewBuffer(nil)
	body.WriteStruct(ua.NewFourByteExpandedNodeID(0, typeID))
	body.WriteStruct(srv) // an error is that of encodeChunks, too
	const sequenceHeaderSize = 8
	header := 12 + NewAsymmetricSecurityHeader(c.sc.cfg.SecurityPolicyURI, nil, thumbprint).Len()
	room := int64(c.sc.c.SendBufSize()) - int64(header) - int64(c.asymmetricSize(sequenceHeaderSize+body.Len()))
	n := len(certs[0].Raw)
	for _, issuer := range certs[1:] {
		if int64(n)+int64(len(issuer.Raw)) > room {
			break
		}
		n += len(issuer.Raw)
	}
	return cert[:n:n]
}

// asymmetricSize returns the size of n bytes of sequence header and body in an
// OpenSecureChannel chunk, after signAndEncrypt.
func (c *channelInstance) asymmetricSize(n int) int {
	n += c.algo.SignatureLength()
	if c.algo.SignOnly() {
		return n
	}
	n++ // PaddingSize
	if c.algo.RemoteSignatureLength() > 256 {
		n++ // ExtraPaddingSize
	}
	// At least one byte of padding is added.
	return (n/c.algo.PlaintextBlockSize() + 1) * c.algo.BlockSize()
}
