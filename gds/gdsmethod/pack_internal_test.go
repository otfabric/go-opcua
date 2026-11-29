// SPDX-License-Identifier: MIT

package gdsmethod

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/methodargs"
	"github.com/otfabric/go-opcua/ua"
)

// TestPack: values that are not those of the contract panic.
func TestPack(t *testing.T) {
	require.Equal(t, []*ua.Variant{ua.MustVariant("urn:x")}, methodargs.Pack(DirectoryTypeFindApplications, false, "urn:x"))
	require.Panics(t, func() { methodargs.Pack(DirectoryTypeFindApplications, false, int32(1)) })
	require.Panics(t, func() { methodargs.Pack(DirectoryTypeFindApplications, false) })
}

// TestPack_NilElements: nil elements of the array fields of a caller pack
// and encode, they do not panic.
func TestPack_NilElements(t *testing.T) {
	for _, a := range []interface{ Pack() []*ua.Variant }{
		&DirectoryTypeFindApplicationsOutput{Applications: []*ua.ExtensionObject{nil}},
		&DirectoryTypeQueryApplicationsOutput{Applications: []*ua.ApplicationDescription{nil}},
		&DirectoryTypeQueryServersOutput{Servers: []*ua.ServerOnNetwork{nil}},
		&CertificateDirectoryTypeGetCertificateGroupsOutput{CertificateGroupIDs: []*ua.NodeID{nil}},
		&CertificateDirectoryTypeGetCertificatesOutput{CertificateTypeIDs: []*ua.NodeID{nil}, Certificates: [][]byte{nil}},
		&CertificateDirectoryTypeFinishRequestOutput{IssuerCertificates: [][]byte{nil}},
	} {
		require.NotPanics(t, func() {
			for _, v := range a.Pack() {
				_, err := ua.Encode(v)
				require.NoError(t, err, "%T", a)
			}
		}, "%T", a)
	}
}
