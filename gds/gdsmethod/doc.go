// SPDX-License-Identifier: MIT

// Package gdsmethod holds the contracts of the Methods of the Global
// Discovery Server information model of OPC 10000-12 (the namespace
// gdsid.NamespaceURI): those of DirectoryType (§6.5.3: FindApplications,
// RegisterApplication, UpdateApplication, UnregisterApplication,
// GetApplication, QueryApplications, QueryServers) and of
// CertificateDirectoryType (§7.9.2: StartSigningRequest,
// StartNewKeyPairRequest, FinishRequest, RevokeCertificate,
// GetCertificateGroups, GetCertificates, GetTrustList,
// GetCertificateStatus, CheckRevocationStatus). cmd/methods generates them
// from the InputArguments and OutputArguments of the declarations in the
// GDS NodeSet (internal/schema/Opc.Ua.Gds.NodeSet2.xml), whose DataTypes it
// resolves with the NodeSet of namespace 0.
//
// Each contract is a *uamethod.Method (uamethod.NewMethod), with an Input
// and an Output type whose Pack and Unpack have the checks of the Call
// service (the number of arguments, their built-in type and ValueRank), as
// the contracts of package uamethod, and a Call function for a client.
// The NodeIds of the Methods are in the GDS namespace, whose index differs
// from server to server: Method.NodeID takes the index of the server, and
// the Call functions need the NodeId of the Method.
//
// An ApplicationRecordDataType (§6.5.5) is a *ua.ExtensionObject: its
// encoding has the namespace index of the server, so package ua does not
// decode it; gds.EncodeApplicationRecord and gds.DecodeApplicationRecord
// convert it with that index. The Directory of package gds/gdsserver and
// the gds.PullClient use these contracts.
package gdsmethod
