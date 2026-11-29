// SPDX-License-Identifier: MIT

// Package fxmethod holds the contracts of the Methods of the UAFX
// information model of OPC 10000-81 version 1.00.04: in the AC namespace
// (fxacid.NamespaceURI) those of AutomationComponentType (§6.2.4
// EstablishConnections, §6.2.5 CloseConnections), FunctionalEntityType
// (§6.4.3 Verify), FxAssetType (§6.3.3 VerifyAsset), ControlGroupType
// (§6.5.3 EstablishControl, §6.5.4 ReleaseControl, §6.5.5 ReassignControl)
// and ConfigurationDataFolderType (§6.4.6.3 SetStoredVariables, §6.4.6.4
// ClearStoredVariables, §6.4.6.5 ListStoredVariables), in the CM namespace
// (fxcmid.NamespaceURI) those of ConnectionManagerType (§6.7.4
// EditConnectionConfigurationSets, §6.7.5 ProcessConnectionConfigurationSets)
// and ConnectionManagerConfigurationType (F.3.3 CloseAndUpdate). cmd/methods
// generates them from the InputArguments and OutputArguments of the
// declarations in the NodeSets (uafx/internal/model), whose DataTypes it
// resolves with the NodeSet of the UAFX Data model and that of namespace 0.
//
// Each contract is a *uamethod.Method (uamethod.NewMethod), with an Input
// and an Output type whose Pack and Unpack have the checks of the Call
// service (the number of arguments, their built-in type and ValueRank), as
// the contracts of package uamethod, and a Call function for a client.
// Method.NullArguments puts the null value of an argument in the place of
// an empty Variant. The NodeIds of the Methods are in the namespace of their
// ObjectType, whose index differs from server to server: Method.NodeID takes
// the index of the server, and the Call functions need the NodeId of the
// Method. The DataTypes of most arguments are those of the UAFX Data
// namespace (fxdataid.NamespaceURI): Method.ArgumentsFor takes the index of
// each namespace.
//
// A structure of a UAFX namespace is a *ua.ExtensionObject: its encoding has
// the namespace index of the server, so package ua does not decode it;
// uafx.EncodeStructure and uafx.DecodeStructure convert it with that index,
// and uafx.EncodeEstablishConnectionsRequest and the like do so for the
// arguments of EstablishConnections. An enumeration is its Int32, the
// FxCommandMask its UInt32 and the ConnectionConfigurationSetOperations an
// array of Byte.
//
// Packages uafx, uafx/fxcm and uafx/fxserver use these contracts; the
// library neither serves nor calls Verify and VerifyAsset, which are
// contracts only. The interfaces IFunctionalEntityType and IAssetRevisionType
// (§5) declare the same Methods with the same arguments.
package fxmethod
