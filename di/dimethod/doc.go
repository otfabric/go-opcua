// SPDX-License-Identifier: MIT

// Package dimethod holds the contracts of the Methods of the Devices (DI)
// information model of OPC 10000-100: those of LockingServicesType, the Lock
// of an Object (§7.5 InitLock, §7.6 ExitLock, §7.7 RenewLock, §7.8
// BreakLock). cmd/methods generates them from the InputArguments and
// OutputArguments of the declarations in the Opc.Ua.Di NodeSet.
//
// Each contract is a *uamethod.Method (uamethod.NewMethod), with an Input
// and an Output type whose Pack and Unpack have the checks of the Call
// service (the number of arguments, their built-in type and ValueRank), as
// the contracts of package uamethod, and a Call function for a client.
// Method.NullArguments puts the null value of an argument in the place of
// an empty Variant. The NodeIds of the Methods are in the DI namespace
// (diid.NamespaceURI), whose index differs from server to server:
// Method.NodeID takes the index of the server, and the Call functions need
// the NodeId of the Method.
//
// Package uafx/fxserver serves the Locks of ControlGroups and of
// ConnectionConfigurationSets with these contracts. The output of each
// Method is an Int32: 0 for OK, and a negative number for an error (§7.5 to
// §7.8, Tables 68, 70, 72 and 74).
package dimethod
