// SPDX-License-Identifier: MIT

package main

// family is a set of ObjectTypes of one NodeSet whose Methods the generator
// emits into one file of one package.
type family struct {
	// NodeSet is the NodeSet2 file, relative to the module root; it must be
	// pinned in schema/manifest.json.
	NodeSet string
	// Namespace is the URI of the namespace of the types; "" is namespace 0.
	Namespace string
	// Package and Out are the Go package and the file written, relative to
	// the module root. The package has the hand-written part of the
	// contracts (uamethod/method.go: Method, the argument checks and the
	// call; for another namespace pack, gds/gdsmethod/pack.go).
	Package, Out string
	// Types are the BrowseNames of the ObjectTypes. The Methods of a type
	// are its own HasComponent Methods, not those of its supertypes.
	Types []string
}

// families are the Method families generated. A new family is a new entry:
// an ObjectType whose Methods use a DataType the generator does not know
// fails the generator (builtinTypes in model.go), which is where to add it.
// A family of another namespace than 0 is read with the NodeSet of
// namespace 0, which its DataTypes derive from, and goes into a package of
// its own, whose contracts uamethod.NewMethod makes.
var families = []family{
	{
		NodeSet: "internal/schema/Opc.Ua.NodeSet2.xml",
		Package: "uamethod",
		Out:     "uamethod/methods_gen.go",
		Types:   []string{"FileType", "FileDirectoryType", "ServerType"},
	},
	// The RoleSet and Role Methods of OPC 10000-18 §4.2 and §4.4.
	{
		NodeSet: "internal/schema/Opc.Ua.NodeSet2.xml",
		Package: "uamethod",
		Out:     "uamethod/roles_gen.go",
		Types:   []string{"RoleSetType", "RoleType"},
	},
	// The TrustList Methods of OPC 10000-12 §7.8.2 (the FileType Methods
	// of a TrustList are those of FileType).
	{
		NodeSet: "internal/schema/Opc.Ua.NodeSet2.xml",
		Package: "uamethod",
		Out:     "uamethod/trustlist_gen.go",
		Types:   []string{"TrustListType"},
	},
	// The PubSub configuration file (OPC 10000-14 §9.1.3.7) and the
	// Security Key Service (§8.4) Methods of Part 14.
	{
		NodeSet: "internal/schema/Opc.Ua.NodeSet2.xml",
		Package: "uamethod",
		Out:     "uamethod/pubsub_gen.go",
		Types:   []string{"PubSubConfigurationType", "PubSubKeyServiceType"},
	},
	// The push certificate management Methods of ServerConfigurationType
	// (OPC 10000-12 §7.10).
	{
		NodeSet: "internal/schema/Opc.Ua.NodeSet2.xml",
		Package: "uamethod",
		Out:     "uamethod/serverconfig_gen.go",
		Types:   []string{"ServerConfigurationType"},
	},
	// The Directory of a Global Discovery Server (OPC 10000-12 §6.5.3)
	// and its certificate management (§7.9.2), in the GDS namespace.
	{
		NodeSet:   "internal/schema/Opc.Ua.Gds.NodeSet2.xml",
		Namespace: "http://opcfoundation.org/UA/GDS/",
		Package:   "gdsmethod",
		Out:       "gds/gdsmethod/directory_gen.go",
		Types:     []string{"DirectoryType", "CertificateDirectoryType"},
	},
	// The SecurityGroups (OPC 10000-14 §8.4) and their folders (§8.5), the
	// key push targets of an SKS (§8.6, §8.7) and the Methods of the PublishSubscribe
	// Object (§9.1.3: SetSecurityKeys, AddConnection, RemoveConnection).
	{
		NodeSet: "internal/schema/Opc.Ua.NodeSet2.xml",
		Package: "uamethod",
		Out:     "uamethod/securitygroup_gen.go",
		Types: []string{
			"SecurityGroupType", "SecurityGroupFolderType",
			"PubSubKeyPushTargetType", "PubSubKeyPushTargetFolderType", "PublishSubscribeType",
		},
	},
	// The PubSub configuration model (OPC 10000-14): the DataSet folders
	// (§9.1.4.5), the PubSubConnections (§9.1.5), the writer and reader
	// groups (§9.1.6), and the Status (§9.1.10) and Diagnostics (§9.1.11) of
	// the components.
	{
		NodeSet: "internal/schema/Opc.Ua.NodeSet2.xml",
		Package: "uamethod",
		Out:     "uamethod/pubsubmodel_gen.go",
		Types: []string{
			"DataSetFolderType", "PubSubConnectionType", "WriterGroupType",
			"ReaderGroupType", "PubSubStatusType", "PubSubDiagnosticsType",
		},
	},
	// The Methods of Alarms and Conditions (OPC 10000-9): conditions
	// (§5.5), dialogs (§5.6), acknowledgeable conditions (§5.7), alarms
	// (§5.8) with their shelving (§5.8.17), and the alarm metrics (§9.2).
	{
		NodeSet: "internal/schema/Opc.Ua.NodeSet2.xml",
		Package: "uamethod",
		Out:     "uamethod/alarms_gen.go",
		Types: []string{
			"ConditionType", "DialogConditionType", "AcknowledgeableConditionType",
			"AlarmConditionType", "ShelvedStateMachineType", "AlarmMetricsType",
		},
	},
}
