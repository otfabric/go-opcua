//go:build interop

// SPDX-License-Identifier: MIT

// ConformanceUnits of the go-opcua server (docs/profiles.md), exercised by the
// peer clients: peer client → go-opcua server.
// COVERAGE.md: info.server-capabilities, session.parallel,
// subscription.semantics-changed, write.full-array-only,
// subscription.server.publish-queue, security.role-permissions,
// security.default-certificate
//
// The tests of async-opcua, UA-.NETStandard, node-opcua and opcua-asyncio are
// in their *_peer_test.go files.

package interop

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// unitsUser and unitsPassword are the user of assertRolePermissions, which
// has the Operator role.
const (
	unitsUser     = "test-user"
	unitsPassword = "test-password"
)

// unitPeer is a peer client.
type unitPeer struct {
	env, image string
	// run runs the adapter client and returns its result even when it exits
	// non-zero.
	run func(t *testing.T, endpoint, subcmd string, args ...string) adapterResult
	// asUser is run as unitsUser; nil passes --username on a channel without
	// security.
	asUser func(t *testing.T, endpoint, subcmd string, args ...string) adapterResult
	// codec has the structures read with the codec operation: the read
	// operation of the peer does not print their encoding.
	codec bool
}

func (p unitPeer) runAsUser(t *testing.T, endpoint, subcmd string, args ...string) adapterResult {
	t.Helper()
	if p.asUser != nil {
		return p.asUser(t, endpoint, subcmd, args...)
	}
	return p.run(t, endpoint, subcmd, append([]string{"--username", unitsUser, "--password", unitsPassword}, args...)...)
}

// unitsNamespace returns the interop namespace of a server of
// startGoServerWithOptions.
func unitsNamespace(t *testing.T, srv *server.Server) *server.NodeNameSpace {
	t.Helper()
	_, idx := findNSFromServer(t, srv)
	ns, err := srv.Namespace(int(idx))
	if err != nil {
		t.Fatalf("namespace %d: %v", idx, err)
	}
	nns, ok := ns.(*server.NodeNameSpace)
	if !ok {
		t.Fatalf("namespace %d is a %T", idx, ns)
	}
	return nns
}

// unitsNodeID is a node of the interop namespace as an adapter flag.
func unitsNodeID(name string) string { return "nsu=" + interopNamespaceURI + ";s=" + name }

// assertServerCapabilities: the peer client reads the ServerCapabilities and
// OperationLimits of a go-opcua server and browses its ModellingRules and
// AggregateFunctions (Part 5 §6.3.2, §6.3.11).
func (p unitPeer) assertServerCapabilities(t *testing.T) {
	requireAdapterOp(t, p.env, p.image, "read")
	requireAdapterOp(t, p.env, p.image, "browse")
	const profile = "http://opcfoundation.org/UA-Profile/Server/EmbeddedUA2017"
	endpoint, _ := startGoServerWithOptions(t,
		server.WithServerProfiles(profile),
		server.WithLocaleIDs("en", "de"),
		server.WithMaxSessions(21),
		server.WithMaxSubscriptions(22),
		server.WithMaxSubscriptionsPerSession(23),
		server.WithMaxMonitoredItems(2400),
		server.WithMaxMonitoredItemsPerSubscription(250),
		server.WithMaxBrowseContinuationPoints(26),
		server.WithOperationLimits(server.OperationalLimits{
			MaxNodesPerRead: 64, MaxNodesPerWrite: 65, MaxNodesPerBrowse: 66, MaxNodesPerMethodCall: 67,
			MaxNodesPerRegisterNodes: 68, MaxNodesPerTranslateBrowsePathsToNodeIDs: 69,
			MaxNodesPerNodeManagement: 70, MaxMonitoredItemsPerCall: 71,
		}))

	num := func(want float64) func(json.RawMessage) bool {
		return func(v json.RawMessage) bool {
			f, err := strconv.ParseFloat(strings.Trim(string(v), `"`), 64)
			return err == nil && f == want
		}
	}
	strs := func(want ...string) func(json.RawMessage) bool {
		return func(v json.RawMessage) bool {
			var got []string
			return json.Unmarshal(v, &got) == nil && slices.Equal(got, want)
		}
	}
	// The largest request message, which the server does not export.
	positive := func(v json.RawMessage) bool {
		n, err := strconv.ParseUint(strings.Trim(string(v), `"`), 10, 32)
		return err == nil && n > 0
	}
	caps := []struct {
		name  string
		node  uint32
		check func(json.RawMessage) bool
	}{
		{"ServerProfileArray", id.ServerServerCapabilitiesServerProfileArray, strs(profile)},
		{"LocaleIdArray", id.ServerServerCapabilitiesLocaleIDArray, strs("en", "de")},
		{"MinSupportedSampleRate", id.ServerServerCapabilitiesMinSupportedSampleRate, num(0)},
		{"MaxBrowseContinuationPoints", id.ServerServerCapabilitiesMaxBrowseContinuationPoints, num(26)},
		{"MaxArrayLength", id.ServerServerCapabilitiesMaxArrayLength, num(float64(ua.MaxVariantArrayLength))},
		{"MaxStringLength", id.ServerServerCapabilitiesMaxStringLength, positive},
		{"MaxByteStringLength", id.ServerServerCapabilitiesMaxByteStringLength, positive},
		{"MaxSessions", id.ServerServerCapabilitiesMaxSessions, num(21)},
		{"MaxSubscriptions", id.ServerServerCapabilitiesMaxSubscriptions, num(22)},
		{"MaxSubscriptionsPerSession", id.ServerServerCapabilitiesMaxSubscriptionsPerSession, num(23)},
		{"MaxMonitoredItems", id.ServerServerCapabilitiesMaxMonitoredItems, num(2400)},
		{"MaxMonitoredItemsPerSubscription", id.ServerServerCapabilitiesMaxMonitoredItemsPerSubscription, num(250)},
		{"MaxMonitoredItemsQueueSize", id.ServerServerCapabilitiesMaxMonitoredItemsQueueSize, num(10000)}, // of a durable Subscription,
		{"MaxNodesPerRead", id.ServerServerCapabilitiesOperationLimitsMaxNodesPerRead, num(64)},
		{"MaxNodesPerWrite", id.ServerServerCapabilitiesOperationLimitsMaxNodesPerWrite, num(65)},
		{"MaxNodesPerBrowse", id.ServerServerCapabilitiesOperationLimitsMaxNodesPerBrowse, num(66)},
		{"MaxNodesPerRegisterNodes", id.ServerServerCapabilitiesOperationLimitsMaxNodesPerRegisterNodes, num(68)},
		{"MaxNodesPerTranslateBrowsePathsToNodeIds", id.ServerServerCapabilitiesOperationLimitsMaxNodesPerTranslateBrowsePathsToNodeIDs, num(69)},
		{"MaxMonitoredItemsPerCall", id.ServerServerCapabilitiesOperationLimitsMaxMonitoredItemsPerCall, num(71)},
	}
	var args []string
	for _, c := range caps {
		args = append(args, "--node", fmt.Sprintf("i=%d", c.node))
	}
	result := p.run(t, endpoint, "read", args...)
	if !result.Success {
		t.Fatalf("read ServerCapabilities: serviceResult=%s error=%s", result.ServiceResult, result.Error)
	}
	var items []diagnosticsReadResult
	if err := json.Unmarshal(result.Results, &items); err != nil || len(items) != len(caps) {
		t.Fatalf("read ServerCapabilities: %d results (%v): %s", len(items), err, result.Results)
	}
	for i, c := range caps {
		if !statusCodeIs(items[i].StatusCode, ua.StatusOK) || !c.check(items[i].Value) {
			t.Errorf("%s: %s %s", c.name, items[i].StatusCode, items[i].Value)
		}
	}

	browse := func(node uint32, want ...string) {
		t.Helper()
		result := p.run(t, endpoint, "browse", "--node", fmt.Sprintf("i=%d", node))
		if !result.Success {
			t.Fatalf("browse i=%d: serviceResult=%s error=%s", node, result.ServiceResult, result.Error)
		}
		names := parseBrowseNames(t, result.Results)
		for _, w := range want {
			if !names[w] {
				t.Errorf("browse i=%d: no %s in %v", node, w, setKeys(names))
			}
		}
	}
	browse(id.ServerServerCapabilitiesModellingRules, "Mandatory", "Optional", "ExposesItsArray", "OptionalPlaceholder", "MandatoryPlaceholder")
	browse(id.ServerServerCapabilitiesAggregateFunctions, "Average", "Minimum", "Maximum", "Count", "Interpolative")
}

// assertParallelSessions: while the Call of one peer client waits for a
// Method, the server answers the Read of a second one (ConformanceUnit Session
// Multiple: "a long running operation shall not block another Session").
func (p unitPeer) assertParallelSessions(t *testing.T) {
	requireAdapterOp(t, p.env, p.image, "call")
	requireAdapterOp(t, p.env, p.image, "read")
	endpoint, srv := startGoServerWithOptions(t)
	ns := unitsNamespace(t, srv)

	entered, release := make(chan struct{}, 2), make(chan struct{})
	methods, method := ua.NewStringNodeID(ns.ID(), "Methods"), ua.NewStringNodeID(ns.ID(), "Methods.Wait")
	mn := server.NewFolderNode(method, "Methods.Wait")
	mn.SetNodeClass(ua.NodeClassMethod)
	ns.AddNode(mn)
	srv.Node(methods).AddRef(mn, id.HasComponent, true)
	addMethodArgsProperty(ns, mn, ns.ID(), "Methods.Wait", "OutputArguments",
		&ua.Argument{Name: "released", DataType: ua.NewNumericNodeID(0, id.Boolean), ValueRank: -1, Description: ua.NewLocalizedText("")})
	srv.RegisterMethod(methods, method, func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		return []*ua.Variant{ua.MustVariant(true)}, ua.StatusOK
	})

	var call adapterResult
	done := make(chan struct{})
	go func() {
		defer close(done)
		call = p.run(t, endpoint, "call", "--object", unitsNodeID("Methods"), "--method", unitsNodeID("Methods.Wait"), "--request-timeout", "25")
	}()
	defer func() {
		close(release)
		<-done
		var out []struct {
			StatusCode      statusCodeObj `json:"statusCode"`
			OutputArguments []bool        `json:"outputArguments"`
		}
		if err := json.Unmarshal(call.Results, &out); err != nil || len(out) != 1 {
			t.Fatalf("call: %v serviceResult=%s error=%s: %s", err, call.ServiceResult, call.Error, call.Results)
		}
		if !statusCodeIs(out[0].StatusCode, ua.StatusOK) || !slices.Equal(out[0].OutputArguments, []bool{true}) {
			t.Errorf("the Method that waited: %s %v, want Good [true]", out[0].StatusCode, out[0].OutputArguments)
		}
	}()
	select {
	case <-entered:
	case <-done:
		t.Fatal("the peer's Call ended before the Method ran")
	}

	// The second client reads a value and the number of sessions.
	result := p.run(t, endpoint, "read", "--node", unitsNodeID("Scalar.Int32"),
		"--node", fmt.Sprintf("i=%d", id.ServerServerDiagnosticsServerDiagnosticsSummaryCurrentSessionCount))
	if !result.Success {
		t.Fatalf("read while a Call waits: serviceResult=%s error=%s", result.ServiceResult, result.Error)
	}
	var items []diagnosticsReadResult
	if err := json.Unmarshal(result.Results, &items); err != nil || len(items) != 2 {
		t.Fatalf("read: %d results (%v): %s", len(items), err, result.Results)
	}
	if !statusCodeIs(items[0].StatusCode, ua.StatusOK) || string(items[0].Value) != "-123456789" {
		t.Errorf("Scalar.Int32: %s %s", items[0].StatusCode, items[0].Value)
	}
	if n, err := diagnosticsUint(items[1].Value); err != nil || n < 2 {
		t.Errorf("CurrentSessionCount %s (%v), want the two sessions of the peer", items[1].Value, err)
	}
	select {
	case <-done:
		t.Error("the Call ended before the Method was released")
	default:
	}
}

// semanticsChanged is the SemanticsChanged bit of a StatusCode (Part 4
// §7.38.1 Table 176).
const semanticsChanged = 1 << 14

// assertSemanticsChanged: the first data change notification after a Property
// with the SemanticChange AccessLevel changed has the SemanticsChanged bit,
// and no other has it (Part 3 §8.57, Part 4 §7.38.1). The values of the
// Variable tell which is which: the Property changes before every value that
// is 1 modulo 3.
func (p unitPeer) assertSemanticsChanged(t *testing.T) {
	requireAdapterOp(t, p.env, p.image, "subscribe")
	endpoint, srv := startGoServerWithOptions(t)
	ns := unitsNamespace(t, srv)
	level := ns.AddNewVariableStringNode("Units.Level", int32(0))
	ns.Objects().AddRef(level, id.HasComponent, true)
	prop := server.NewVariableNode(ua.NewStringNodeID(ns.ID(), "Units.Level.Scale"), "Scale", "0")
	if err := prop.SetAttribute(ua.AttributeIDAccessLevel, server.DataValueFromValue(byte(ua.AccessLevelTypeCurrentRead|ua.AccessLevelTypeCurrentWrite|ua.AccessLevelTypeSemanticChange))); err != nil {
		t.Fatalf("AccessLevel of the Property: %v", err)
	}
	ns.AddNode(prop)
	level.AddRef(prop, id.HasProperty, true)

	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for v := int32(1); ; v++ {
			select {
			case <-stop:
				return
			case <-time.After(400 * time.Millisecond):
			}
			if v%3 == 1 {
				if st := ns.SetAttribute(prop.ID(), ua.AttributeIDValue, server.DataValueFromValue(strconv.Itoa(int(v)))); st != ua.StatusOK {
					t.Errorf("set the Property: %v", st)
				}
			}
			if st := ns.SetAttribute(level.ID(), ua.AttributeIDValue, server.DataValueFromValue(v)); st != ua.StatusOK {
				t.Errorf("set the Variable: %v", st)
			}
		}
	}()
	defer func() { close(stop); <-stopped }()

	result := p.run(t, endpoint, "subscribe", "--node", unitsNodeID("Units.Level"),
		"--notifications", "9", "--timeout-ms", "20000", "--publishing-interval-ms", "200",
		"--sampling-interval-ms", "50", "--queue-size", "20")
	if !result.Success {
		t.Fatalf("subscribe: serviceResult=%s error=%s: %s", result.ServiceResult, result.Error, result.Results)
	}
	var items []struct {
		Notifications []struct {
			Value      int32         `json:"value"`
			StatusCode statusCodeObj `json:"statusCode"`
		} `json:"notifications"`
	}
	if err := json.Unmarshal(result.Results, &items); err != nil || len(items) != 1 || len(items[0].Notifications) < 9 {
		t.Fatalf("subscribe: %v: %s", err, result.Results)
	}
	// The first notification is the value at the creation of the item.
	seen := 0
	for _, n := range items[0].Notifications[1:] {
		got := n.StatusCode.Code&semanticsChanged != 0
		if want := n.Value%3 == 1; got != want {
			t.Errorf("value %d: %s, SemanticsChanged %t, want %t", n.Value, n.StatusCode, got, want)
		}
		if n.StatusCode.Code&0xFFFF0000 != 0 {
			t.Errorf("value %d: %s, want Good", n.Value, n.StatusCode)
		}
		if got {
			seen++
		}
	}
	if seen < 2 {
		t.Errorf("%d notifications with the SemanticsChanged bit in %+v", seen, items[0].Notifications)
	}
}

// assertFullArrayOnly: a Write with an IndexRange to a Variable whose
// AccessLevelEx has the WriteFullArrayOnly bit is refused with
// Bad_WriteNotSupported, a Write of the whole array is not (Part 3 §8.58,
// Part 4 §5.11.4.2).
func (p unitPeer) assertFullArrayOnly(t *testing.T) {
	requireAdapterOp(t, p.env, p.image, "write")
	endpoint, srv := startGoServerWithOptions(t)
	ns := unitsNamespace(t, srv)
	arr := ns.AddNewVariableStringNode("Units.FullArray", []int32{1, 2, 3, 4})
	ns.Objects().AddRef(arr, id.HasComponent, true)
	ex := ua.AccessLevelExTypeCurrentRead | ua.AccessLevelExTypeCurrentWrite | ua.AccessLevelExTypeWriteFullArrayOnly
	if err := arr.SetAttribute(ua.AttributeIDAccessLevelEx, server.DataValueFromValue(uint32(ex))); err != nil {
		t.Fatalf("AccessLevelEx: %v", err)
	}

	write := func(want ua.StatusCode, value string, args ...string) {
		t.Helper()
		result := p.run(t, endpoint, "write", append([]string{"--node", unitsNodeID("Units.FullArray"), "--type", "Int32[]", "--value", value}, args...)...)
		items := parseWriteResults(t, result.Results)
		if len(items) != 1 || !statusCodeIs(items[0].StatusCode, want) {
			t.Fatalf("write %s %v: serviceResult=%s error=%s results %+v, want %v", value, args, result.ServiceResult, result.Error, items, want)
		}
	}
	value := func() []int32 {
		v, _ := arr.Value().Value.Value().([]int32)
		return v
	}
	write(ua.StatusBadWriteNotSupported, "90,91", "--index-range", "1:2")
	if got := value(); !slices.Equal(got, []int32{1, 2, 3, 4}) {
		t.Fatalf("after the refused Write: %v", got)
	}
	write(ua.StatusOK, "5,6,7,8")
	if got := value(); !slices.Equal(got, []int32{5, 6, 7, 8}) {
		t.Fatalf("after the Write of the whole array: %v", got)
	}
}

// assertPublishQueue: the server queues the Publish requests of a peer client
// that keeps two of them, or more, outstanding (ConformanceUnit Subscription
// Publish Basic), and answers them.
func (p unitPeer) assertPublishQueue(t *testing.T) {
	requireAdapterOp(t, p.env, p.image, "subscribe")
	endpoint, srv := startGoServerWithOptions(t)
	ns := unitsNamespace(t, srv)
	c := dialClient(t, endpoint)

	// The node changes every 500 ms, so the requests wait in between.
	node := ns.AddNewVariableStringNode("Units.Slow", int32(0))
	ns.Objects().AddRef(node, id.HasComponent, true)
	ctx, cancel := context.WithCancel(t.Context())
	stopped := make(chan struct{})
	queued := uint32(0)
	go func() {
		defer close(stopped)
		for i := int32(1); ctx.Err() == nil; i++ {
			if i%10 == 0 {
				if st := ns.SetAttribute(node.ID(), ua.AttributeIDValue, server.DataValueFromValue(i)); st != ua.StatusOK {
					t.Errorf("set the Variable: %v", st)
				}
			}
			sessions, err := c.SessionDiagnostics(ctx)
			if err != nil && ctx.Err() == nil {
				t.Errorf("SessionDiagnostics: %v", err)
				return
			}
			for _, s := range sessions {
				queued = max(queued, s.CurrentPublishRequestsInQueue)
			}
			select {
			case <-ctx.Done():
			case <-time.After(50 * time.Millisecond):
			}
		}
	}()
	result := p.run(t, endpoint, "subscribe", "--node", unitsNodeID("Units.Slow"),
		"--notifications", "6", "--timeout-ms", "20000", "--publishing-interval-ms", "200", "--sampling-interval-ms", "50")
	cancel()
	<-stopped
	if !result.Success {
		t.Fatalf("subscribe: serviceResult=%s error=%s: %s", result.ServiceResult, result.Error, result.Results)
	}
	if queued < 2 {
		t.Errorf("%d Publish requests of the peer were queued at most, want 2 or more", queued)
	}
	t.Logf("%d Publish requests queued at most", queued)
}

// assertRolePermissions: the RolePermissions of a Variable (Part 3 §5.2.9,
// §8.55) let the Anonymous role browse it and the Operator role, which the
// user has, read and write it.
func (p unitPeer) assertRolePermissions(t *testing.T) {
	requireAdapterOp(t, p.env, p.image, "read")
	requireAdapterOp(t, p.env, p.image, "write")
	endpoint, srv := startGoServerWithOptions(t,
		server.Certificate(loadGoServerCert(t)),
		server.PrivateKey(loadGoServerKey(t)),
		server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt),
		server.EnableAuthMode(ua.UserTokenTypeUserName),
		server.AllowUsernameOnNone(),
		server.WithUsernameValidator(func(user, password string) error {
			if user == unitsUser && password == unitsPassword {
				return nil
			}
			return ua.StatusBadUserAccessDenied
		}),
		server.WithRoleMapper(func(tok ua.IdentityToken) []*ua.NodeID {
			if u, ok := tok.(*ua.UserNameIdentityToken); ok && u.UserName == unitsUser {
				return []*ua.NodeID{ua.RoleOperator.NodeID()}
			}
			return nil
		}))
	ns := unitsNamespace(t, srv)
	node := ns.AddNewVariableStringNode("Units.Roles", int32(7))
	ns.Objects().AddRef(node, id.HasComponent, true)
	if err := node.SetAttribute(ua.AttributeIDRolePermissions, server.DataValueFromValue([]*ua.ExtensionObject{
		ua.NewExtensionObject(&ua.RolePermissionType{RoleID: ua.RoleAnonymous.NodeID(), Permissions: ua.PermissionTypeBrowse}),
		ua.NewExtensionObject(&ua.RolePermissionType{RoleID: ua.RoleOperator.NodeID(),
			Permissions: ua.PermissionTypeBrowse | ua.PermissionTypeRead | ua.PermissionTypeWrite}),
	})); err != nil {
		t.Fatalf("RolePermissions: %v", err)
	}

	type runner func(*testing.T, string, string, ...string) adapterResult
	read := func(run runner, want ua.StatusCode, value string) {
		t.Helper()
		result := run(t, endpoint, "read", "--node", unitsNodeID("Units.Roles"))
		var items []diagnosticsReadResult
		if err := json.Unmarshal(result.Results, &items); err != nil || len(items) != 1 || !statusCodeIs(items[0].StatusCode, want) {
			t.Fatalf("read: serviceResult=%s error=%s results %s, want %v", result.ServiceResult, result.Error, result.Results, want)
		}
		if got := strings.TrimSpace(string(items[0].Value)); want == ua.StatusOK && got != value {
			t.Fatalf("read %s, want %s", got, value)
		}
	}
	write := func(run runner, want ua.StatusCode) {
		t.Helper()
		result := run(t, endpoint, "write", "--node", unitsNodeID("Units.Roles"), "--type", "Int32", "--value", "8")
		items := parseWriteResults(t, result.Results)
		if len(items) != 1 || !statusCodeIs(items[0].StatusCode, want) {
			t.Fatalf("write: serviceResult=%s error=%s results %+v, want %v", result.ServiceResult, result.Error, items, want)
		}
	}
	read(p.run, ua.StatusBadUserAccessDenied, "")
	write(p.run, ua.StatusBadUserAccessDenied)
	read(p.runAsUser, ua.StatusOK, "7")
	write(p.runAsUser, ua.StatusOK)
	read(p.runAsUser, ua.StatusOK, "8")
}

// assertDefaultCertificate: the certificate server.WithDefaultCertificate
// creates is an ApplicationInstanceCertificate the peer client accepts from
// its trust list, over Basic256Sha256 SignAndEncrypt (Part 6 §6.2.2,
// ConformanceUnit Security Default ApplicationInstance Certificate).
func assertDefaultCertificate(t *testing.T, imageEnv, defaultImage, clientPKIName string) {
	requireAdapterOp(t, imageEnv, defaultImage, "read")
	dir := t.TempDir()
	certFile := filepath.Join(dir, "own", "cert.pem")
	endpoint, _ := startGoServerWithOptions(t,
		server.ApplicationURI("urn:otfabric:go-opcua:interop:default-certificate"),
		server.WithDefaultCertificate(certFile, filepath.Join(dir, "private", "key.pem")),
		server.EnableSecurity("Basic256Sha256", ua.MessageSecurityModeSignAndEncrypt))
	trusted := func(file string) adapterResult {
		t.Helper()
		pem, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("certificate: %v", err)
		}
		// Readable for the user of the container.
		mount := filepath.Join(containerScratchDir(t), "trusted.pem")
		if err := os.WriteFile(mount, pem, 0o644); err != nil {
			t.Fatalf("trust list: %v", err)
		}
		pki := pkiDir(t)
		client := func(f string) string { return filepath.Join(pki, clientPKIName, f) }
		for _, f := range []string{client("cert.crt"), client("cert.key")} {
			if _, err := os.Stat(f); err != nil {
				capabilityUnavailable(t, "adapter client PKI file missing (%s): run certs/generate.sh first", f)
			}
		}
		raw, runErr := runClientContainer(t, []string{"run", "--rm",
			"--add-host=host.docker.internal:host-gateway",
			"-v", client("cert.crt") + ":/certs/cert.crt:ro",
			"-v", client("cert.key") + ":/certs/cert.key:ro",
			"-v", mount + ":/certs/trusted.pem:ro",
			getEnvOr(imageEnv, defaultImage),
			"client", "read", "--endpoint", strings.ReplaceAll(endpoint, "localhost", "host.docker.internal"),
			"--certificate", "/certs/cert.crt", "--private-key", "/certs/cert.key", "--trust-list", "/certs/trusted.pem",
			"--security-policy", "Basic256Sha256", "--security-mode", "SignAndEncrypt",
			"--node", unitsNodeID("Scalar.Int32")})
		result, err := parseAdapterOutput(raw)
		if err != nil {
			t.Fatalf("adapter client output: %v (run: %v): %s", err, runErr, raw)
		}
		return result
	}
	result := trusted(certFile)
	var items []diagnosticsReadResult
	if err := json.Unmarshal(result.Results, &items); err != nil || !result.Success || len(items) != 1 || string(items[0].Value) != "-123456789" {
		t.Fatalf("read with the default certificate trusted: %v serviceResult=%s error=%s: %s", err, result.ServiceResult, result.Error, result.Results)
	}
	// The test of the test: the CA of the test PKI did not issue it.
	if result := trusted(filepath.Join(pkiDir(t), "ca", "ca.crt")); result.Success {
		t.Error("the peer accepted the default certificate without trusting it")
	}
}

// TestGoServer_Open62541Client_Units: ConformanceUnits of the go-opcua server
// with the open62541 client.
func TestGoServer_Open62541Client_Units(t *testing.T) {
	p := unitPeer{env: open62541Env, image: defaultOpen62541Image, run: runOpen62541ClientResult, codec: true}
	t.Run("coverage/info.server-capabilities/open62541-client-to-go-server", p.assertServerCapabilities)
	t.Run("coverage/session.parallel/open62541-client-to-go-server", p.assertParallelSessions)
	t.Run("coverage/subscription.semantics-changed/open62541-client-to-go-server", p.assertSemanticsChanged)
	t.Run("coverage/write.full-array-only/open62541-client-to-go-server", p.assertFullArrayOnly)
	t.Run("coverage/subscription.server.publish-queue/open62541-client-to-go-server", p.assertPublishQueue)
	t.Run("coverage/security.role-permissions/open62541-client-to-go-server", p.assertRolePermissions)
	t.Run("coverage/info.views-folder/open62541-client-to-go-server", p.assertViewsFolder)
	t.Run("coverage/info.locations/open62541-client-to-go-server", p.assertLocations)
	t.Run("coverage/info.namespace-metadata/open62541-client-to-go-server", p.assertNamespaceMetadata)
	t.Run("coverage/info.custom-types/open62541-client-to-go-server", p.assertCustomTypes)
	t.Run("coverage/info.engineering-units/open62541-client-to-go-server", p.assertEngineeringUnits)
	t.Run("coverage/info.estimated-return-time/open62541-client-to-go-server", p.assertEstimatedReturnTime)
	t.Run("coverage/diagnostics.sampling-intervals/open62541-client-to-go-server", p.assertSamplingIntervals)
}

// TestGoServer_MiloClient_Units: ConformanceUnits of the go-opcua server with
// the Eclipse Milo client.
func TestGoServer_MiloClient_Units(t *testing.T) {
	p := unitPeer{env: miloEnv, image: defaultMiloImage, run: runMiloClientResult, codec: true}
	t.Run("coverage/info.server-capabilities/milo-client-to-go-server", p.assertServerCapabilities)
	t.Run("coverage/session.parallel/milo-client-to-go-server", p.assertParallelSessions)
	t.Run("coverage/subscription.semantics-changed/milo-client-to-go-server", p.assertSemanticsChanged)
	t.Run("coverage/write.full-array-only/milo-client-to-go-server", p.assertFullArrayOnly)
	t.Run("coverage/security.role-permissions/milo-client-to-go-server", p.assertRolePermissions)
	t.Run("coverage/info.views-folder/milo-client-to-go-server", p.assertViewsFolder)
	t.Run("coverage/info.locations/milo-client-to-go-server", p.assertLocations)
	t.Run("coverage/info.namespace-metadata/milo-client-to-go-server", p.assertNamespaceMetadata)
	t.Run("coverage/info.custom-types/milo-client-to-go-server", p.assertCustomTypes)
	t.Run("coverage/info.engineering-units/milo-client-to-go-server", p.assertEngineeringUnits)
	t.Run("coverage/info.estimated-return-time/milo-client-to-go-server", p.assertEstimatedReturnTime)
	t.Run("coverage/diagnostics.sampling-intervals/milo-client-to-go-server", p.assertSamplingIntervals)
}
