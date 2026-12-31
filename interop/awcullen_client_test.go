//go:build interop

// SPDX-License-Identifier: MIT

// awcullen client → go-opcua server: discovery, session, view, attribute, method
// and subscription services, and the secured endpoints. The capabilities
// asserted with helpers shared by all peers are in awcullen_peer_test.go.
//
// The rows browse.next-release, browse.result-mask, browse.filtering,
// read.timestamps, write.batch, write.encoding-mask and
// session.verify-server-endpoints of this direction are unverified in the
// ledger: the client command of the adapter has no flag for them.

package interop

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// awcullenRead is an item of the results of the read command.
type awcullenRead struct {
	StatusCode      statusCodeObj   `json:"statusCode"`
	DataType        string          `json:"dataType"`
	Value           json.RawMessage `json:"value"`
	SourceTimestamp string          `json:"sourceTimestamp"`
}

// awcullenReadNode reads the Value of a node of the interop namespace.
func awcullenReadNode(t *testing.T, endpoint, name string, args ...string) awcullenRead {
	t.Helper()
	r := runAwcullenClient(t, endpoint, "read", append([]string{"--node", awcullenNode(name)}, args...)...)
	return awcullenItems[awcullenRead](t, r, 1)[0]
}

// requireAwcullenValue compares the JSON value got with want, a matrix flattened.
func requireAwcullenValue(t *testing.T, what string, got json.RawMessage, want string) {
	t.Helper()
	var gotV, wantV any
	if err := json.Unmarshal(got, &gotV); err != nil {
		t.Fatalf("%s: value %s: %v", what, got, err)
	}
	if err := json.Unmarshal([]byte(want), &wantV); err != nil {
		t.Fatalf("%s: expected value %s: %v", what, want, err)
	}
	if !reflect.DeepEqual(flattenJSON(gotV), flattenJSON(wantV)) {
		t.Errorf("%s: %s, want %s", what, got, want)
	}
}

// awcullenGoServerValues are the values of the go-opcua test server
// (startGoServer) in the JSON encoding of CONTAINER_CONTRACT §7.
var awcullenGoServerValues = []struct{ node, dataType, value string }{
	{"Scalar.Boolean", "Boolean", `true`},
	{"Scalar.SByte", "SByte", `-100`},
	{"Scalar.Byte", "Byte", `200`},
	{"Scalar.Int16", "Int16", `-12345`},
	{"Scalar.UInt16", "UInt16", `54321`},
	{"Scalar.Int32", "Int32", `-123456789`},
	{"Scalar.UInt32", "UInt32", `3234567890`},
	{"Scalar.Int64", "Int64", `"-1234567890123456789"`},
	{"Scalar.UInt64", "UInt64", `"12345678901234567890"`},
	{"Scalar.Float", "Float", `12.5`},
	{"Scalar.Double", "Double", `-12345.6789`},
	{"Scalar.String", "String", `"OPC UA \u2013 \u517c\u5bb9\u6027 \u2013 \u0394"`},
	{"Array.Empty", "Int32", `[]`},
	{"Array.Int32", "Int32", `[0, 1, -1, 2147483647, -2147483648, -123456789]`},
	{"Array.String", "String", `["alpha", "beta", "OPC UA \u2013 \u517c\u5bb9\u6027", ""]`},
	{"Array.ByteString", "ByteString", `["AQID", "BAUG"]`},
	{"Array.Boolean", "Boolean", `[true, false, true]`},
	{"Array.Double", "Double", `[0.0, 1.5, -1.5, 3.141592653589793]`},
	{"Array.Matrix2D", "Double", `[1.1, 2.2, 3.3, 4.4, 5.5, 6.6]`},
}

func TestGoServer_AwcullenClient_Browse(t *testing.T) {
	requireAwcullenImage(t)
	endpoint := startGoServer(t)
	folder := "nsu=" + interopNamespaceURI + ";i=" + strconv.Itoa(id.ObjectsFolder)
	names := func(t *testing.T, node string, args ...string) map[string]bool {
		return parseBrowseNames(t, runAwcullenClient(t, endpoint, "browse", append([]string{"--node", node}, args...)...).Results)
	}
	requireNames := func(t *testing.T, got map[string]bool, want ...string) {
		t.Helper()
		for _, w := range want {
			if !got[w] {
				t.Errorf("%s is not among the references: %v", w, setKeys(got))
			}
		}
	}

	t.Run("coverage/browse.objects/awcullen-client-to-go-server", func(t *testing.T) {
		requireNames(t, names(t, "i="+strconv.Itoa(id.ObjectsFolder)), "Server")
	})
	t.Run("coverage/browse.namespace/awcullen-client-to-go-server", func(t *testing.T) {
		requireNames(t, names(t, folder), "Scalar.Int32", "Scalar.Boolean", "Dynamic.Counter", "Array.Int32", "Access.ReadWrite")
	})
	t.Run("coverage/browse.scalars-folder/awcullen-client-to-go-server", func(t *testing.T) {
		got := names(t, folder)
		for _, v := range awcullenGoServerValues {
			requireNames(t, got, v.node)
		}
	})
	t.Run("coverage/browse.next/awcullen-client-to-go-server", func(t *testing.T) {
		// Every reference of one Browse arrives in pages of three too.
		if all, paged := names(t, folder), names(t, folder, "--max-refs", "3"); len(all) <= 3 || !reflect.DeepEqual(paged, all) {
			t.Errorf("pages of 3: %v, want the references of one Browse %v", setKeys(paged), setKeys(all))
		}
	})
}

func TestGoServer_AwcullenClient_Read(t *testing.T) {
	requireAwcullenImage(t)
	endpoint := startGoServer(t)
	compare := func(t *testing.T, prefix string) {
		for _, want := range awcullenGoServerValues {
			if !strings.HasPrefix(want.node, prefix) {
				continue
			}
			got := awcullenReadNode(t, endpoint, want.node)
			if got.DataType != want.dataType {
				t.Errorf("%s: dataType %q, want %q", want.node, got.DataType, want.dataType)
			}
			requireAwcullenValue(t, want.node, got.Value, want.value)
		}
	}

	t.Run("coverage/session.connect/awcullen-client-to-go-server", func(t *testing.T) {
		requireAwcullenValue(t, "Scalar.Int32", awcullenReadNode(t, endpoint, "Scalar.Int32").Value, "-123456789")
	})
	t.Run("coverage/session.namespace/awcullen-client-to-go-server", func(t *testing.T) {
		// The adapter resolves the NamespaceUri of --node with the NamespaceArray
		// of the server.
		requireAwcullenValue(t, "Scalar.Int16", awcullenReadNode(t, endpoint, "Scalar.Int16").Value, "-12345")
		if r := runAwcullenClientResult(t, endpoint, "read", "--node", "nsu=urn:opcua-interop:no-such-namespace;s=Scalar.Int16"); r.Success {
			t.Errorf("a read in an unknown namespace succeeded: %s", r.Results)
		}
	})
	t.Run("coverage/read.scalar/awcullen-client-to-go-server", func(t *testing.T) { compare(t, "Scalar.") })
	t.Run("coverage/read.array/awcullen-client-to-go-server", func(t *testing.T) { compare(t, "Array.") })
	t.Run("coverage/read.batch/awcullen-client-to-go-server", func(t *testing.T) {
		r := runAwcullenClient(t, endpoint, "read", "--node", awcullenNode("Scalar.Boolean"), "--node", awcullenNode("Scalar.Int32"), "--node", awcullenNode("Scalar.Double"))
		items := awcullenItems[awcullenRead](t, r, 3)
		for i, want := range []string{"true", "-123456789", "-12345.6789"} {
			requireAwcullenValue(t, "item "+strconv.Itoa(i), items[i].Value, want)
		}
	})
	t.Run("coverage/read.dynamic/awcullen-client-to-go-server", func(t *testing.T) {
		counter := func() int64 {
			raw := awcullenReadNode(t, endpoint, "Dynamic.Counter").Value
			n, err := strconv.ParseInt(strings.Trim(string(raw), `"`), 10, 64)
			if err != nil {
				t.Fatalf("Dynamic.Counter = %s: %v", raw, err)
			}
			return n
		}
		first := counter()
		awaitDiscovery(t, "Dynamic.Counter to advance", func() bool { return counter() > first })
	})
	t.Run("coverage/read.index-range/awcullen-client-to-go-server", func(t *testing.T) {
		requireAwcullenValue(t, "Array.Int32[1:2]", awcullenReadNode(t, endpoint, "Array.Int32", "--index-range", "1:2").Value, "[1, -1]")
		// Part 4 §7.27: no data in the range.
		for _, tc := range [][2]string{{"Array.Int32", "100:101"}, {"Scalar.Int32", "0:1"}} {
			requireAwcullenRefused(t, runAwcullenClientResult(t, endpoint, "read", "--node", awcullenNode(tc[0]), "--index-range", tc[1]), ua.StatusBadIndexRangeNoData)
		}
	})
	t.Run("coverage/read.invalid-node/awcullen-client-to-go-server", func(t *testing.T) {
		unknown := awcullenNode("DoesNotExist")
		requireAwcullenRefused(t, runAwcullenClientResult(t, endpoint, "read", "--node", unknown), ua.StatusBadNodeIDUnknown)
		requireAwcullenRefused(t, runAwcullenClientResult(t, endpoint, "write", "--node", unknown, "--type", "Int32", "--value", "1"), ua.StatusBadNodeIDUnknown)
		requireAwcullenRefused(t, runAwcullenClientResult(t, endpoint, "browse", "--node", unknown), ua.StatusBadNodeIDUnknown)
	})
	t.Run("coverage/datavalue.timestamps/awcullen-client-to-go-server", func(t *testing.T) {
		got := awcullenReadNode(t, endpoint, "DataValues.GoodWithTimestamps")
		requireAwcullenValue(t, "DataValues.GoodWithTimestamps", got.Value, "3.14159")
		if got.SourceTimestamp == "" {
			t.Error("no sourceTimestamp")
		}
	})
	t.Run("coverage/datavalue.uncertain/awcullen-client-to-go-server", func(t *testing.T) {
		r := runAwcullenClientResult(t, endpoint, "read", "--node", awcullenNode("DataValues.Uncertain"))
		if got := awcullenItems[awcullenRead](t, r, 1)[0].StatusCode; !statusCodeIs(got, ua.StatusUncertainInitialValue) || got.Severity != "Uncertain" {
			t.Errorf("DataValues.Uncertain: %s severity %s, want UncertainInitialValue", got, got.Severity)
		}
	})
	t.Run("coverage/access.write-only/awcullen-client-to-go-server", func(t *testing.T) {
		requireAwcullenRefused(t, runAwcullenClientResult(t, endpoint, "read", "--node", awcullenNode("Access.WriteOnly")), ua.StatusBadNotReadable)
	})
}

func TestGoServer_AwcullenClient_Write(t *testing.T) {
	requireAwcullenImage(t)
	endpoint := startGoServer(t)
	write := func(t *testing.T, node, typ, value string, args ...string) adapterResult {
		return runAwcullenClientResult(t, endpoint, "write", append([]string{"--node", awcullenNode(node), "--type", typ, "--value", value}, args...)...)
	}

	t.Run("coverage/write.value/awcullen-client-to-go-server", func(t *testing.T) {
		for _, w := range []struct{ node, typ, value, want string }{
			{"Access.ReadWrite", "Int32", "6666", `6666`},
			{"Scalar.Boolean", "Boolean", "false", `false`},
			{"Scalar.Float", "Float", "99.5", `99.5`},
			{"Scalar.String", "String", "interop-write-test", `"interop-write-test"`},
			{"Array.Int32", "Int32[]", "4,5,6", `[4, 5, 6]`},
		} {
			if r := write(t, w.node, w.typ, w.value); !r.Success {
				t.Errorf("Write %s: %s %s", w.node, r.ServiceResult, r.Error)
				continue
			}
			requireAwcullenValue(t, w.node, awcullenReadNode(t, endpoint, w.node).Value, w.want)
		}
		// An IndexRange replaces the elements it names (Part 4 §7.27).
		if r := write(t, "Array.Int32", "Int32[]", "90,91", "--index-range", "1:2"); !r.Success {
			t.Fatalf("Write Array.Int32[1:2]: %s %s", r.ServiceResult, r.Error)
		}
		requireAwcullenValue(t, "Array.Int32", awcullenReadNode(t, endpoint, "Array.Int32").Value, `[4, 90, 91]`)
	})
	t.Run("coverage/write.type-mismatch/awcullen-client-to-go-server", func(t *testing.T) {
		for _, tc := range [][3]string{{"Scalar.Int32", "String", "hello"}, {"Scalar.Int32", "Int64", "99"}, {"Scalar.Int32", "Int32[]", "1,2,3"}, {"Array.Int32", "Int32", "7"}} {
			requireAwcullenRefused(t, write(t, tc[0], tc[1], tc[2]), ua.StatusBadTypeMismatch)
		}
	})
	t.Run("coverage/access.read-only/awcullen-client-to-go-server", func(t *testing.T) {
		requireAwcullenRefused(t, write(t, "Access.ReadOnly", "String", "should-fail"), ua.StatusBadNotWritable)
	})
}

func TestGoServer_AwcullenClient_CallMethod(t *testing.T) {
	requireAwcullenImage(t)
	endpoint := startGoServer(t)
	call := func(t *testing.T, object, method string, inputs ...string) adapterResult {
		args := []string{"--object", awcullenNode(object), "--method", awcullenNode(method)}
		for _, in := range inputs {
			args = append(args, "--input", in)
		}
		return runAwcullenClientResult(t, endpoint, "call", args...)
	}

	t.Run("coverage/method.call/awcullen-client-to-go-server", func(t *testing.T) {
		for _, tc := range []struct {
			method string
			inputs []string
			want   string
		}{
			{"Methods.Add", []string{"Int32:3", "Int32:4"}, `[7]`},
			{"Methods.Multiply", []string{"Double:3.0", "Double:4.0"}, `[12]`},
			{"Methods.Echo", []string{"String:hello"}, `["hello"]`},
			{"Methods.NoArguments", nil, `[true]`},
			{"Methods.MultipleOutputs", []string{"Int32:7"}, `[14, "7"]`},
		} {
			r := call(t, "Methods", tc.method, tc.inputs...)
			if !r.Success {
				t.Errorf("%s: %s %s", tc.method, r.ServiceResult, r.Error)
				continue
			}
			out := awcullenItems[struct {
				OutputArguments json.RawMessage `json:"outputArguments"`
			}](t, r, 1)[0].OutputArguments
			requireAwcullenValue(t, tc.method, out, tc.want)
		}
		r := call(t, "Methods", "Methods.Fail")
		if got := awcullenItems[awcullenItemStatus](t, r, 1)[0].StatusCode; r.Success || got.Severity != "Bad" {
			t.Errorf("Methods.Fail: %s, want a Bad status", got)
		}
	})
	t.Run("coverage/method.validation/awcullen-client-to-go-server", func(t *testing.T) {
		// Part 4 §5.12.2.4, Tables 61 and 62.
		requireAwcullenRefused(t, call(t, "Methods", "Methods.Add"), ua.StatusBadArgumentsMissing)
		requireAwcullenRefused(t, call(t, "Methods", "Methods.NoArguments", "Int32:5"), ua.StatusBadTooManyArguments)
		requireAwcullenRefused(t, call(t, "Methods", "Methods.Add", "String:a", "String:b"), ua.StatusBadInvalidArgument)
		requireAwcullenRefused(t, call(t, "Methods", "Methods.DoesNotExist"), ua.StatusBadMethodInvalid)
	})
}

func TestGoServer_AwcullenClient_Subscribe(t *testing.T) {
	requireAwcullenImage(t)
	endpoint := startGoServer(t)
	subscribe := func(t *testing.T, args ...string) []int64 {
		t.Helper()
		r := runAwcullenClient(t, endpoint, "subscribe", append([]string{"--node", awcullenNode("Dynamic.Counter"), "--sampling-interval-ms", "100", "--timeout-ms", "20000"}, args...)...)
		return parseNotificationValues(t, awcullenItems[struct {
			Notifications json.RawMessage `json:"notifications"`
		}](t, r, 1)[0].Notifications)
	}

	t.Run("coverage/subscription.data-change/awcullen-client-to-go-server", func(t *testing.T) {
		got := subscribe(t, "--notifications", "4", "--publishing-interval-ms", "300")
		if len(got) != 4 {
			t.Fatalf("%d notifications, want 4: %v", len(got), got)
		}
		for i := 1; i < len(got); i++ {
			if got[i] <= got[i-1] {
				t.Errorf("Dynamic.Counter: %v, want increasing values", got)
			}
		}
	})
	t.Run("coverage/subscription.queue-window/awcullen-client-to-go-server", func(t *testing.T) {
		// The first notification may hold the initial value alone; the last
		// three of the seven values are then those of one full queue. Part 4
		// §7.21 discardOldest: true keeps the newest values, which are
		// consecutive; false replaces the last value with the newest one.
		window := func(discardOldest string) []int64 {
			got := subscribe(t, "--notifications", "7", "--queue-size", "3", "--discard-oldest", discardOldest, "--publishing-interval-ms", "2000")
			if len(got) != 7 {
				t.Fatalf("%d notifications, want 7: %v", len(got), got)
			}
			t.Logf("discardOldest=%s: %v", discardOldest, got)
			return got
		}
		requireQueueWindows(t, window("true"), true)
		requireQueueWindows(t, window("false"), false)
	})
}

// requireQueueWindows finds a full window of a queue of three in got, the values
// of Dynamic.Counter in the order of their arrival: with discardOldest three
// consecutive values after a gap, else a gap before the third one.
func requireQueueWindows(t *testing.T, got []int64, discardOldest bool) {
	t.Helper()
	for i := 1; i+2 < len(got); i++ {
		a, b, c := got[i], got[i+1], got[i+2]
		if discardOldest && a > got[i-1]+1 && b == a+1 && c == b+1 {
			return
		}
		if !discardOldest && a == got[i-1]+1 && b == a+1 && c > b+1 {
			return
		}
	}
	t.Errorf("discardOldest %v: %v has no window of a queue of 3", discardOldest, got)
}

func TestGoServer_AwcullenClient_SecurityPolicies(t *testing.T) {
	requireAwcullenImage(t)
	endpoint := startSecureGoServer(t)
	check := func(policy, mode string) func(*testing.T) {
		return func(t *testing.T) {
			r := runSecureAdapterClientResult(t, awcullenEnv, defaultAwcullenImage, awcullenClientPKI, endpoint, "read", policy, mode, "--node", awcullenNode("Scalar.Int32"))
			requireAdapterReadInt32(t, r, "42")
		}
	}
	t.Run("coverage/security.basic256sha256.sign/awcullen-client-to-go-server", check("Basic256Sha256", "Sign"))
	t.Run("coverage/security.basic256sha256.sign-encrypt/awcullen-client-to-go-server", check("Basic256Sha256", "SignAndEncrypt"))
	t.Run("coverage/security.aes128.sign-encrypt/awcullen-client-to-go-server", check("Aes128_Sha256_RsaOaep", "SignAndEncrypt"))
	t.Run("coverage/security.aes256.sign-encrypt/awcullen-client-to-go-server", check("Aes256_Sha256_RsaPss", "SignAndEncrypt"))
}

func TestGoServer_AwcullenClient_ApplicationCertificates(t *testing.T) {
	requireAwcullenImage(t)
	endpoint := startTrustGoServer(t)
	read := func(t *testing.T, identity string) adapterResult {
		return runSecureAdapterClientResult(t, awcullenEnv, defaultAwcullenImage, identity, endpoint, "read", "Basic256Sha256", "SignAndEncrypt", "--node", awcullenNode("Scalar.Int32"))
	}
	t.Run("coverage/security.cert.trusted/awcullen-client-to-go-server", func(t *testing.T) {
		requireAdapterReadInt32(t, read(t, awcullenClientPKI), "42")
	})
	t.Run("coverage/security.cert.untrusted/awcullen-client-to-go-server", func(t *testing.T) {
		r := read(t, "untrusted")
		if r.Success || !isCertRejectedServiceResult(r.ServiceResult) {
			t.Fatalf("the untrusted certificate: success %v, %s %s, want a certificate or SecureChannel refusal", r.Success, r.ServiceResult, r.Error)
		}
		t.Logf("refused: %s", r.ServiceResult)
	})
}

// TestGoServer_AwcullenClient_WrongCA: the awcullen client, which validates the
// chain of the server certificate against --trust-list, refuses the go-opcua
// server when the list does not have the CA that issued its certificate, and
// accepts it when it has.
func TestGoServer_AwcullenClient_WrongCA(t *testing.T) {
	requireAwcullenImage(t)
	endpoint := startTrustGoServer(t)
	pki := pkiDir(t)
	read := func(trusted string) adapterResult {
		return runTrustingClient(t, awcullenEnv, defaultAwcullenImage, filepath.Join(pki, awcullenClientPKI), trusted, endpoint, "read", "--node", awcullenNode("Scalar.Int32"))
	}
	requireAdapterReadInt32(t, read(filepath.Join(pki, "ca", "ca.crt")), "42")
	if r := read(filepath.Join(pki, "untrusted", "cert.crt")); r.Success || !isCertRejectedServiceResult(r.ServiceResult) {
		t.Errorf("a trust list of another CA: success %v, %s %s, want BadCertificateUntrusted", r.Success, r.ServiceResult, r.Error)
	}
}

func TestGoServer_AwcullenClient_Username(t *testing.T) {
	requireAwcullenImage(t)
	endpoint := startSecureGoServer(t)
	read := func(t *testing.T, password string) adapterResult {
		return runSecureAdapterClientResult(t, awcullenEnv, defaultAwcullenImage, awcullenClientPKI, endpoint, "read", "Basic256Sha256", "SignAndEncrypt",
			"--username", "test-user", "--password", password, "--node", awcullenNode("Scalar.Int32"))
	}
	t.Run("coverage/security.username.valid/awcullen-client-to-go-server", func(t *testing.T) {
		requireAdapterReadInt32(t, read(t, "test-password"), "42")
	})
	t.Run("coverage/security.username.invalid/awcullen-client-to-go-server", func(t *testing.T) {
		if r := read(t, "wrong-password"); r.Success || !isIdentityRejectedServiceResult(r.ServiceResult.Name) {
			t.Fatalf("a wrong password: success %v, %s %s, want BadUserAccessDenied or BadIdentityTokenRejected", r.Success, r.ServiceResult, r.Error)
		}
	})
}

func TestGoServer_AwcullenClient_X509UserToken(t *testing.T) {
	requireAdapterClientFeature(t, awcullenEnv, defaultAwcullenImage, "x509-user-token")
	endpoint := startX509UserGoServer(t)
	read := func(t *testing.T, policy, user string) adapterResult {
		pki := pkiDir(t)
		return runSecureAdapterClientResultWith(t, awcullenEnv, defaultAwcullenImage, awcullenClientPKI, []string{
			"-v", filepath.Join(pki, user, "cert.crt") + ":/certs/user.crt:ro",
			"-v", filepath.Join(pki, user, "cert.key") + ":/certs/user.key:ro",
		}, endpoint, "read", policy, "SignAndEncrypt",
			"--user-certificate", "/certs/user.crt", "--user-private-key", "/certs/user.key", "--node", awcullenNode("Scalar.Int32"))
	}
	t.Run("coverage/security.x509-user-token.valid/awcullen-client-to-go-server", func(t *testing.T) {
		for _, policy := range x509UserPolicies {
			requireAdapterReadInt32(t, read(t, policy, "consumer"), "-123456789")
		}
	})
	t.Run("coverage/security.x509-user-token.untrusted/awcullen-client-to-go-server", func(t *testing.T) {
		if r := read(t, "Basic256Sha256", "untrusted"); r.Success || !isIdentityRejectedServiceResult(r.ServiceResult.Name) {
			t.Fatalf("an untrusted user certificate: success %v, %s %s, want BadIdentityTokenRejected or BadUserAccessDenied", r.Success, r.ServiceResult, r.Error)
		}
	})
}
