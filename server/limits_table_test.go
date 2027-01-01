// SPDX-License-Identifier: MIT

package server

import (
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// limitRow is a row of the tables of limits in docs/server-guide.md
// ("Capacities").
type limitRow struct {
	name, value, option, bounds, share, effect, counter string
}

// limitTables returns the rows of the tables of limits.
func limitTables(t *testing.T) map[string]limitRow {
	t.Helper()
	b, err := os.ReadFile("../docs/server-guide.md")
	require.NoError(t, err)
	rows := map[string]limitRow{}
	in := false
	for line := range strings.Lines(strings.ReplaceAll(string(b), "\r\n", "\n")) {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "| Limit | Default |"):
			in = true
			continue
		case !strings.HasPrefix(line, "|"):
			in = false
		}
		if !in || strings.HasPrefix(line, "|---") {
			continue
		}
		c := strings.Split(strings.Trim(line, "|"), "|")
		require.Len(t, c, 7, line)
		for i := range c {
			c[i] = strings.TrimSpace(c[i])
		}
		require.NotContains(t, rows, c[0], "a limit is in the table once")
		rows[c[0]] = limitRow{c[0], c[1], c[2], c[3], c[4], c[5], c[6]}
	}
	return rows
}

// value of a Default cell: a number, with a unit for bytes and seconds.
func limitValue(t *testing.T, cell string) float64 {
	t.Helper()
	n, unit, _ := strings.Cut(cell, " ")
	v, err := strconv.ParseFloat(n, 64)
	require.NoError(t, err, cell)
	scale, ok := map[string]float64{"": 1, "KiB": 1 << 10, "MiB": 1 << 20, "GiB": 1 << 30, "s": 1, "min": 60, "h": 3600}[unit]
	require.True(t, ok, "the unit of %q", cell)
	return v * scale
}

// limitsInForce are the defaults of the limits by the name of their row: what
// a server without options applies, or the constant of another package.
func limitsInForce(t *testing.T) map[string]float64 {
	cfg := &serverConfig{}
	rate, _ := cfg.handshakeLimits()
	audits, _ := cfg.unauthenticatedAuditLimits()
	src := sources{t: t, pkgs: map[string]*goPackage{}}
	return map[string]float64{
		"Connections":                                float64(cfg.connectionLimit()),
		"Connections of a source":                    float64(cfg.connectionSourceShare()),
		"Connections of a reverse connect target":    DefaultReverseConnectMaxConnections,
		"Connections in the handshake":               src.constant("uacp.maxHandshakes"),
		"Asymmetric cryptography, rate":              rate,
		"Audits before authentication":               float64(audits),
		"Response write timeout":                     defaultResponseWriteTimeout.Seconds(),
		"Chunks of an OpenSecureChannel message":     src.constant("uasc.maxOpenChunks"),
		"Partial messages":                           src.constant("uasc.maxOpenMessages"),
		"SecurityTokens":                             src.constant("uasc.maxServerTokens"),
		"Message":                                    src.constant("uacp.DefaultMaxMessageSize"),
		"Nesting":                                    src.constant("ua.MaxBinaryNestingDepth"),
		"Variant array":                              src.constant("ua.MaxVariantArrayLength"),
		"Requests read at a time, `opc.https`":       httpsMaxReaders,
		"Connections being refused":                  maxRefusing,
		"HTTP headers":                               httpsMaxHeaderBytes,
		"Requests of a channel":                      defaultMaxPendingResponses,
		"Requests in flight":                         float64(cfg.requestsInFlightLimit()),
		"Memory of the requests in flight":           float64(cfg.requestBytesInFlightLimit()),
		"Audit records of the requests in flight":    float64(cfg.auditsInFlightLimit()),
		"Operations of a request":                    float64(capabilities.OperationalLimits.MaxNodesPerRead),
		"Calls of value functions":                   maxValueCalls,
		"Filter elements":                            maxFilterElements,
		"SelectClauses":                              maxSelectClauses,
		"NodeTypes of a QueryFirst":                  maxQueryNodeTypes,
		"Comment of a condition Method":              maxCommentBytes,
		"Times of a HistoryRead":                     maxHistoryTimes,
		"Sessions with all their requests in flight": virtualChannelClients,
		"Targets of a browse path":                   maxPathTargets,
		"Nodes below a new Node":                     maxInstanceNodes,
		"URIs of the ServerArray":                    maxRemoteServers,

		"Sessions":                                       float64(cfg.sessionLimit()),
		"Sessions of a source":                           float64(cfg.sessionSourceShare()),
		"Sessions that are not activated":                float64(cfg.unactivatedSessionsPerChannelLimit()),
		"Subscriptions":                                  float64(cfg.subscriptionLimit()),
		"Subscriptions of a source":                      float64(cfg.subscriptionsPerSourceLimit()),
		"Subscriptions of a Session":                     float64(cfg.subscriptionsPerSessionLimit()),
		"Lifetime of a Subscription":                     cfg.subscriptionLifetimeLimit() / 1000,
		"Publish requests":                               float64(publishQueueSize(cfg.subscriptionsPerSessionLimit())),
		"Messages kept for Republish":                    2 * float64(publishQueueSize(cfg.subscriptionsPerSessionLimit())),
		"MonitoredItems":                                 float64(cfg.monitoredItemLimit()),
		"MonitoredItems of a source":                     float64(cfg.monitoredItemsPerSourceLimit()),
		"MonitoredItems of a Session":                    float64(cfg.monitoredItemsPerSessionLimit()),
		"MonitoredItems of a Subscription":               float64(cfg.monitoredItemsPerSubscriptionLimit()),
		"Triggering links":                               float64(cfg.triggeringLinksPerSubscriptionLimit()),
		"Queue of a data item":                           maxMonitoredItemQueueSize,
		"Queue of an event item":                         float64(maxEventQueueSize),
		"Queued fields of a Session":                     float64(cfg.queueBudget()),
		"Memory of the Subscriptions":                    float64(cfg.queuedBytesLimit()),
		"Memory of the Subscriptions of a source":        float64(cfg.queuedBytesPerSource()),
		"Notifications of a message":                     maxNotificationBytes,
		"Browse continuation points":                     float64(cfg.browseContinuationPointLimit()),
		"Query continuation points":                      float64(cfg.queryContinuationPointLimit()),
		"History continuation points":                    maxHistoryContinuationPoints,
		"Memory of the continuation points of a Session": defaultMaxContinuationPointBytesPerSession,
		"Memory of the continuation points":              defaultMaxContinuationPointBytes,
		"Memory of the continuation points of a source":  float64(cfg.continuationPointBytesPerSource()),
		"Failed ActivateSessions":                        maxFailedActivations,
		"StatusChangeNotifications":                      maxPendingStatusChanges,
		"Raw values of an AggregateFilter":               maxAggregateRaw,
		"Changes of the address space":                   journalMaxRecords,
		"SessionObserver calls":                          maxObserverCallsWaiting,

		"Handles of a file":                       defaultFileMaxHandles,
		"Handles of a source":                     float64(fileHandlesPerSource(0, defaultFileMaxHandles)),
		"TrustList":                               defaultMaxTrustListSize,
		"PubSubConfiguration file":                maxConfigFileSize,
		"`MemoryFile`":                            DefaultMemoryFileSize,
		"`MemoryDirectory`":                       DefaultMemoryDirectoryEntries,
		"History of a node":                       DefaultHistoryMaxBytes,
		"Events for the event history":            float64(recorderCapacity[classOrdinary]),
		"ConditionBranches":                       maxConditionBranches,
		"Registered servers":                      defaultMaxRegisteredServers,
		"Servers on the network":                  defaultMaxServersOnNetwork,
		"Ids reserved in the PubSubConfiguration": maxReservedIDs,
		"Roles":             DefaultMaxRoles,
		"Entries of a Role": DefaultMaxRoleEntries,

		"Applications of a GDS":                     src.constant("gdsserver.DefaultMaxApplications"),
		"Certificate requests of an application":    src.constant("gdsserver.DefaultMaxRequests"),
		"Certificates of an application":            src.constant("gdsserver.DefaultMaxCertificates"),
		"Text of an application record":             src.constant("gdsserver.maxStringLen"),
		"Query of the directory":                    src.constant("gdsserver.maxQueryWork"),
		"TrustList file":                            src.constant("gds.maxTrustListFile"),
		"Streams of a DataSetReader":                src.constant("pubsub.maxReaderStreams"),
		"DataSets waiting for a handler":            src.constant("pubsub.maxLaneDataSets"),
		"DataSets waiting for the ProcessingOffset": src.constant("pubsub.maxProcessing"),
		"Calls waiting for a TargetWriter":          src.constant("pubsub.maxWriteLane"),
		"Fields a DataSetMessage leaves out":        src.constant("pubsub.maxAbsentFields"),
		"Nonce records":                             src.constant("pubsub.maxNonceRecords"),
		"Sequence records":                          src.constant("pubsub.maxSequenceRecords"),
		"Discovery announcements":                   src.constant("pubsub.maxLimiterKeys"),
		"Action responses":                          src.constant("pubsub.maxActionResponses"),
		"Queued events of a DataSetWriter":          src.constant("pubsub.maxQueuedEvents"),
		"JSON decompression":                        src.constant("pubsub.DefaultJSONDecompressionLimit"),
		"Message of a broker":                       src.constant("mqtt.DefaultMaxMessageSize"),
		"Chunked NetworkMessages":                   src.constant("uadp.DefaultMaxPendingMessages"),
		"Actions at a time":                         src.constant("pubsub.defaultActionMaxConcurrent"),
	}
}

// TestLimitsTable: the tables of limits in the server guide have each limit of
// limitsInForce with its default, options that exist, every option of a limit,
// every kind of ResourceUsage.Rejected, and for each total the share of a
// client or the reason why there is none.
func TestLimitsTable(t *testing.T) {
	rows := limitTables(t)
	want := limitsInForce(t)
	src := sources{t: t, pkgs: map[string]*goPackage{}}
	code := regexp.MustCompile("`([^`]+)`")
	options := map[string]bool{}
	kinds := map[string]bool{}
	for name, r := range rows {
		v, ok := want[name]
		if !ok {
			t.Errorf("the limit %q is not checked: add it to limitsInForce", name)
			continue
		}
		if got := limitValue(t, r.value); math.Abs(got-v) > 0.01 {
			t.Errorf("%s: the default is %v, the table says %s", name, v, r.value)
		}
		require.NotEmpty(t, r.share, "%s: the share, or why there is none", name)
		require.NotEmpty(t, r.effect, name)
		for _, m := range code.FindAllStringSubmatch(r.option, -1) {
			require.True(t, src.exists(m[1]), "%s: the option %s does not exist", name, m[1])
			options[m[1]] = true
		}
		counters, _, _ := strings.Cut(r.counter, "gauge")
		for _, m := range code.FindAllStringSubmatch(counters, -1) {
			require.True(t, slices.Contains(limitKinds[:], LimitKind(m[1])), "%s: the counter %s does not exist", name, m[1])
			kinds[m[1]] = true
		}
	}
	for name := range want {
		require.Contains(t, rows, name, "a limit is not in the table")
	}
	for _, k := range limitKinds {
		require.True(t, kinds[string(k)], "the counter %s is in no row", k)
	}
	limit := regexp.MustCompile(`^(With)?.*(Max|PerSource|InFlight|OperationLimits|HandshakeRate|AuditRate|WriteTimeout)`)
	for _, name := range src.pkg("server").options {
		if limit.MatchString(name) && name != "ReverseConnectMaxRetryInterval" {
			require.True(t, options[name], "the option %s is in no row", name)
		}
	}
}

// goPackage is what the source of a package declares.
type goPackage struct {
	names   map[string]bool // N, or T.F for a field or method of a type
	values  map[string]ast.Expr
	options []string // the exported functions that return an option
}

// sources reads packages of the module, by their name.
type sources struct {
	t    *testing.T
	pkgs map[string]*goPackage
}

var sourceDirs = map[string]string{
	"server": ".", "ua": "../ua", "uacp": "../uacp", "uasc": "../uasc", "gds": "../gds", "gdsserver": "../gds/gdsserver",
	"pubsub": "../pubsub", "uadp": "../pubsub/uadp", "mqtt": "../pubsub/transport/mqtt", "transport": "../pubsub/transport",
}

func (s sources) pkg(name string) *goPackage {
	s.t.Helper()
	if p := s.pkgs[name]; p != nil {
		return p
	}
	require.Contains(s.t, sourceDirs, name)
	p := &goPackage{names: map[string]bool{}, values: map[string]ast.Expr{}}
	s.pkgs[name] = p
	files, err := filepath.Glob(filepath.Join(sourceDirs[name], "*.go"))
	require.NoError(s.t, err)
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.SkipObjectResolution)
		require.NoError(s.t, err)
		for _, d := range f.Decls {
			p.declare(d)
		}
	}
	return p
}

func (p *goPackage) declare(d ast.Decl) {
	switch d := d.(type) {
	case *ast.FuncDecl:
		if d.Recv != nil {
			typ := d.Recv.List[0].Type
			if ptr, ok := typ.(*ast.StarExpr); ok {
				typ = ptr.X
			}
			if id, ok := typ.(*ast.Ident); ok {
				p.names[id.Name+"."+d.Name.Name] = true
			}
			return
		}
		p.names[d.Name.Name] = true
		if r := d.Type.Results; d.Name.IsExported() && r != nil && len(r.List) == 1 {
			if id, ok := r.List[0].Type.(*ast.Ident); ok && strings.HasSuffix(id.Name, "Option") {
				p.options = append(p.options, d.Name.Name)
			}
		}
	case *ast.GenDecl:
		for _, sp := range d.Specs {
			switch sp := sp.(type) {
			case *ast.ValueSpec:
				for i, n := range sp.Names {
					p.names[n.Name] = true
					if i < len(sp.Values) {
						p.values[n.Name] = sp.Values[i]
					}
				}
			case *ast.TypeSpec:
				p.names[sp.Name.Name] = true
				if st, ok := sp.Type.(*ast.StructType); ok {
					for _, f := range st.Fields.List {
						for _, n := range f.Names {
							p.names[sp.Name.Name+"."+n.Name] = true
						}
					}
				}
			}
		}
	}
}

// exists reports whether name is declared: N or T.F of this package, or p.N or
// p.T.F of package p.
func (s sources) exists(name string) bool {
	if s.pkg("server").names[name] {
		return true
	}
	pkg, rest, ok := strings.Cut(name, ".")
	return ok && sourceDirs[pkg] != "" && s.pkg(pkg).names[rest]
}

// constant returns the value of the constant or variable name, p.N, whose
// initial value is a constant expression of its package.
func (s sources) constant(name string) float64 {
	s.t.Helper()
	pkg, n, _ := strings.Cut(name, ".")
	v, _ := constant.Float64Val(constant.ToFloat(s.eval(pkg, &ast.Ident{Name: n})))
	require.NotZero(s.t, v, name)
	return v
}

func (s sources) eval(pkg string, e ast.Expr) constant.Value {
	s.t.Helper()
	switch e := e.(type) {
	case *ast.BasicLit:
		return constant.MakeFromLiteral(e.Value, e.Kind, 0)
	case *ast.ParenExpr:
		return s.eval(pkg, e.X)
	case *ast.BinaryExpr:
		x, y := s.eval(pkg, e.X), s.eval(pkg, e.Y)
		if e.Op == token.SHL {
			n, ok := constant.Uint64Val(y)
			require.True(s.t, ok)
			return constant.Shift(x, e.Op, uint(n))
		}
		return constant.BinaryOp(x, e.Op, y)
	case *ast.Ident:
		v := s.pkg(pkg).values[e.Name]
		require.NotNil(s.t, v, "%s.%s has no value", pkg, e.Name)
		return s.eval(pkg, v)
	}
	require.Failf(s.t, "not a constant expression", "%s: %T", pkg, e)
	return nil
}
