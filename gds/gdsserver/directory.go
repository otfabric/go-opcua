// SPDX-License-Identifier: MIT

package gdsserver

import (
	"cmp"
	"context"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/otfabric/go-opcua/gds"
	"github.com/otfabric/go-opcua/gds/gdsmethod"
	"github.com/otfabric/go-opcua/internal/methodargs"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
)

// Limits of an ApplicationRecordDataType.
const (
	maxNames        = 16
	maxURLs         = 32
	maxCapabilities = 32
	maxStringLen    = 4096
)

func isNull(n *ua.NodeID) bool {
	return n == nil || (n.Namespace() == 0 && n.Type() == ua.NodeIDTypeTwoByte && n.IntID() == 0) ||
		(n.Namespace() == 0 && n.Type() == ua.NodeIDTypeNumeric && n.IntID() == 0)
}

// argRecord decodes the ApplicationRecordDataType argument (OPC 10000-12
// §6.5.5), the only input argument of RegisterApplication and
// UpdateApplication. The Call service checks that it is an
// ExtensionObject; an invalid one makes the result Bad_InvalidArgument
// (OPC 10000-4 §5.12.2.4, Table 61) with the inputArgumentResult of Table
// 62: Bad_TypeMismatch for a null ExtensionObject or a Structure of
// another DataType ("does not have the correct data type"),
// Bad_DecodingError for an ApplicationRecordDataType that "cannot be
// decoded".
func (g *GDS) argRecord(ctx context.Context, eo *ua.ExtensionObject) (*gds.ApplicationRecord, ua.StatusCode) {
	if eo == nil || eo.TypeID == nil || eo.TypeID.NodeID == nil || isNull(eo.TypeID.NodeID) || otherStructure(eo) {
		return nil, methodargs.Refuse(ctx, []ua.StatusCode{ua.StatusBadTypeMismatch})
	}
	r, err := gds.DecodeApplicationRecord(g.ns, eo)
	if err != nil {
		return nil, methodargs.Refuse(ctx, []ua.StatusCode{ua.StatusBadDecodingError})
	}
	return r, ua.StatusOK
}

// otherStructure reports an ExtensionObject that package ua decoded to a
// Structure it knows: none of namespace 0 is an ApplicationRecordDataType,
// whose body package ua keeps undecoded (or a program registered as
// *gds.ApplicationRecord).
func otherStructure(eo *ua.ExtensionObject) bool {
	switch eo.Value.(type) {
	case nil, []byte, *gds.ApplicationRecord:
		return false
	}
	return true
}

func absoluteURI(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme != "" && (u.Host != "" || u.Opaque != "" || u.Path != "")
}

func validString(s string) bool { return len(s) <= maxStringLen && utf8.ValidString(s) }

func validURI(s string) bool { return validString(s) && absoluteURI(s) }

// normalURI returns the form of a URI that a certificate of it has, whose URIs
// are parsed (RFC 3986 §6.2.2: the scheme in lower case, for example).
func normalURI(s string) string {
	u, err := url.Parse(s)
	if err != nil {
		return s
	}
	return u.String()
}

// isNormal tells whether a certificate has the URI as it is written. A record of
// another ApplicationUri, of an earlier version of the GDS, gets no certificate.
func isNormal(uri string) bool { return normalURI(uri) == uri }

// findLocked returns the applications whose ApplicationUri has the normal form
// of uri: first the one with the normal form itself, then those of earlier
// versions that have it written in another way.
func (g *GDS) findLocked(uri string) []*Application {
	uri = normalURI(uri)
	var out []*Application
	for id, n := range g.legacy {
		if n == uri {
			out = append(out, g.apps[id])
		}
	}
	slices.SortFunc(out, func(a, b *Application) int { return cmp.Compare(a.RecordID, b.RecordID) })
	if app := g.apps[g.byURI[uri]]; app != nil {
		out = slices.Insert(out, 0, app)
	}
	return out
}

// indexLocked makes app the application with its ID.
func (g *GDS) indexLocked(app *Application) {
	g.unindexLocked(app.ID)
	g.apps[app.ID] = app
	if uri := app.Record.ApplicationURI; isNormal(uri) {
		g.byURI[uri] = app.ID
	} else {
		g.legacy[app.ID] = normalURI(uri)
	}
}

// unindexLocked removes the application with the ID.
func (g *GDS) unindexLocked(id string) {
	if app := g.apps[id]; app != nil && g.byURI[app.Record.ApplicationURI] == id {
		delete(g.byURI, app.Record.ApplicationURI)
	}
	delete(g.legacy, id)
	delete(g.apps, id)
}

// validateRecord checks an ApplicationRecordDataType (Part 12 §6.6.4).
func validateRecord(r *gds.ApplicationRecord) ua.StatusCode {
	if !validURI(r.ApplicationURI) {
		return ua.StatusBadInvalidArgument
	}
	if r.ApplicationType > ua.ApplicationTypeDiscoveryServer {
		return ua.StatusBadInvalidArgument
	}
	if len(r.ApplicationNames) == 0 || len(r.ApplicationNames) > maxNames ||
		r.ApplicationNames[0] == nil || strings.TrimSpace(r.ApplicationNames[0].Text) == "" {
		return ua.StatusBadInvalidArgument
	}
	for _, n := range r.ApplicationNames {
		if n == nil || !validString(n.Text) || !validString(n.Locale) {
			return ua.StatusBadInvalidArgument
		}
	}
	if !validURI(r.ProductURI) {
		return ua.StatusBadInvalidArgument
	}
	if len(r.DiscoveryURLs) > maxURLs || len(r.ServerCapabilities) > maxCapabilities {
		return ua.StatusBadInvalidArgument
	}
	servers := 0
	for _, u := range r.DiscoveryURLs {
		if !validString(u) || !absoluteURI(strings.TrimPrefix(u, "rcp+")) {
			return ua.StatusBadInvalidArgument
		}
		if !strings.HasPrefix(u, "rcp+") {
			servers++
		}
	}
	if r.ApplicationType != ua.ApplicationTypeClient && servers == 0 {
		return ua.StatusBadInvalidArgument
	}
	for _, c := range r.ServerCapabilities {
		if c == "" || len(c) > 64 || !utf8.ValidString(c) {
			return ua.StatusBadInvalidArgument
		}
	}
	return ua.StatusOK
}

// recordOf returns the record of an application with its ApplicationId.
func (g *GDS) recordOf(app *Application) *gds.ApplicationRecord {
	r := cloneRecord(app.Record)
	r.ApplicationID = g.guidNode(app.ID)
	return r
}

// recordObject returns the ApplicationRecordDataType of an application.
func (g *GDS) recordObject(app *Application) (*ua.ExtensionObject, ua.StatusCode) {
	eo, err := gds.EncodeApplicationRecord(g.ns, g.recordOf(app))
	if err != nil {
		return nil, ua.StatusBadEncodingError
	}
	return eo, ua.StatusOK
}

// assignRecordIDs gives a record that is created or updated the identifiers of
// QueryApplications and, for every discovery URL, of QueryServers: "each time the
// GDS creates or updates an application record it shall assign a monotonically
// increasing identifier to the record" (OPC 10000-12 §6.5.10, §6.5.11).
func (a *Application) assignRecordIDs(meta *Meta) {
	a.RecordID = meta.NextRecordID
	meta.NextRecordID++
	a.EndpointIDs = make([]uint32, len(a.Record.DiscoveryURLs))
	for i := range a.EndpointIDs {
		a.EndpointIDs[i] = meta.NextRecordID
		meta.NextRecordID++
	}
}

// putApplicationLocked stores the application and the counters and makes
// them the state.
func (g *GDS) putApplicationLocked(ctx context.Context, app *Application, meta *Meta) ua.StatusCode {
	if meta != nil {
		if err := g.unlocked(ctx, func(ctx context.Context) error { return g.store.PutMeta(ctx, meta) }); err != nil {
			g.log.Warn("gds: storing the counters failed", "error", err)
			return ua.StatusBadInternalError
		}
		g.meta = meta
	}
	if err := g.unlocked(ctx, func(ctx context.Context) error { return g.store.PutApplication(ctx, app) }); err != nil {
		g.log.Warn("gds: storing the application failed", "error", err)
		return ua.StatusBadInternalError
	}
	g.indexLocked(app)
	return ua.StatusOK
}

// findApplications is FindApplications (OPC 10000-12 §6.5.4): any client
// may call it. An ApplicationUri that "is too long or not a valid URI" is
// Bad_InvalidArgument.
func (g *GDS) findApplications(ctx context.Context, _ *caller, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	var in gdsmethod.DirectoryTypeFindApplicationsInput
	if sc := methodargs.Unpack(ctx, gdsmethod.DirectoryTypeFindApplications, args, &in); sc != ua.StatusOK {
		return nil, sc
	}
	if !validURI(in.ApplicationURI) {
		return nil, methodargs.OutOfRange(ctx, ua.StatusBadInvalidArgument, gdsmethod.DirectoryTypeFindApplications, "ApplicationUri")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	out := []*ua.ExtensionObject{}
	for _, app := range g.findLocked(in.ApplicationURI) {
		eo, err := gds.EncodeApplicationRecord(g.ns, g.recordOf(app))
		if err != nil {
			return nil, ua.StatusBadEncodingError
		}
		out = append(out, eo)
	}
	o := gdsmethod.DirectoryTypeFindApplicationsOutput{Applications: out}
	return o.Pack(), ua.StatusOK
}

// registerApplication is RegisterApplication (OPC 10000-12 §6.5.6): the
// DiscoveryAdmin role is required. The ApplicationUri has the form a certificate
// of it has ("urn:a", not "URN:a"): another is Bad_InvalidArgument.
func (g *GDS) registerApplication(ctx context.Context, c *caller, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	if sc := c.channelCheck(false); sc != ua.StatusOK {
		return nil, sc
	}
	if !g.isDiscoveryAdmin(c) {
		return nil, ua.StatusBadUserAccessDenied
	}
	var in gdsmethod.DirectoryTypeRegisterApplicationInput
	if sc := methodargs.Unpack(ctx, gdsmethod.DirectoryTypeRegisterApplication, args, &in); sc != ua.StatusOK {
		return nil, sc
	}
	rec, sc := g.argRecord(ctx, in.Application)
	if sc != ua.StatusOK {
		return nil, sc
	}
	sc = validateRecord(rec)
	if sc == ua.StatusOK && !isNormal(rec.ApplicationURI) {
		sc = ua.StatusBadInvalidArgument
	}
	if sc := methodargs.OutOfRange(ctx, sc, gdsmethod.DirectoryTypeRegisterApplication, "Application"); sc != ua.StatusOK {
		return nil, sc
	}
	if sc := g.lockChange(ctx); sc != ua.StatusOK {
		return nil, sc
	}
	defer g.unlockChange()
	if len(g.findLocked(rec.ApplicationURI)) > 0 {
		return nil, ua.StatusBadEntryExists
	}
	if len(g.apps) >= g.cfg.MaxApplications {
		return nil, ua.StatusBadResourceUnavailable
	}
	rec = cloneRecord(rec)
	rec.ApplicationID = nil
	meta := cloneMeta(g.meta)
	app := &Application{ID: uuid.NewString(), Record: rec}
	app.assignRecordIDs(meta)
	if sc := g.putApplicationLocked(ctx, app, meta); sc != ua.StatusOK {
		return nil, sc
	}
	g.log.Info("gds: application registered", "application_uri", rec.ApplicationURI, "application_id", app.ID)
	out := gdsmethod.DirectoryTypeRegisterApplicationOutput{ApplicationID: g.guidNode(app.ID)}
	return out.Pack(), ua.StatusOK
}

// updateApplication is UpdateApplication (OPC 10000-12 §6.5.7): the
// DiscoveryAdmin role or the application itself, which may not change its
// ApplicationUri. The certificate requests of an application whose
// ApplicationUri changes are dropped.
func (g *GDS) updateApplication(ctx context.Context, c *caller, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	if sc := c.channelCheck(false); sc != ua.StatusOK {
		return nil, sc
	}
	var in gdsmethod.DirectoryTypeUpdateApplicationInput
	if sc := methodargs.Unpack(ctx, gdsmethod.DirectoryTypeUpdateApplication, args, &in); sc != ua.StatusOK {
		return nil, sc
	}
	rec, sc := g.argRecord(ctx, in.Application)
	if sc != ua.StatusOK {
		return nil, sc
	}
	if sc := g.lockChange(ctx); sc != ua.StatusOK {
		return nil, sc
	}
	defer g.unlockChange()
	admin := g.isDiscoveryAdmin(c)
	old, sc := g.authorizeAppLocked(c, g.guidOf(rec.ApplicationID), admin)
	if sc != ua.StatusOK {
		return nil, sc
	}
	if !admin && rec.ApplicationURI != old.Record.ApplicationURI {
		return nil, ua.StatusBadUserAccessDenied
	}
	changed := rec.ApplicationURI != old.Record.ApplicationURI
	sc = validateRecord(rec)
	if sc == ua.StatusOK && changed && !isNormal(rec.ApplicationURI) {
		sc = ua.StatusBadInvalidArgument
	}
	if sc := methodargs.OutOfRange(ctx, sc, gdsmethod.DirectoryTypeUpdateApplication, "Application"); sc != ua.StatusOK {
		return nil, sc
	}
	if changed && slices.ContainsFunc(g.findLocked(rec.ApplicationURI), func(a *Application) bool { return a.ID != old.ID }) {
		return nil, ua.StatusBadEntryExists
	}
	rec = cloneRecord(rec)
	rec.ApplicationID = nil
	app := cloneApplication(old)
	app.Record = rec
	if changed {
		// The certificate of a request has the ApplicationUri that was
		// checked and approved.
		if sc := g.dropRequestsLocked(ctx, old.ID); sc != ua.StatusOK {
			return nil, sc
		}
	}
	meta := cloneMeta(g.meta)
	app.assignRecordIDs(meta)
	if sc := g.putApplicationLocked(ctx, app, meta); sc != ua.StatusOK {
		return nil, sc
	}
	return nil, ua.StatusOK
}

// unregisterApplication is UnregisterApplication (OPC 10000-12 §6.5.8):
// the DiscoveryAdmin role or the application itself. The certificates the
// GDS issued to the application are revoked and its requests dropped.
func (g *GDS) unregisterApplication(ctx context.Context, c *caller, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	if sc := c.channelCheck(false); sc != ua.StatusOK {
		return nil, sc
	}
	var in gdsmethod.DirectoryTypeUnregisterApplicationInput
	if sc := methodargs.Unpack(ctx, gdsmethod.DirectoryTypeUnregisterApplication, args, &in); sc != ua.StatusOK {
		return nil, sc
	}
	if sc := g.lockChange(ctx); sc != ua.StatusOK {
		return nil, sc
	}
	defer g.unlockChange()
	app, sc := g.authorizeAppLocked(c, g.guidOf(in.ApplicationID), g.isDiscoveryAdmin(c))
	if sc != ua.StatusOK {
		return nil, sc
	}
	if sc := g.revokeLocked(ctx, app.Certificates...); sc != ua.StatusOK {
		return nil, sc
	}
	if sc := g.dropRequestsLocked(ctx, app.ID); sc != ua.StatusOK {
		return nil, sc
	}
	if err := g.unlocked(ctx, func(ctx context.Context) error { return g.store.DeleteApplication(ctx, app.ID) }); err != nil {
		g.log.Warn("gds: deleting the application failed", "error", err)
		return nil, ua.StatusBadInternalError
	}
	g.unindexLocked(app.ID)
	g.log.Info("gds: application unregistered", "application_uri", app.Record.ApplicationURI, "application_id", app.ID)
	return nil, ua.StatusOK
}

// dropRequestsLocked deletes the certificate requests of an application.
func (g *GDS) dropRequestsLocked(ctx context.Context, appID string) ua.StatusCode {
	for rid, r := range g.reqs {
		if r.ApplicationID != appID {
			continue
		}
		if err := g.unlocked(ctx, func(ctx context.Context) error { return g.store.DeleteRequest(ctx, rid) }); err != nil {
			g.log.Warn("gds: deleting a request failed", "error", err)
			return ua.StatusBadInternalError
		}
		delete(g.reqs, rid)
	}
	return ua.StatusOK
}

// getApplication is GetApplication (OPC 10000-12 §6.5.9): an
// authenticated user, an administrator or the application itself.
func (g *GDS) getApplication(ctx context.Context, c *caller, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	var in gdsmethod.DirectoryTypeGetApplicationInput
	if sc := methodargs.Unpack(ctx, gdsmethod.DirectoryTypeGetApplication, args, &in); sc != ua.StatusOK {
		return nil, sc
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	admin := c.hasRole(ua.RoleAuthenticatedUser.NodeID()) || g.isDiscoveryAdmin(c) || g.isCAAdmin(c)
	app, sc := g.authorizeAppLocked(c, g.guidOf(in.ApplicationID), admin)
	if sc != ua.StatusOK {
		return nil, sc
	}
	eo, sc := g.recordObject(app)
	if sc != ua.StatusOK {
		return nil, sc
	}
	out := gdsmethod.DirectoryTypeGetApplicationOutput{Application: eo}
	return out.Pack(), ua.StatusOK
}

// Bounds of a call of QueryApplications or QueryServers.
const (
	// maxQueryWork bounds what the patterns are compared with: the sum of
	// the length of the pattern times that of the text.
	maxQueryWork = 64 << 20
	// maxQueryBytes bounds the texts of the records in the result.
	maxQueryBytes = 8 << 20
)

// query is the filter of QueryApplications and QueryServers.
type query struct {
	name, uri, product *likePattern
	caps               []string
	// work and bytes are what is left of maxQueryWork and maxQueryBytes.
	work, bytes int
}

// newQuery returns the filter of a call of m, whose last argument, capsName,
// is caps. A pattern or a list of capabilities that is not valid is
// Bad_InvalidArgument.
func newQuery(ctx context.Context, m *uamethod.Method, name, uri, product, capsName string, caps []string) (*query, ua.StatusCode) {
	q := &query{caps: caps, bytes: maxQueryBytes}
	var bad []string
	for _, x := range []struct {
		p         **likePattern
		arg, text string
	}{{&q.name, "ApplicationName", name}, {&q.uri, "ApplicationUri", uri}, {&q.product, "ProductUri", product}} {
		if x.text == "" {
			continue
		}
		// The length is checked first: a pattern is compiled only when
		// it is within the limit of a string argument.
		if !validString(x.text) {
			bad = append(bad, x.arg)
			continue
		}
		p, err := compileLike(x.text)
		if err != nil {
			bad = append(bad, x.arg)
			continue
		}
		*x.p = p
	}
	if len(caps) > 1 && hasNA(caps) {
		bad = append(bad, capsName)
	}
	if bad != nil {
		return nil, methodargs.OutOfRange(ctx, ua.StatusBadInvalidArgument, m, bad...)
	}
	return q, ua.StatusOK
}

// hasNA tells whether ServerCapabilities include NA (OPC 10000-12 Annex D).
func hasNA(caps []string) bool {
	return slices.ContainsFunc(caps, func(c string) bool { return strings.EqualFold(c, "NA") })
}

// like matches a pattern, and takes the work from that of the query.
func (q *query) like(p *likePattern, s string) bool {
	if p == nil {
		return true
	}
	q.work -= p.size * (len(s) + 1)
	return q.work >= 0 && p.match(s)
}

// take takes the size of texts from that of the result.
func (q *query) take(texts ...string) {
	for _, s := range texts {
		q.bytes -= len(s)
	}
}

// exceeded tells whether the query has no work or size left: it has no result
// then, or ends before the record.
func (q *query) exceeded() bool { return q.work < 0 || q.bytes < 0 }

// match tells whether a query returns a record. The Methods "shall not return
// records with a ServerCapabilities that includes NA" (§6.5.10, §6.5.11).
func (q *query) match(r *gds.ApplicationRecord) bool {
	if hasNA(r.ServerCapabilities) {
		return false
	}
	name := ""
	if len(r.ApplicationNames) > 0 && r.ApplicationNames[0] != nil {
		name = r.ApplicationNames[0].Text
	}
	if !q.like(q.name, name) || !q.like(q.uri, r.ApplicationURI) || !q.like(q.product, r.ProductURI) {
		return false
	}
	for _, c := range q.caps {
		if !slices.Contains(r.ServerCapabilities, c) {
			return false
		}
	}
	return true
}

// snapshot returns the applications and the time of the last reset of the
// counters, for a query that does not hold up other calls: an Application does
// not change, it is replaced.
func (g *GDS) snapshot() ([]*Application, time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]*Application, 0, len(g.apps))
	for _, a := range g.apps {
		out = append(out, a)
	}
	return out, g.meta.CounterResetTime
}

// queryApplications is QueryApplications (OPC 10000-12 §6.5.10): any
// client. A call has a bound of work and size (maxQueryWork, maxQueryBytes): one
// with MaxRecordsToReturn gets the records up to it, and the NextRecordId to go
// on with; one without, which would take them for all, Bad_QueryTooComplex.
func (g *GDS) queryApplications(ctx context.Context, _ *caller, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	var in gdsmethod.DirectoryTypeQueryApplicationsInput
	if sc := methodargs.Unpack(ctx, gdsmethod.DirectoryTypeQueryApplications, args, &in); sc != ua.StatusOK {
		return nil, sc
	}
	start, maxRecords, appType := in.StartingRecordID, in.MaxRecordsToReturn, in.ApplicationType
	if appType > 3 {
		return nil, methodargs.OutOfRange(ctx, ua.StatusBadInvalidArgument, gdsmethod.DirectoryTypeQueryApplications, "ApplicationType")
	}
	q, sc := newQuery(ctx, gdsmethod.DirectoryTypeQueryApplications, in.ApplicationName, in.ApplicationURI, in.ProductURI, "Capabilities", in.Capabilities)
	if sc != ua.StatusOK {
		return nil, sc
	}
	q.work = g.queryWork
	apps, reset := g.snapshot()
	sort.Slice(apps, func(i, j int) bool { return apps[i].RecordID < apps[j].RecordID })
	descs := []*ua.ApplicationDescription{}
	var next, last, seen uint32
	for _, a := range apps {
		if a.RecordID <= start {
			continue
		}
		match := q.match(a.Record)
		t := a.Record.ApplicationType
		if appType == 1 && t == ua.ApplicationTypeClient ||
			appType == 2 && t != ua.ApplicationTypeClient && t != ua.ApplicationTypeClientAndServer {
			match = false
		}
		if match {
			if maxRecords != 0 && uint32(len(descs)) >= maxRecords {
				next = last
				break
			}
			q.take(a.Record.ApplicationURI, a.Record.ProductURI, a.Record.ApplicationNames[0].Text)
			q.take(a.Record.DiscoveryURLs...)
		}
		if q.exceeded() {
			if maxRecords == 0 || seen == 0 {
				return nil, ua.StatusBadQueryTooComplex
			}
			next = seen
			break
		}
		seen = a.RecordID
		if !match {
			continue
		}
		last = a.RecordID
		descs = append(descs, &ua.ApplicationDescription{
			ApplicationURI:  a.Record.ApplicationURI,
			ProductURI:      a.Record.ProductURI,
			ApplicationName: cloneLT(a.Record.ApplicationNames[0]),
			ApplicationType: t,
			DiscoveryURLs:   slices.Clone(a.Record.DiscoveryURLs),
		})
	}
	out := gdsmethod.DirectoryTypeQueryApplicationsOutput{LastCounterResetTime: reset, NextRecordID: next, Applications: descs}
	return out.Pack(), ua.StatusOK
}

// queryServers is QueryServers (OPC 10000-12 §6.5.11): any client. Every
// discovery URL of a server is one record. A call that exceeds its bound of work
// or size is Bad_QueryTooComplex: the result has no place for a part of them.
func (g *GDS) queryServers(ctx context.Context, _ *caller, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	var in gdsmethod.DirectoryTypeQueryServersInput
	if sc := methodargs.Unpack(ctx, gdsmethod.DirectoryTypeQueryServers, args, &in); sc != ua.StatusOK {
		return nil, sc
	}
	start, maxRecords := in.StartingRecordID, in.MaxRecordsToReturn
	q, sc := newQuery(ctx, gdsmethod.DirectoryTypeQueryServers, in.ApplicationName, in.ApplicationURI, in.ProductURI, "ServerCapabilities", in.ServerCapabilities)
	if sc != ua.StatusOK {
		return nil, sc
	}
	q.work = g.queryWork
	apps, reset := g.snapshot()
	type endpoint struct {
		app *Application
		i   int
	}
	var found []endpoint
	for _, a := range apps {
		if a.Record.ApplicationType == ua.ApplicationTypeClient || !slices.ContainsFunc(a.EndpointIDs, func(id uint32) bool { return id > start }) {
			continue
		}
		match := q.match(a.Record)
		if q.exceeded() {
			return nil, ua.StatusBadQueryTooComplex
		}
		if !match {
			continue
		}
		for i, u := range a.Record.DiscoveryURLs {
			if strings.HasPrefix(u, "rcp+") || i >= len(a.EndpointIDs) || a.EndpointIDs[i] <= start {
				continue
			}
			found = append(found, endpoint{a, i})
		}
	}
	id := func(e endpoint) uint32 { return e.app.EndpointIDs[e.i] }
	slices.SortFunc(found, func(a, b endpoint) int { return cmp.Compare(id(a), id(b)) })
	if maxRecords != 0 && uint32(len(found)) > maxRecords {
		found = found[:maxRecords]
	}
	// An empty array, not the null array, when no server matches.
	recs := make([]*ua.ServerOnNetwork, 0, len(found))
	for _, e := range found {
		r := e.app.Record
		q.take(r.ApplicationNames[0].Text, r.DiscoveryURLs[e.i])
		q.take(r.ServerCapabilities...)
		if q.exceeded() {
			return nil, ua.StatusBadQueryTooComplex
		}
		recs = append(recs, &ua.ServerOnNetwork{
			RecordID:           id(e),
			ServerName:         r.ApplicationNames[0].Text,
			DiscoveryURL:       r.DiscoveryURLs[e.i],
			ServerCapabilities: slices.Clone(r.ServerCapabilities),
		})
	}
	out := gdsmethod.DirectoryTypeQueryServersOutput{LastCounterResetTime: reset, Servers: recs}
	return out.Pack(), ua.StatusOK
}
