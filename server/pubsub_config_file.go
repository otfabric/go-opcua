// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"fmt"
	"maps"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/pubsub"
	pubsubsec "github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
)

const (
	// maxConfigFileSize bounds what a client may write to the
	// PubSubConfiguration file.
	maxConfigFileSize = 16 << 20
	// maxConfigRead is the most one Read returns (MaxByteStringLength).
	maxConfigRead = 1 << 20
	// maxConfigHandles bounds the open handles of the file.
	maxConfigHandles = 32
	// maxReservedIDs bounds the ids one session may hold through ReserveIds.
	maxReservedIDs = 1024
	// reservedIDMin starts the range of ids ReserveIds and CloseAndUpdate
	// assign (Part 14 §9.1.3.7.5).
	reservedIDMin = 0x8000
)

// configFile is the PubSubConfiguration object (Part 14 §9.1.3.7): a FileType
// holding the configuration of the runtime as a UABinaryFileDataType with a
// PubSubConfiguration2DataType Body. A client reads it, or writes a new one
// and applies element operations of it with CloseAndUpdate.
type configFile struct {
	m *pubsubModel
	// file are the handles of the file (OPC 10000-20 §4.2).
	file *FileObject

	mu       sync.Mutex
	reserved map[string]*idReservation // by SessionId

	// beforeReconcile, set by tests only, runs in applyLocked between
	// reading the configuration and applying the update.
	beforeReconcile func()

	modified atomic.Int64 // UnixNano
	obj      *Node
	nodes    []*ua.NodeID // Size, OpenCount, LastModifiedTime
}

// idReservation are the ids ReserveIds gave a session.
type idReservation struct {
	session *ua.NodeID
	groups  map[uint16]bool
	writers map[uint16]bool
}

// buildConfigFile represents the PubSubConfiguration object, if namespace 0
// has it.
func (m *pubsubModel) buildConfigFile() {
	s := m.s
	obj := s.ownNode(id.PublishSubscribePubSubConfiguration)
	if obj == nil {
		return
	}
	f := &configFile{m: m, obj: obj, reserved: map[string]*idReservation{}}
	f.modified.Store(time.Now().UnixNano())
	// Part 14 §9.1.3.7.1: Open takes Read, Write + EraseExisting and
	// Read + Write only; what a client writes is applied by CloseAndUpdate.
	f.file, _ = s.NewFile(FileConfig{ // the configuration is valid
		Backend: &SnapshotFile{
			Content:      func(context.Context) ([]byte, error) { return f.content() },
			MaxSize:      maxConfigFileSize,
			SizeExceeded: ua.StatusBadResourceUnavailable,
		},
		Writable:            true,
		Modes:               []ua.OpenFileMode{fileModeRead, fileModeRead | fileModeWrite, fileModeWrite | fileModeEraseExisting},
		MaxByteStringLength: maxConfigRead,
		MaxHandles:          maxConfigHandles,
		OnChange:            f.changed,
	})
	m.file = f
	s.ps.version.CompareAndSwap(0, versionTime(time.Now()))
	set := func(nid uint32, v ValueFunc, dynamic bool) {
		if n := s.ownNode(nid); n != nil {
			n.mu.Lock()
			n.setValueFuncLocked(v, n.appVal)
			n.mu.Unlock()
			if dynamic {
				f.nodes = append(f.nodes, n.ID())
			}
		}
	}
	set(id.PublishSubscribePubSubConfigurationSize, func() *ua.DataValue {
		b, err := f.content()
		if err != nil {
			return badValue(ua.StatusBadInternalError)
		}
		return DataValueFromValue(uint64(len(b)))
	}, true)
	set(id.PublishSubscribePubSubConfigurationOpenCount, func() *ua.DataValue {
		return DataValueFromValue(uint16(f.file.OpenCount()))
	}, true)
	set(id.PublishSubscribePubSubConfigurationLastModifiedTime, func() *ua.DataValue {
		return DataValueFromValue(time.Unix(0, f.modified.Load()).UTC())
	}, true)
	set(id.PublishSubscribeConfigurationVersion, func() *ua.DataValue {
		return DataValueFromValue(s.ps.version.Load())
	}, true)
	set(id.PublishSubscribeDefaultSecurityKeyServices, func() *ua.DataValue {
		return DataValueFromValue(eos(f.m.s.pubsubTop().services))
	}, true)
	set(id.PublishSubscribeConfigurationProperties, func() *ua.DataValue {
		return DataValueFromValue(eos(redactProperties(f.m.s.pubsubTop().props)))
	}, true)
	set(id.PublishSubscribePubSubConfigurationWritable, static(true), false)
	set(id.PublishSubscribePubSubConfigurationUserWritable, static(true), false)
	set(id.PublishSubscribePubSubConfigurationMaxByteStringLength, static(uint32(maxConfigRead)), false)

	for _, x := range []struct {
		name   string
		method uint32
		h      func(context.Context, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode)
	}{
		{"Open", id.PublishSubscribePubSubConfigurationOpen, f.fileMethod("Open")},
		{"Close", id.PublishSubscribePubSubConfigurationClose, f.fileMethod("Close")},
		{"Read", id.PublishSubscribePubSubConfigurationRead, f.fileMethod("Read")},
		{"Write", id.PublishSubscribePubSubConfigurationWrite, f.fileMethod("Write")},
		{"GetPosition", id.PublishSubscribePubSubConfigurationGetPosition, f.fileMethod("GetPosition")},
		{"SetPosition", id.PublishSubscribePubSubConfigurationSetPosition, f.fileMethod("SetPosition")},
		{"ReserveIds", id.PublishSubscribePubSubConfigurationReserveIDs, f.reserveIDs},
		{"CloseAndUpdate", id.PublishSubscribePubSubConfigurationCloseAndUpdate, f.closeAndUpdate},
	} {
		s.addMethodRef(obj, x.method)
		mid := ua.NewNumericNodeID(0, x.method)
		h := m.method(x.name, x.h)
		switch x.name {
		case "Open", "Read", "Write", "CloseAndUpdate":
			h = m.method(x.name, encryptedOnly(x.h))
		case "Close":
			h = m.sessionOnly(x.h)
		}
		switch x.name {
		case "ReserveIds", "CloseAndUpdate":
			s.registerAuditedModuleMethod(obj.ID(), mid, h, withoutSecretProperties)
		default:
			f.file.registerFileMethod(obj.ID(), mid, x.name, h, methodModule)
		}
	}
}

// encryptedOnly wraps a Method of the file that the secrets of the configuration
// pass through, or that leads to one: Read returns them and Write takes them,
// Open gives the handle of both, so that a client learns it before it sends any,
// and CloseAndUpdate applies what was written. The properties of the components,
// such as the password of a broker, are in the file in clear: they "may contain
// information that should not be visible outside the configuration tools and
// PubSub applications" (Part 14 §6.2.2). That the channel has to be encrypted
// (channelsec.Security.Encrypted) is the policy of this library: §9.1.3.7.1
// defines the access through FileType and has no such requirement. It is checked
// in each call: the Session may have another channel since Open. Close,
// GetPosition, SetPosition and ReserveIds have no secrets.
func encryptedOnly(f pubsubHandler) pubsubHandler {
	return func(ctx context.Context, obj *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		if sc := requireEncryption(ctx, sksCaller(ctx)); sc != ua.StatusOK {
			return nil, sc
		}
		return f(ctx, obj, args)
	}
}

// content returns the file as a client reads it: the configuration of the
// runtime, without a change that is in progress, the top-level fields, and the SecurityGroups and push targets of
// the SKS, in a UABinaryFileDataType.
func (f *configFile) content() ([]byte, error) {
	cfg := f.m.rt.StandingConfiguration()
	uris := f.m.s.NamespaceURIs()
	body := &ua.PubSubConfiguration2DataType{
		PublishedDataSets: cfg.PublishedDataSets,
		Connections:       cfg.Connections,
		Enabled:           cfg.Enabled,
		// "the Client should open the file with Read + Write (0x03), read
		// the file, compare the version information and then write the
		// changes" (§9.1.3.7.1).
		ConfigurationVersion: f.m.s.ps.version.Load(),
	}
	f.m.s.pubsubTop().fill(body)
	// Left out, not redacted: a null value in a file that is written deletes
	// the key, and a key it does not have stays.
	body.ConfigurationProperties = shownProperties(body.ConfigurationProperties)
	sks := f.m.s.sksContent()
	body.SecurityGroups, body.PubSubKeyPushTargets = sks.groups, sks.targets
	return ua.Encode(&ua.UABinaryFileDataType{
		Namespaces: uris,
		Body:       ua.MustVariant(ua.NewExtensionObject(body)),
	})
}

// changed notifies the monitored items of the file's properties.
func (f *configFile) changed() {
	for _, n := range f.nodes {
		f.m.s.notifyLater(n)
	}
}

func sessionOf(ctx context.Context) *ua.NodeID {
	if c, ok := callerOf(ctx); ok {
		return c.SessionID
	}
	return nil
}

// fileMethod returns a Method of FileType of the file.
func (f *configFile) fileMethod(name string) func(context.Context, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	h := f.file.Method(name)
	return func(ctx context.Context, obj *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		return h(ctx, obj, nil, args)
	}
}

// pruneLocked forgets the reservations of sessions that are closed: they
// are valid for the session only (Part 14 §9.1.3.7.5).
func (f *configFile) pruneLocked() {
	for k, r := range f.reserved {
		if !f.m.s.sb.hasID(r.session) {
			delete(f.reserved, k)
		}
	}
}

// usedIDs returns the WriterGroupIds and DataSetWriterIds of a
// configuration and of all reservations.
func (f *configFile) usedIDsLocked(conns []*ua.PubSubConnectionDataType) (groups, writers map[uint16]bool) {
	groups, writers = map[uint16]bool{}, map[uint16]bool{}
	for _, c := range conns {
		if c == nil {
			continue
		}
		for _, g := range c.WriterGroups {
			if g == nil {
				continue
			}
			groups[g.WriterGroupID] = true
			for _, w := range g.DataSetWriters {
				if w != nil {
					writers[w.DataSetWriterID] = true
				}
			}
		}
	}
	for _, r := range f.reserved {
		for x := range r.groups {
			groups[x] = true
		}
		for x := range r.writers {
			writers[x] = true
		}
	}
	return groups, writers
}

// allocID returns an id of the range for internal assignment that used does
// not have and marks it used.
func allocID(used map[uint16]bool) (uint16, bool) {
	for x := uint32(reservedIDMin); x <= 0xffff; x++ {
		if !used[uint16(x)] {
			used[uint16(x)] = true
			return uint16(x), true
		}
	}
	return 0, false
}

func (f *configFile) reserveIDs(ctx context.Context, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	in, sc := unpackArguments[uamethod.PubSubConfigurationTypeReserveIDsInput](ctx, uamethod.PubSubConfigurationTypeReserveIDs, args)
	if sc != ua.StatusOK {
		return nil, sc
	}
	r, sc := f.reserve(ctx, in.TransportProfileURI, in.NumReqWriterGroupIDs, in.NumReqDataSetWriterIDs)
	if sc != ua.StatusOK {
		return nil, sc
	}
	out := uamethod.PubSubConfigurationTypeReserveIDsOutput{
		DefaultPublisherID: r.DefaultPublisherID,
		WriterGroupIDs:     r.WriterGroupIDs,
		DataSetWriterIDs:   r.DataSetWriterIDs,
	}
	return out.Pack(), ua.StatusOK
}

// reserve reserves ng WriterGroupIds and nw DataSetWriterIds for the
// session of ctx (Part 14 §9.1.3.7.5), and returns "the default PublisherId of the
// Server for the requested TransportProfileUri". It runs in the PubSub transaction:
// the ids it reserves are neither used nor reserved (§9.1.3.7.5), so it
// must not read the configuration while a CloseAndUpdate assigns ids that
// it has not applied yet. The lock order is ps.txn, then f.mu.
func (f *configFile) reserve(ctx context.Context, profile string, ng, nw uint16) (*PubSubIDReservation, ua.StatusCode) {
	sess := sessionOf(ctx)
	if sess == nil {
		return nil, ua.StatusBadSessionIDInvalid
	}
	if sc := f.m.s.beginPubSubCall(ctx); sc != ua.StatusOK {
		return nil, sc
	}
	defer f.m.s.ps.txn.end()
	cfg := f.m.rt.Configuration()
	// Only reserve adds ids, in the transaction: the count checked here does
	// not grow until f.mu is taken again.
	f.mu.Lock()
	f.pruneLocked()
	over := f.reservedCountLocked(sess)+int(ng)+int(nw) > maxReservedIDs
	f.mu.Unlock()
	if over {
		return nil, ua.StatusBadResourceUnavailable
	}
	// The hook is asked without f.mu: it is application code.
	heldG, heldW := map[uint16]bool{}, map[uint16]bool{}
	if f.m.s.heldPubSubIDs(heldG, heldW) {
		return nil, ua.StatusBadResourceUnavailable
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	r := f.reserved[sess.String()]
	if r == nil {
		r = &idReservation{session: sess, groups: map[uint16]bool{}, writers: map[uint16]bool{}}
	}
	usedG, usedW := f.usedIDsLocked(cfg.Connections)
	maps.Copy(usedG, heldG)
	maps.Copy(usedW, heldW)
	take := func(n uint16, used map[uint16]bool) ([]uint16, bool) {
		out := make([]uint16, 0, n)
		for range n {
			x, ok := allocID(used)
			if !ok {
				return nil, false
			}
			out = append(out, x)
		}
		return out, true
	}
	gs, ok1 := take(ng, usedG)
	ws, ok2 := take(nw, usedW)
	if !ok1 || !ok2 {
		return nil, ua.StatusBadResourceUnavailable
	}
	for _, x := range gs {
		r.groups[x] = true
	}
	for _, x := range ws {
		r.writers[x] = true
	}
	f.reserved[sess.String()] = r
	return &PubSubIDReservation{DefaultPublisherID: f.m.rt.DefaultPublisherID(profile), WriterGroupIDs: gs, DataSetWriterIDs: ws}, ua.StatusOK
}

// reservedCountLocked is the number of ids reserved for sess.
func (f *configFile) reservedCountLocked(sess *ua.NodeID) int {
	r := f.reserved[sess.String()]
	if r == nil {
		return 0
	}
	return len(r.groups) + len(r.writers)
}

// reservedElsewhere returns the ids that other Sessions than the one of ctx have
// reserved: "The reserved IDs can only be used for configuration modifications
// through the same Session" (Part 14 §9.1.3.7.5). An id of the configuration is
// not reserved any more. The caller holds the PubSub transaction.
func (f *configFile) reservedElsewhere(ctx context.Context) (groups, writers map[uint16]bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pruneLocked()
	if len(f.reserved) == 0 {
		return nil, nil
	}
	f.releaseUsedLocked(f.m.rt.Configuration().Connections)
	groups, writers = map[uint16]bool{}, map[uint16]bool{}
	sess := sessionOf(ctx)
	for _, r := range f.reserved {
		if r.session.Equal(sess) {
			continue
		}
		maps.Copy(groups, r.groups)
		maps.Copy(writers, r.writers)
	}
	return groups, writers
}

// checkReserved refuses WriterGroups of a connection with an id, their own or that
// of a DataSetWriter, that another Session has reserved.
func (m *pubsubModel) checkReserved(ctx context.Context, conn string, gs ...*ua.WriterGroupDataType) ua.StatusCode {
	if m.file == nil {
		return ua.StatusOK
	}
	groups, writers := m.file.reservedElsewhere(ctx)
	for _, g := range gs {
		if g == nil {
			continue
		}
		if groups[g.WriterGroupID] {
			return m.refused("a Method", reservedGroup(conn, g))
		}
		for _, w := range g.DataSetWriters {
			if w != nil && writers[w.DataSetWriterID] {
				return m.refused("a Method", reservedWriter(conn, g.Name, w))
			}
		}
	}
	return ua.StatusOK
}

func reservedGroup(conn string, g *ua.WriterGroupDataType) error {
	return &pubsub.ConfigError{Path: fmt.Sprintf("connection %q: writer group %q", conn, g.Name),
		Msg: fmt.Sprintf("WriterGroupId %d is reserved by another Session", g.WriterGroupID)}
}

func reservedWriter(conn, group string, w *ua.DataSetWriterDataType) error {
	return &pubsub.ConfigError{Path: fmt.Sprintf("connection %q: writer group %q: writer %q", conn, group, w.Name),
		Msg: fmt.Sprintf("DataSetWriterId %d is reserved by another Session", w.DataSetWriterID)}
}

// refused logs why a change of the configuration is refused, of which the caller
// gets the StatusCode only.
func (m *pubsubModel) refused(what string, err error) ua.StatusCode {
	m.s.cfg.logger.Warn("pubsub: a change of the configuration was refused", "by", what, "error", err)
	return statusOf(err)
}

// releaseUsed ends the reservations of the ids of the configuration: one "is only
// valid until the ID is used in the configuration" (Part 14 §9.1.3.7.5).
func (f *configFile) releaseUsed(conns []*ua.PubSubConnectionDataType) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.releaseUsedLocked(conns)
}

func (f *configFile) releaseUsedLocked(conns []*ua.PubSubConnectionDataType) {
	for _, c := range conns {
		for _, g := range c.WriterGroups {
			for _, r := range f.reserved {
				delete(r.groups, g.WriterGroupID)
			}
			for _, w := range g.DataSetWriters {
				for _, r := range f.reserved {
					delete(r.writers, w.DataSetWriterID)
				}
			}
		}
	}
}

func (f *configFile) closeAndUpdate(ctx context.Context, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	defer f.m.s.ps.sks.Load().limitLog()() // after the locks
	if sc := f.m.s.beginPubSubCall(ctx); sc != ua.StatusOK {
		return nil, sc
	}
	defer f.m.s.ps.txn.end()

	// The handle stays open when the arguments or what was written are
	// refused: the client may close it, or write again.
	in, sc := unpackArguments[uamethod.PubSubConfigurationTypeCloseAndUpdateInput](ctx, uamethod.PubSubConfigurationTypeCloseAndUpdate, args)
	if sc != ua.StatusOK {
		return nil, sc
	}
	require, refs := in.RequireCompleteUpdate, in.ConfigurationReferences
	var file *ua.PubSubConfiguration2DataType
	_, sc = f.file.CloseAndTake(ctx, in.FileHandle, func(b []byte) ua.StatusCode {
		var sc ua.StatusCode
		if file, sc = decodeConfigFile(b); sc != ua.StatusOK {
			return sc
		}
		if len(refs) == 0 {
			return ua.StatusBadNothingToDo
		}
		return ua.StatusOK
	})
	if sc != ua.StatusOK {
		// "The file handle is not valid."
		return nil, fileHandleStatus(ctx, sc, uamethod.PubSubConfigurationTypeCloseAndUpdate)
	}
	if !validKeyServices(file.DefaultSecurityKeyServices, f.m.s.pubsubTop().services) {
		return nil, ua.StatusBadConfigurationError
	}
	u, sc := f.applyLocked(ctx, file, require, refs, true)
	if sc != ua.StatusOK {
		return nil, sc
	}
	out := uamethod.PubSubConfigurationTypeCloseAndUpdateOutput{
		ChangesApplied:       u.ChangesApplied,
		ReferencesResults:    u.ReferenceResults,
		ConfigurationObjects: u.ConfigurationObjects,
	}
	if u.ChangesApplied {
		out.ConfigurationValues = u.ConfigurationValues
		if out.ConfigurationValues == nil {
			out.ConfigurationValues = []*ua.PubSubConfigurationValueDataType{}
		}
	}
	return out.Pack(), ua.StatusOK
}

// applyLocked applies file as CloseAndUpdate does (Part 14 §9.1.3.7.6); fromFile
// is set for a file a client wrote, whose SecurityKeyServices are checked.
// The caller holds the PubSub transaction (pubsubState.txn).
func (f *configFile) applyLocked(ctx context.Context, file *ua.PubSubConfiguration2DataType, require bool, refs []*ua.PubSubConfigurationRefDataType, fromFile bool) (*PubSubConfigurationUpdate, ua.StatusCode) {
	if st := f.m.checkConnectionTargets(ctx, file.Connections...); st != ua.StatusOK {
		return nil, st
	}

	defer f.m.s.beginPubSubChange()()
	old := f.m.rt.Configuration()
	f.mu.Lock()
	usedG, usedW := f.usedIDsLocked(old.Connections)
	f.mu.Unlock()
	f.m.s.heldPubSubIDs(usedG, usedW)
	u := newConfigUpdate(file, old, f.m.rt.DefaultPublisherID, usedG, usedW)
	u.fromFile = fromFile
	u.authorize = func(d *ua.PublishedDataSetDataType) ua.StatusCode { return f.m.checkPublishedDataSet(ctx, d) }
	u.authorizeReader = func(r *ua.DataSetReaderDataType) ua.StatusCode { return f.m.checkReaderTargets(ctx, r) }
	u.otherGroups, u.otherWriters = f.reservedElsewhere(ctx)
	u.sks = f.newSKSUpdate(ctx)
	u.m = f.m
	oldTop := f.m.s.pubsubTop()
	top := oldTop.merge(file)
	u.services = top.services
	results := u.run(refs)
	applied := (u.changed || top != oldTop) && (!require || !u.failed)
	if applied && !sameKeyServices(top.services, oldTop.services) {
		if sc := u.mayReach(u.defaultKeyServed()); sc != ua.StatusOK {
			return nil, sc
		}
	}
	if applied && top != oldTop {
		// What the references do not change may conflict with the new
		// DefaultSecurityKeyServices.
		if err := checkKeyServiceUses(u.cfg, top.services); err != nil {
			return nil, f.m.refused("CloseAndUpdate", err)
		}
	}
	created := map[pubsub.ComponentID]bool{}
	if f.beforeReconcile != nil {
		f.beforeReconcile()
	}
	var moved []PubSubComponentMove
	var commit, undoSKS func() error
	var sksErr error
	var sks *sksContent
	sksBefore := f.m.s.sksContent()
	if applied {
		if err := f.prepareLocked(u); err != nil {
			return nil, statusOf(err)
		}
		if u.sks != nil && u.sks.changed {
			if err := u.sks.check(); err != nil {
				return nil, pubsubsec.StatusCode(err)
			}
			sks = u.sks.content()
			// Last, as only its undo is not the same as if it had not been: the
			// keys of a SecurityGroup that was removed are gone.
			commit = func() error {
				sksErr = f.m.s.commitSKS(u.sks, sks, func() (err error) {
					undoSKS, err = u.sks.commit()
					return err
				})
				return sksErr
			}
		}
		ids := f.m.s.componentsByPath()
		if err := f.m.s.withKeyServices(top, func() error {
			return reconcilePubSubRecord(f.m.rt, u.cfg, func(id pubsub.ComponentID) { created[id] = true })
		}); err != nil {
			f.m.s.cfg.logger.Warn("pubsub: CloseAndUpdate failed, restoring the configuration", "error", err)
			f.m.s.undoPubSub("before the CloseAndUpdate", old, oldTop)
			return nil, statusOf(err)
		}
		moved = movesBetween(ids, f.m.s.componentsByPath(), u.removed)
		if err := f.m.s.topChanged(top, &PubSubChange{Context: ctx, Before: old, Moved: moved, top: commit != nil, applied: true, sks: sks, commit: commit}, ids); err != nil {
			if sksErr != nil {
				return nil, pubsubsec.StatusCode(sksErr)
			}
			return nil, statusOf(err)
		}
		f.modified.Store(time.Now().UnixNano())
		go f.changed()
	}
	var objs []*ua.NodeID
	for _, p := range u.paths {
		objs = append(objs, f.nodeOfPath(applied, p))
	}
	r := &PubSubConfigurationUpdate{ChangesApplied: applied, ReferenceResults: results, ConfigurationObjects: objs, f: f}
	if applied {
		r.ConfigurationValues, r.created, r.Moved = u.values, created, moved
		r.before, r.after = old, f.m.rt.Configuration()
		r.topBefore, r.topAfter, r.sks, r.sksBefore, r.undoSKS = oldTop, top, u.sks, sksBefore, undoSKS
	}
	return r, ua.StatusOK
}

// prepareLocked reports whether the configuration and the GroupVersions of the
// update u can have their versions, before anything is changed.
func (f *configFile) prepareLocked(u *configUpdate) error {
	if err := f.m.s.checkPubSubVersion(lastPubSubVersion); err != nil {
		return err
	}
	return f.m.rt.CheckGroupVersions(u.cfg)
}

// commitSKS commits a change of SecurityGroups and push targets. If it fails, the
// stores of the Security Key Service may have it: they are written again until
// they have what the service has. After it the file has content. The caller
// holds the PubSub transaction.
func (s *Server) commitSKS(x *sksUpdate, content *sksContent, commit func() error) error {
	err := commit()
	if err == nil {
		x.h.keep(content)
	}
	s.ps.settleSKS = nil
	if err != nil && x.settle() != nil {
		s.ps.settleSKS = x.settle
	}
	return err
}

// decodeConfigFile decodes what a client wrote.
func decodeConfigFile(b []byte) (*ua.PubSubConfiguration2DataType, ua.StatusCode) {
	var fd ua.UABinaryFileDataType
	if _, err := ua.Decode(b, &fd); err != nil || fd.Body == nil {
		return nil, ua.StatusBadTypeMismatch
	}
	eo, ok := fd.Body.Value().(*ua.ExtensionObject)
	if !ok || eo == nil {
		return nil, ua.StatusBadTypeMismatch
	}
	cfg, ok := eo.Value.(*ua.PubSubConfiguration2DataType)
	if !ok || cfg == nil {
		return nil, ua.StatusBadTypeMismatch
	}
	return cfg, ua.StatusOK
}
