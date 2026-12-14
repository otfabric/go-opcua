// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/methodargs"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
	"github.com/otfabric/go-opcua/uapolicy"
)

// TrustListConfig configures a TrustList object served by
// [Server.ServeTrustList].
type TrustListConfig struct {
	// Load returns the trust list the object serves (all four lists). It
	// is called for every Open, OpenWithMasks and change and must not
	// return nil.
	Load func() *ua.TrustListDataType

	// Authorize decides whether the caller may call a method of the object:
	// the method name ("Open", "OpenWithMasks", "Read", "Close",
	// "CloseAndUpdate", "AddCertificate", ...). write reports a call that
	// opens the file for writing or changes the trust list. It returns
	// ua.StatusOK to allow the call, otherwise the Bad status the call fails
	// with; a status that is neither StatusOK nor Bad refuses with
	// Bad_UserAccessDenied. It gets a copy of the caller. nil allows every
	// call of a session.
	Authorize func(ctx context.Context, caller *MethodCaller, method string, write bool) ua.StatusCode

	// Update, if set, makes the trust list writable: it is called with the
	// complete new trust list (SpecifiedLists TrustListMasksAll) that
	// CloseAndUpdate, AddCertificate or RemoveCertificate made, after the
	// list was validated. The change takes effect when it returns
	// ua.StatusOK; CloseAndUpdate then reports applyChangesRequired false.
	// nil makes the object read-only: the writing methods return
	// Bad_NotWritable.
	Update func(ctx context.Context, caller *MethodCaller, tl *ua.TrustListDataType) ua.StatusCode

	// Purpose is the Purpose of the certificate group of the TrustList (Part
	// 12 §7.8.3.1), for which CloseAndUpdate and AddCertificate validate the
	// certificates: with ApplicationCertificateType they have to pass the
	// validation of Part 4 §6.1.3 with the certificates and CRLs of the list,
	// "all suppressible errors shall be ignored" (§7.8.2.5, §7.8.2.6). The
	// rules of other Purposes, and of none (nil), are not defined.
	Purpose *ua.NodeID

	// MaxSize is the most bytes the encoded trust list may have. Zero
	// selects 1 MiB.
	MaxSize uint32
}

// TrustListObject is a TrustList object (Part 12 §7.8.2) that a server
// serves with [Server.ServeTrustList].
type TrustListObject struct {
	s   *Server
	obj *ua.NodeID
	cfg TrustListConfig

	lastUpdate atomic.Int64 // UnixNano

	// file are the handles of the TrustList file (Part 12 §7.8.2.1).
	file *FileObject
	// The TrustList is reserved (design §8.4) without a lock held while
	// Load, Authorize or Update runs: opening counts the Open and
	// OpenWithMasks that run, changing is set while CloseAndUpdate,
	// AddCertificate or RemoveCertificate runs. A change runs alone, so that
	// no handle is opened while AddCertificate or RemoveCertificate checks
	// that none is; a call that finds the TrustList reserved against it
	// fails with Bad_TooManyOperations. mu guards opening and changing.
	mu       sync.Mutex
	opening  int
	changing bool
	props    []*ua.NodeID // the properties that change
}

// ServeTrustList serves the TrustList object obj of the address space: an
// object of the TrustListType (Part 12 §7.8.2.1) whose methods and
// properties are its HasComponent and HasProperty children, for example a
// TrustList of a NodeSet that was imported. The methods are found by their
// BrowseName. It returns an error if obj or one of the methods Open, Read,
// Close and OpenWithMasks is missing.
//
// Each handle of the file belongs to the session that opened it. A reader
// sees the trust list at the time of the Open; writes are kept until
// CloseAndUpdate.
//
// Load, Authorize and Update are called without a lock of the object. A
// change (CloseAndUpdate, AddCertificate, RemoveCertificate) runs alone, and
// Open and OpenWithMasks run together but not during a change: a call that
// meets one it cannot run with fails with Bad_TooManyOperations instead of
// waiting for it.
func (s *Server) ServeTrustList(obj *ua.NodeID, cfg TrustListConfig) (*TrustListObject, error) {
	n := s.Node(obj)
	if n == nil {
		return nil, fmt.Errorf("server: ServeTrustList: node %v not found", obj)
	}
	if cfg.Load == nil {
		return nil, fmt.Errorf("server: ServeTrustList: Load is required")
	}
	if cfg.MaxSize == 0 {
		cfg.MaxSize = defaultMaxTrustListSize
	}
	t := &TrustListObject{s: s, obj: obj, cfg: cfg}
	t.lastUpdate.Store(time.Now().UnixNano())
	t.file, _ = s.NewFile(FileConfig{ // the configuration is valid
		Backend: &SnapshotFile{
			Content: func(context.Context) ([]byte, error) {
				return encodeTrustList(maskTrustList(t.load(), ua.TrustListMasksAll))
			},
			MaxSize:      int(cfg.MaxSize),
			SizeExceeded: ua.StatusBadEncodingLimitsExceeded,
		},
		Writable:            cfg.Update != nil,
		Modes:               trustListModes,
		MaxByteStringLength: maxTrustListRead,
		MaxHandles:          maxTrustListHandles,
		OnChange:            t.notify,
	})

	methods := map[string]func(context.Context, *MethodCaller, []*ua.Variant) ([]*ua.Variant, ua.StatusCode){
		"Open":              t.open,
		"OpenWithMasks":     t.openWithMasks,
		"Read":              t.fileMethod("Read"),
		"Write":             t.fileMethod("Write"),
		"Close":             t.fileMethod("Close"),
		"GetPosition":       t.fileMethod("GetPosition"),
		"SetPosition":       t.fileMethod("SetPosition"),
		"CloseAndUpdate":    t.closeAndUpdate,
		"AddCertificate":    t.addCertificate,
		"RemoveCertificate": t.removeCertificate,
	}
	writes := map[string]bool{"Write": true, "CloseAndUpdate": true, "AddCertificate": true, "RemoveCertificate": true}
	found := map[string]bool{}
	for _, ref := range n.refsSnapshot() {
		if ref == nil || !ref.IsForward || ref.NodeID == nil || ref.ReferenceTypeID == nil {
			continue
		}
		target := ref.NodeID.NodeID
		// The references of an imported NodeSet carry no browse name: it
		// is that of the target node.
		bn := ref.BrowseName
		if tn := s.Node(target); tn != nil {
			bn = tn.BrowseName()
		}
		if bn == nil {
			continue
		}
		switch standardID(ref.ReferenceTypeID) {
		case id.HasComponent:
			name := bn.Name
			f := methods[name]
			if f == nil || bn.NamespaceIndex != 0 {
				continue
			}
			found[name] = true
			write := writes[name]
			t.register(target, name, func(ctx context.Context, _, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
				c, ok := callerOf(ctx)
				if !ok || c.SessionID == nil {
					return nil, ua.StatusBadUserAccessDenied
				}
				if a := t.cfg.Authorize; a != nil {
					// Open decides by its mode whether it writes.
					w := write || (name == "Open" && len(args) > 0 && args[0] != nil && args[0].Value() != any(byte(fileModeRead)))
					if sc := authorizedBy(ctx, name, decided(a(ctx, c.clone(), name, w))); sc != ua.StatusOK {
						return nil, sc
					}
				}
				return f(ctx, c, args)
			})
		case id.HasProperty:
			t.setProperty(bn.Name, target)
		}
	}
	for _, m := range []string{"Open", "Read", "Close", "OpenWithMasks"} {
		if !found[m] {
			s.files.remove(t.file)
			return nil, fmt.Errorf("server: ServeTrustList: %v has no method %s", obj, m)
		}
	}
	return t, nil
}

// register serves the Method name of the TrustList with h.
func (t *TrustListObject) register(method *ua.NodeID, name string, h MethodHandler) {
	t.file.registerFileMethod(t.obj, method, name, t.audited(name, h), methodModule)
	if changesTrustList(name) {
		t.s.AuditRefusedCalls(t.obj, method, func(ctx context.Context, object, method *ua.NodeID, args []*ua.Variant, sc ua.StatusCode) {
			t.s.emitMethodAudit(ctx, id.TrustListUpdateRequestedAuditEventType, name, object, method, "", args, nil, sc, nil, nil)
		})
	}
}

// audited adds the audit events of the Methods that change the TrustList
// (Part 12 §7.8.2.12, §7.8.2.13) and of the certificates they validated.
func (t *TrustListObject) audited(name string, h MethodHandler) MethodHandler {
	if !changesTrustList(name) {
		return h
	}
	return func(ctx context.Context, object, method *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		report := &pushReport{}
		out, sc := h(context.WithValue(ctx, pushReportKey{}, report), object, method, args)
		certEvent := t.s.auditCerts(report)
		if t.s.auditing.Load() {
			t.s.emitMethodAudit(ctx, id.TrustListUpdateRequestedAuditEventType, name, object, method, "", args, out, sc, certEvent, nil)
			if sc == ua.StatusOK {
				t.s.emitMethodAudit(ctx, id.TrustListUpdatedAuditEventType, name, object, method, "the TrustList", args, out, sc, nil,
					map[string]*ua.NodeID{"TrustListId": t.obj})
			}
		}
		return out, sc
	}
}

// setProperty serves one property of the TrustList object.
func (t *TrustListObject) setProperty(name string, nid *ua.NodeID) {
	var v ValueFunc
	dynamic := false
	switch name {
	case "Size":
		v, dynamic = func() *ua.DataValue { return DataValueFromValue(uint64(t.size())) }, true
	case "OpenCount":
		v, dynamic = func() *ua.DataValue { return DataValueFromValue(uint16(t.file.OpenCount())) }, true
	case "LastUpdateTime":
		v, dynamic = func() *ua.DataValue { return DataValueFromValue(time.Unix(0, t.lastUpdate.Load()).UTC()) }, true
	case "Writable", "UserWritable":
		v = static(t.cfg.Update != nil)
	case "MaxByteStringLength":
		v = static(uint32(maxTrustListRead))
	default:
		return
	}
	n := t.s.Node(nid)
	if n == nil {
		return
	}
	n.mu.Lock()
	n.val, n.appVal = v, true
	n.mu.Unlock()
	if dynamic {
		t.props = append(t.props, nid)
	}
}

// Changed tells the object that the trust list Load returns changed: the
// LastUpdateTime and Size properties are updated.
func (t *TrustListObject) Changed() {
	t.lastUpdate.Store(time.Now().UnixNano())
	go t.notify()
}

func (t *TrustListObject) notify() {
	for _, n := range t.props {
		t.s.ChangeNotification(n)
	}
}

// size is the encoded size of the trust list.
func (t *TrustListObject) size() int {
	b, err := encodeTrustList(t.load())
	if err != nil {
		return 0
	}
	return len(b)
}

func (t *TrustListObject) load() *ua.TrustListDataType {
	d := t.cfg.Load()
	if d == nil {
		return emptyTrustListData()
	}
	return d
}

func (t *TrustListObject) readContent(masks ua.TrustListMasks) ([]byte, ua.StatusCode) {
	b, err := encodeTrustList(maskTrustList(t.load(), masks))
	if err != nil {
		return nil, ua.StatusBadInternalError
	}
	return b, ua.StatusOK
}

// open is Open: Read, or Write with EraseExisting on a writable list.
func (t *TrustListObject) open(ctx context.Context, _ *MethodCaller, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	if _, sc := trustListMode(ctx, args); sc != ua.StatusOK {
		return nil, sc
	}
	if sc := t.beginOpen(); sc != ua.StatusOK {
		return nil, sc
	}
	defer t.endOpen()
	return t.file.handleOpen(ctx, nil, nil, args)
}

// beginOpen reserves the TrustList for an Open, which other Opens may share;
// endOpen ends it.
func (t *TrustListObject) beginOpen() ua.StatusCode {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.changing {
		return ua.StatusBadTooManyOperations
	}
	t.opening++
	return ua.StatusOK
}

func (t *TrustListObject) endOpen() {
	t.mu.Lock()
	t.opening--
	t.mu.Unlock()
}

// beginChange reserves the TrustList for a change, which runs alone;
// endChange ends it.
func (t *TrustListObject) beginChange() ua.StatusCode {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.changing || t.opening > 0 {
		return ua.StatusBadTooManyOperations
	}
	t.changing = true
	return ua.StatusOK
}

func (t *TrustListObject) endChange() {
	t.mu.Lock()
	t.changing = false
	t.mu.Unlock()
}

// trustListMode returns the mode of Open of a TrustList: "If other modes are
// requested the return code is Bad_NotSupported" (OPC 10000-12 §7.8.2.2).
func trustListMode(ctx context.Context, args []*ua.Variant) (ua.OpenFileMode, ua.StatusCode) {
	in, sc := unpackArguments[uamethod.FileTypeOpenInput](ctx, uamethod.FileTypeOpen, args)
	if sc != ua.StatusOK {
		return 0, sc
	}
	mode := ua.OpenFileMode(in.Mode)
	if !slices.Contains(trustListModes, mode) {
		return 0, ua.StatusBadNotSupported
	}
	return mode, ua.StatusOK
}

func (t *TrustListObject) openWithMasks(ctx context.Context, _ *MethodCaller, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	in, sc := unpackArguments[uamethod.TrustListTypeOpenWithMasksInput](ctx, uamethod.TrustListTypeOpenWithMasks, args)
	if sc != ua.StatusOK {
		return nil, sc
	}
	if sc := t.beginOpen(); sc != ua.StatusOK {
		return nil, sc
	}
	defer t.endOpen()
	b, sc := t.readContent(ua.TrustListMasks(in.Masks))
	if sc != ua.StatusOK {
		return nil, sc
	}
	h, sc := t.file.OpenBytes(ctx, b)
	if sc != ua.StatusOK {
		return nil, sc
	}
	out := uamethod.TrustListTypeOpenWithMasksOutput{FileHandle: h}
	return out.Pack(), ua.StatusOK
}

// fileMethod returns a Method of FileType of the TrustList.
func (t *TrustListObject) fileMethod(name string) func(context.Context, *MethodCaller, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	h := t.file.Method(name)
	return func(ctx context.Context, _ *MethodCaller, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		return h(ctx, nil, nil, args)
	}
}

// verify validates certificates of tl, whose Purpose decides the rules.
func (t *TrustListObject) verify(ctx context.Context, tl *trustList, trusted, issuers []*x509.Certificate) ua.StatusCode {
	if !ua.NewNumericNodeID(0, id.ApplicationCertificateType).Equal(t.cfg.Purpose) {
		return ua.StatusOK
	}
	return tl.verifyEntries(pushReportOf(ctx), trusted, issuers)
}

// update validates a new trust list, with check, and hands it to Update;
// the TrustList is reserved for the change (beginChange).
func (t *TrustListObject) update(ctx context.Context, c *MethodCaller, d *ua.TrustListDataType, check func(*trustList) ua.StatusCode) ua.StatusCode {
	if t.cfg.Update == nil {
		return ua.StatusBadNotWritable
	}
	tl, sc := newTrustList(d, t.cfg.MaxSize)
	if sc != ua.StatusOK {
		return sc
	}
	if sc := check(tl); sc != ua.StatusOK {
		return sc
	}
	if sc := t.cfg.Update(ctx, c, cloneTrustListData(tl.data)); sc != ua.StatusOK {
		return sc
	}
	t.Changed()
	return ua.StatusOK
}

func (t *TrustListObject) closeAndUpdate(ctx context.Context, c *MethodCaller, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	in, sc := unpackArguments[uamethod.TrustListTypeCloseAndUpdateInput](ctx, uamethod.TrustListTypeCloseAndUpdate, args)
	if sc != ua.StatusOK {
		return nil, sc
	}
	if sc := t.beginChange(); sc != ua.StatusOK {
		return nil, sc
	}
	defer t.endChange()
	b, sc := t.file.CloseAndTake(ctx, in.FileHandle, nil)
	if sc != ua.StatusOK {
		return nil, fileHandleStatus(ctx, sc, uamethod.TrustListTypeCloseAndUpdate)
	}
	upd, sc := decodeTrustList(b)
	if sc != ua.StatusOK {
		return nil, sc
	}
	sc = t.update(ctx, c, mergeTrustList(t.load(), upd), func(tl *trustList) ua.StatusCode {
		return t.verify(ctx, tl, tl.trusted, tl.issuers)
	})
	if sc != ua.StatusOK {
		return nil, sc
	}
	out := uamethod.TrustListTypeCloseAndUpdateOutput{ApplyChangesRequired: false}
	return out.Pack(), ua.StatusOK
}

func (t *TrustListObject) addCertificate(ctx context.Context, c *MethodCaller, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	in, sc := unpackArguments[uamethod.TrustListTypeAddCertificateInput](ctx, uamethod.TrustListTypeAddCertificate, args)
	if sc != ua.StatusOK {
		return nil, sc
	}
	if t.cfg.Update == nil {
		return nil, ua.StatusBadNotWritable
	}
	cert, sc := trustedCertificate(in)
	if sc != ua.StatusOK {
		return nil, sc
	}
	if sc := t.beginChange(); sc != ua.StatusOK {
		return nil, sc
	}
	defer t.endChange()
	if t.file.OpenCount() > 0 {
		return nil, ua.StatusBadInvalidState
	}
	d := cloneTrustListData(t.load())
	d.TrustedCertificates = append(d.TrustedCertificates, cert.Raw)
	return nil, t.update(ctx, c, d, func(tl *trustList) ua.StatusCode {
		return t.verify(ctx, tl, []*x509.Certificate{cert}, nil)
	})
}

func (t *TrustListObject) removeCertificate(ctx context.Context, c *MethodCaller, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	in, sc := unpackArguments[uamethod.TrustListTypeRemoveCertificateInput](ctx, uamethod.TrustListTypeRemoveCertificate, args)
	if sc != ua.StatusOK {
		return nil, sc
	}
	thumb, trusted := in.Thumbprint, in.IsTrustedCertificate
	if t.cfg.Update == nil {
		return nil, ua.StatusBadNotWritable
	}
	if sc := t.beginChange(); sc != ua.StatusOK {
		return nil, sc
	}
	defer t.endChange()
	if t.file.OpenCount() > 0 {
		return nil, ua.StatusBadInvalidState
	}
	d := cloneTrustListData(t.load())
	certs, crls := &d.TrustedCertificates, &d.TrustedCrls
	if !trusted {
		certs, crls = &d.IssuerCertificates, &d.IssuerCrls
	}
	i := slices.IndexFunc(*certs, func(der []byte) bool {
		return strings.EqualFold(hex.EncodeToString(uapolicy.Thumbprint(der)), strings.TrimSpace(thumb))
	})
	if i < 0 {
		return nil, unknownThumbprint(ctx)
	}
	cert, err := uapolicy.ParseCertificate((*certs)[i])
	*certs = slices.Delete(*certs, i, i+1)
	if err == nil {
		*crls = withoutCRLsOf(*crls, cert, slices.Concat(d.TrustedCertificates, d.IssuerCertificates))
	}
	return nil, t.update(ctx, c, d, func(tl *trustList) ua.StatusCode {
		if err == nil && tl.needs(cert) {
			return ua.StatusBadCertificateChainIncomplete
		}
		return ua.StatusOK
	})
}

// unknownThumbprint is the result of RemoveCertificate of a TrustList for a
// Thumbprint that "does not match a Certificate in the TrustList" (OPC
// 10000-12 §7.8.2.7).
func unknownThumbprint(ctx context.Context) ua.StatusCode {
	return methodargs.OutOfRange(ctx, ua.StatusBadInvalidArgument, uamethod.TrustListTypeRemoveCertificate, "Thumbprint")
}
