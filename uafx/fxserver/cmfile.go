// SPDX-License-Identifier: MIT

package fxserver

import (
	"context"
	"math"
	"reflect"
	"strings"
	"sync"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/credentials"
	"github.com/otfabric/go-opcua/internal/methodargs"
	"github.com/otfabric/go-opcua/internal/modulemethod"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxcm"
	"github.com/otfabric/go-opcua/uafx/fxcmid"
	"github.com/otfabric/go-opcua/uafx/fxmethod"
)

// ConnectionManagerConfiguration (Annex F.3): a FileType whose content is a
// UABinaryFileDataType with the sets of the Manager (F.2), a
// server.FileObject with a SnapshotFile. Open supports Read (0x01) and
// Write with EraseExisting (0x06) only (F.3.2); a writer needs the
// CMAuthorizer (ConfigureAdmin by default). CloseAndUpdate applies the
// written sets with the operations given (F.3.3).

// cmFile is the state of ConnectionManagerConfiguration: its handles
// (OPC 10000-20 §4.2), which end with their session.
type cmFile struct {
	id   *ua.NodeID
	file *server.FileObject

	mu       sync.Mutex
	sessions map[string]*cmFileSession
}

// cmFileSession is what the handles of a Session have seen, until the last one is
// closed.
type cmFileSession struct {
	open, secrets int  // handles, and those with credentials to read
	plain         bool // something was written over a channel that is not encrypted
}

// cmFileContent is the content of a handle.
type cmFileContent struct {
	server.FileContent
	once  sync.Once
	close func()
}

func (c *cmFileContent) Close() error {
	c.once.Do(c.close)
	return c.FileContent.Close()
}

// cmFileBackend opens the file: a handle with credentials to read, such as the password
// of a broker, over an encrypted channel only. Without it a writer could read
// null values and write them back. It is a policy of this library, as for the
// PubSubConfiguration file; a file without credentials may be read over any channel.
type cmFileBackend struct {
	*server.SnapshotFile
	f *cmFile
}

func (b *cmFileBackend) Open(ctx context.Context, mode ua.OpenFileMode) (server.FileContent, error) {
	c, err := b.SnapshotFile.Open(ctx, mode)
	if err != nil {
		return nil, err
	}
	secret := 0
	if n, _ := c.Size(); n > 0 {
		data := make([]byte, n)
		_, _ = c.ReadAt(data, 0) // in memory
		if sets, err := fxcm.DecodeFile(data); err != nil || credentials.In(sets) {
			secret = 1
		}
	}
	if secret > 0 && !channelEncrypted(ctx) {
		_ = c.Close()
		return nil, ua.StatusBadSecurityModeInsufficient
	}
	session := sessionOf(ctx)
	b.f.mu.Lock()
	defer b.f.mu.Unlock()
	s := b.f.sessions[session]
	if s == nil {
		s = &cmFileSession{}
		b.f.sessions[session] = s
	}
	s.open++
	s.secrets += secret
	return &cmFileContent{FileContent: c, close: func() {
		b.f.mu.Lock()
		defer b.f.mu.Unlock()
		s.open--
		s.secrets -= secret
		if s.open == 0 {
			delete(b.f.sessions, session)
		}
	}}, nil
}

func sessionOf(ctx context.Context) string {
	mc, _ := server.MethodCallerFromContext(ctx)
	if mc == nil {
		return ""
	}
	return mc.SessionID.String()
}

// session returns the state of the Session of ctx, the zero one without a handle.
// With plain, over a channel that is not encrypted, it remembers that something was
// written there.
func (f *cmFile) session(ctx context.Context, plain bool) cmFileSession {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.sessions[sessionOf(ctx)]
	if s == nil {
		return cmFileSession{}
	}
	s.plain = s.plain || plain
	return *s
}

// cmFileModes are the modes of Open: "Only Read (0x01) and Write with
// EraseExisting (0x06) are allowed" (F.3.2).
var cmFileModes = []ua.OpenFileMode{ua.OpenFileModeRead, ua.OpenFileModeWrite | ua.OpenFileModeEraseExisting}

// maxFileSize bounds what a client may write (library interpretation: the
// file holds configuration, not bulk data).
const maxFileSize = 16 << 20

// maxFileHandles is how many handles of the file are open at once, as for the
// other files of the server; an Open beyond them is Bad_TooManyOperations.
const maxFileHandles = 32

func (c *ConnectionManager) addFile() (*cmFile, error) {
	cmNS := c.ns.CM
	b := c.builder(&c.nodes)
	obj, err := b.object("cm.File", qn(cmNS, "ConnectionManagerConfiguration"), ua.NewNumericNodeID(cmNS, fxcmid.ConnectionManagerConfigurationType))
	if err != nil {
		return nil, err
	}
	c.srv.Node(c.id).AddRef(obj, server.RefTypeIDHasComponent, true)
	f := &cmFile{id: obj.ID(), sessions: map[string]*cmFileSession{}}
	file, err := c.srv.NewFile(server.FileConfig{
		Backend: &cmFileBackend{f: f, SnapshotFile: &server.SnapshotFile{
			Content: func(ctx context.Context) ([]byte, error) {
				return c.fileContent(c.authorize(ctx, CMRequest{Operation: CMFileWrite}) == ua.StatusOK)
			},
			MaxSize:      maxFileSize,
			SizeExceeded: ua.StatusBadOutOfRange,
		}},
		Writable: true,
		Modes:    cmFileModes,
		// No bound on a Read beyond its length.
		MaxByteStringLength: math.MaxInt32,
		MaxHandles:          maxFileHandles,
		// A writer needs the CMAuthorizer (F.3.2).
		Authorize: func(ctx context.Context, _ *server.MethodCaller, mode ua.OpenFileMode) ua.StatusCode {
			if mode&ua.OpenFileModeWrite == 0 {
				return ua.StatusOK
			}
			return c.authorize(ctx, CMRequest{Operation: CMFileWrite})
		},
	})
	if err != nil {
		return nil, err
	}
	f.file = file
	props := []struct {
		name string
		dt   uint32
		get  func() any
	}{
		{"Size", id.UInt64, func() any {
			b, _ := c.fileContent(true) // 0 for one that has no encoding
			return uint64(len(b))
		}},
		{"Writable", id.Boolean, func() any { return true }},
		{"UserWritable", id.Boolean, func() any { return true }},
		{"OpenCount", id.UInt16, func() any { return uint16(min(file.OpenCount(), math.MaxUint16)) }},
	}
	for _, p := range props {
		get := p.get
		n, err := b.variableOf("cm.File."+p.name, qn(0, p.name), dt0(p.dt), -1, dt0(id.PropertyType), false,
			func() *ua.DataValue { return server.DataValueFromValue(get()) })
		if err != nil {
			return nil, err
		}
		obj.AddReference(n, dt0(id.HasProperty), true)
	}
	methods := []struct {
		name string
		ns   uint16
		decl uint32
		h    func(ctx context.Context, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode)
	}{
		{"Open", 0, fxcmid.ConnectionManagerTypeConnectionManagerConfigurationOpen, f.method("Open")},
		{"Close", 0, fxcmid.ConnectionManagerTypeConnectionManagerConfigurationClose, f.method("Close")},
		{"Read", 0, fxcmid.ConnectionManagerTypeConnectionManagerConfigurationRead, f.method("Read")},
		{"Write", 0, fxcmid.ConnectionManagerTypeConnectionManagerConfigurationWrite, f.method("Write")},
		{"GetPosition", 0, fxcmid.ConnectionManagerTypeConnectionManagerConfigurationGetPosition, f.method("GetPosition")},
		{"SetPosition", 0, fxcmid.ConnectionManagerTypeConnectionManagerConfigurationSetPosition, f.method("SetPosition")},
		{"CloseAndUpdate", cmNS, fxcmid.ConnectionManagerTypeConnectionManagerConfigurationCloseAndUpdate, f.closeAndUpdate(c)},
	}
	for _, m := range methods {
		n, err := c.methodOf(b, obj, "cm.File."+m.name, qn(m.ns, m.name), ua.NewNumericNodeID(cmNS, m.decl))
		if err != nil {
			return nil, err
		}
		h := m.h
		handler := func(ctx context.Context, _, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
			if c.isClosed() {
				return nil, ua.StatusBadShutdown
			}
			return h(ctx, args)
		}
		if m.name == "CloseAndUpdate" {
			// It modifies the sets (OPC 10000-4 §6.5.9).
			modulemethod.RegisterAudited(c.srv, obj.ID(), n.ID(), handler, nil)
			continue
		}
		modulemethod.RegisterFile(f.file, obj.ID(), n.ID(), m.name, handler)
	}
	return f, nil
}

// fileContent is the content of the file: the sets of the Manager (F.2). Without
// secrets the properties of the sets and of their members have null values, as
// those of the SecurityGroups and push targets have in the Variables
// (securityGroups); only a caller that may write the file, which replaces them,
// gets the values (library interpretation).
func (c *ConnectionManager) fileContent(secrets bool) ([]byte, error) {
	var sets []*uafx.ConnectionConfigurationSetConf
	for _, k := range c.m.Keys() {
		if cfg, ok := c.m.Config(k); ok {
			conf := cfg.Conf()
			if !secrets {
				clearProperties(reflect.ValueOf(conf))
				credentials.Clear(conf) // the password of a URL
			}
			sets = append(sets, conf)
		}
	}
	return fxcm.EncodeFile(sets)
}

// clearProperties replaces the values of the property arrays in v, those named
// "...Properties" (keysOf). The Properties of a FieldMetaData describe
// the field of a DataSet and stay.
func clearProperties(v reflect.Value) {
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		clearProperties(v.Elem())
	case reflect.Slice:
		for i := range v.Len() {
			clearProperties(v.Index(i))
		}
	case reflect.Struct:
		for i := range v.NumField() {
			f := v.Field(i)
			if !f.CanSet() {
				continue
			}
			name := v.Type().Field(i).Name
			if props, ok := f.Interface().([]*ua.KeyValuePair); ok {
				if name != "Properties" && strings.HasSuffix(name, "Properties") {
					f.Set(reflect.ValueOf(keysOf(props)))
				}
				continue
			}
			clearProperties(f)
		}
	default:
	}
}

// method returns a Method of FileType of the file (OPC 10000-20 §4.2.2 to
// §4.2.7).
func (f *cmFile) method(name string) func(ctx context.Context, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	h := f.file.Method(name)
	return func(ctx context.Context, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		if !channelEncrypted(ctx) {
			// The Session may have another channel since Open.
			switch name {
			case "Read":
				if f.session(ctx, false).secrets > 0 {
					return nil, ua.StatusBadSecurityModeInsufficient
				}
			case "Write":
				f.session(ctx, true)
			}
		}
		return h(ctx, f.id, nil, args)
	}
}

// closeAndUpdate is CloseAndUpdate (F.3.3, Tables F.39 to F.41): it closes
// the file and applies its sets, one operation per Body element.
func (f *cmFile) closeAndUpdate(c *ConnectionManager) func(ctx context.Context, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	return func(ctx context.Context, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		// Operations is an array of ConnectionConfigurationSetOperation, an
		// OptionSet of Byte (Table F.39): an array of Byte, or the
		// ByteString that is taken for it (OPC 10000-4 §5.12.2.4).
		var in fxmethod.ConnectionManagerConfigurationTypeCloseAndUpdateInput
		if sc := methodargs.Unpack(ctx, fxmethod.ConnectionManagerConfigurationTypeCloseAndUpdate, args, &in); sc != ua.StatusOK {
			return nil, sc
		}
		var ops []uafx.ConnectionConfigurationSetOperation
		for _, b := range in.Operations {
			ops = append(ops, uafx.ConnectionConfigurationSetOperation(b))
		}
		plain := f.session(ctx, false).plain || !channelEncrypted(ctx)
		data, sc := f.file.CloseAndTake(ctx, in.FileHandle, nil)
		if sc != ua.StatusGood {
			return nil, sc
		}
		// F.3.3: the Client shall be authorized when it calls
		// CloseAndUpdate, not only when it opened the file. A refused call
		// closes the handle and changes nothing, as Close does.
		if sc := c.authorize(ctx, CMRequest{Operation: CMFileWrite}); sc != ua.StatusOK {
			return nil, sc
		}
		sets, err := fxcm.DecodeFile(data)
		if err != nil {
			return nil, ua.StatusBadTypeMismatch
		}
		if plain && credentials.In(sets) {
			return nil, ua.StatusBadSecurityModeInsufficient
		}
		if len(sets) == 0 {
			return nil, ua.StatusBadNothingToDo
		}
		if len(ops) != len(sets) {
			// Table F.39: "The length of the array and the order of its
			// elements shall match the array ... in the written file".
			// Library interpretation: Operations is out of range (OPC
			// 10000-4 §5.12.2.4, Table 62).
			return nil, server.InvalidArguments(ctx, []ua.StatusCode{ua.StatusOK, ua.StatusOK, ua.StatusBadOutOfRange})
		}
		todo := make([]fxcm.Operation, len(sets))
		for i := range sets {
			todo[i] = fxcm.Operation{Op: ops[i], Conf: sets[i]}
		}
		applied, errs := c.m.Update(ctx, todo, in.RequireCompleteUpdate)
		c.Flush()
		results := make([]ua.StatusCode, len(errs))
		objects := make([]*ua.NodeID, len(errs))
		for i, e := range errs {
			results[i] = statusOr(e, ua.StatusBadInvalidState)
			objects[i] = ua.NewTwoByteNodeID(0)
			if e == nil && ops[i] != uafx.ElementRemove {
				if n, ok := c.SetNode(fxcm.KeyOf(sets[i])); ok {
					objects[i] = n
				}
			}
		}
		out := fxmethod.ConnectionManagerConfigurationTypeCloseAndUpdateOutput{ChangesApplied: applied, OperationResults: results, ConfigurationObjects: objects}
		return out.Pack(), ua.StatusGood
	}
}
