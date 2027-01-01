// SPDX-License-Identifier: MIT

package fxserver

import (
	"context"
	"maps"
	"strings"
	"time"

	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxcm"
)

// LogEvent records e in the ConnectionManagerLog of c as apply does.
func LogEvent(c *ConnectionManager, e fxcm.Event) { c.followEvent(e) }

// SetPubSubOps replaces the runtime operations that close ConnectionEndpoints;
// a nil function keeps the current one.
func SetPubSubOps(c *Connections, disable, removeReader, removeWriter func(pubsub.ComponentID) error) {
	c.call <- struct{}{}
	defer c.unlockCall()
	if disable != nil {
		c.ops.disable = disable
	}
	if removeReader != nil {
		c.ops.removeReader = removeReader
	}
	if removeWriter != nil {
		c.ops.removeWriter = removeWriter
	}
}

// RuntimeOps returns the runtime operations that close ConnectionEndpoints.
func RuntimeOps(c *Connections) (disable, removeReader, removeWriter func(pubsub.ComponentID) error) {
	c.call <- struct{}{}
	defer c.unlockCall()
	return c.ops.disable, c.ops.removeReader, c.ops.removeWriter
}

// SetBeforeExpire sets the function the monitor runs after it found an
// expired CleanupTimeout and before it takes the call lock. Set it before
// an endpoint can expire.
func SetBeforeExpire(c *Connections, f func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.beforeExpire = f
}

// SetBeforeHealth sets the function refreshHealth runs between reading the
// state of the endpoints and writing it.
func SetBeforeHealth(c *Connections, f func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.beforeHealth = f
}

// SetBeforeReload sets the function that runs between the settling of the
// store and the reading of what it holds then.
func SetBeforeReload(c *Connections, f func()) {
	c.pers.mu.Lock()
	defer c.pers.mu.Unlock()
	c.pers.beforeReload = f
}

// SetRetryCleanup sets the shortest time after which a failed cleanup is
// tried again.
func SetRetryCleanup(c *Connections, d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.retryCleanup = d
}

// CMFileMethod returns the handler of the Method name of the
// ConnectionManagerConfiguration of c.
func CMFileMethod(c *ConnectionManager, name string) func(context.Context, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
	if name == "CloseAndUpdate" {
		return c.file.closeAndUpdate(c)
	}
	return c.file.method(name)
}

// CMFileSessions returns the number of Sessions with a handle of the file of c.
func CMFileSessions(c *ConnectionManager) int {
	c.file.mu.Lock()
	defer c.file.mu.Unlock()
	return len(c.file.sessions)
}

// CMFileOpen opens the file of c for Read with the content of content.
func CMFileOpen(c *ConnectionManager, content func(context.Context) ([]byte, error)) error {
	_, err := (&cmFileBackend{SnapshotFile: &server.SnapshotFile{Content: content}, f: c.file}).Open(context.Background(), ua.OpenFileModeRead)
	return err
}

// SetLockClock replaces the clock of the Locks of the ControlGroups.
func SetLockClock(c *Connections, now func() time.Time) { c.ctl.clock.Store(&now) }

// TickLocks runs one tick of the Locks as the monitor does.
func TickLocks(c *Connections) { c.tickLocks() }

// WithMaxControlled sets the most nodes an item of a ControlItemFolder
// stands for.
func WithMaxControlled(o ConnectionOptions, n int) ConnectionOptions {
	o.maxControlled = n
	return o
}

// WithFailCapabilities makes the setting of SupportsPersistence in
// EnableConnections fail with err.
func WithFailCapabilities(o ConnectionOptions, err error) ConnectionOptions {
	o.failCapabilities = err
	return o
}

// WithFailListEncode makes the encoding of a stored value in
// ListStoredVariables fail with err.
func WithFailListEncode(o ConnectionOptions, err error) ConnectionOptions {
	o.failListEncode = err
	return o
}

// ModificationTime returns the ModificationTime the connections keep for
// the endpoint n (Part 81 Table 74), also of one without the Variable.
func ModificationTime(c *Connections, n *ua.NodeID) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.endpoints[n.String()]; e != nil {
		return e.modifiedAt
	}
	return time.Time{}
}

// SessionEnded tells the Guard of the Locks that the session s ended.
func SessionEnded(c *Connections, s *server.Session) { lockGuard{c}.SessionEnded(s) }

// SetCMClock replaces the clock of the set Locks of c.
func SetCMClock(c *ConnectionManager, now func() time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.clock = now
}

// TickCMLocks runs one tick of the set Locks.
func TickCMLocks(c *ConnectionManager) { c.tickLocks() }

// CMSessionEnded tells the Guard of the ConnectionManager that s ended.
func CMSessionEnded(c *ConnectionManager, s *server.Session) { cmGuard{c}.SessionEnded(s) }

// SetPruneOps replaces the runtime operations that remove the groups,
// PubSubConnections and PublishedDataSets an EstablishConnections call
// created (prune); a nil function keeps the current one.
func SetPruneOps(c *Connections, removeGroup, removeConnection, removePDS func(pubsub.ComponentID) error) {
	c.call <- struct{}{}
	defer c.unlockCall()
	if removeGroup != nil {
		c.ops.removeGroup = removeGroup
	}
	if removeConnection != nil {
		c.ops.removeConnection = removeConnection
	}
	if removePDS != nil {
		c.ops.removePDS = removePDS
	}
}

// SetBeforeUpdate sets the function SetCommunicationConfigurationCmd runs
// right before it applies the PubSub configuration.
func SetBeforeUpdate(c *Connections, f func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.beforeUpdate = f
}

// ApplyCMEvent applies e to the address space as the loop does: a test
// replays an event the loop has not drained yet.
func ApplyCMEvent(c *ConnectionManager, e fxcm.Event) { c.apply(e) }

// SetCrashPoint sets the function the persistence protocols run at each of
// their named points; nil removes it.
func SetCrashPoint(c *Connections, f func(point string)) {
	if f == nil {
		c.crash.Store(nil)
		return
	}
	c.crash.Store(&f)
}

// WithLateNode returns the endpoint record v with one more NodeId, name in
// the namespace uri, which the record then needs: as a record written by a
// server that had the namespace.
func WithLateNode(v []byte, uri, name string) ([]byte, error) {
	idn, body, err := decodeEndpoint(v)
	if err != nil {
		return nil, err
	}
	idn.Namespaces = append(idn.Namespaces, uri)
	idn.Nodes = append(idn.Nodes, ua.NewStringNodeID(uint16(len(idn.Namespaces)-1), name))
	return encodeEndpoint(idn, body)
}

// WithLateComponent returns the component record v with its NodeIds
// outside namespace 0 moved to a new namespace uri: as a record written
// by a server that had it. ok is false when the record has none.
func WithLateComponent(v []byte, uri string) (out []byte, ok bool, err error) {
	cr, err := decodeComponent(v)
	if err != nil {
		return nil, false, err
	}
	late := uint16(len(cr.Namespaces))
	cr.Namespaces = append(cr.Namespaces, uri)
	r := &remapper{m: map[uint16]uint16{0: 0}, miss: map[uint16]bool{}}
	for i := 1; i < int(late); i++ {
		r.m[uint16(i)] = late
	}
	before, _ := encodeComponent(cr)
	if err := r.remap(cr); err != nil {
		return nil, false, err
	}
	out, err = encodeComponent(cr)
	return out, err == nil && string(out) != string(before), err
}

// OldKeys returns the records st of a store ("ac/...") as a version that did
// not escape the names of a component path wrote them.
func OldKeys(st map[string][]byte) (map[string][]byte, error) {
	moved, out := map[string]movedKey{}, maps.Clone(st)
	for k, v := range st {
		if k, ok := strings.CutPrefix(k, "ac/pc/"); ok {
			cr, err := decodeComponent(v)
			if err != nil {
				return nil, err
			}
			path := strings.Join(append([]string{pubsub.ComponentKind(cr.Kind).String()}, cr.Path...), "/")
			moved["pc/"+k] = movedKey{key: "pc/" + componentKey(path), path: path}
			delete(out, "ac/pc/"+k)
			out["ac/pc/"+componentKey(path)] = v
		}
	}
	for k, v := range st {
		if strings.HasPrefix(k, "ac/ep/") {
			out[k] = rekeyEndpoint(v, moved)
		}
	}
	return out, nil
}

// RemovePending returns the endpoint record v in the state RemovePending.
func RemovePending(v []byte) ([]byte, error) {
	idn, body, err := decodeEndpoint(v)
	if err != nil {
		return nil, err
	}
	body.State = stateRemovePending
	return encodeEndpoint(idn, body)
}

// NotOwner returns the endpoint record v of the endpoint name with
// OwnReader and OwnWriter cleared, as the record of an endpoint that
// linked a component another call created; ok reports whether v is the
// record of name.
func NotOwner(v []byte, name string) (out []byte, ok bool, err error) {
	idn, body, err := decodeEndpoint(v)
	if err != nil || idn.Name != name {
		return nil, false, err
	}
	body.OwnReader, body.OwnWriter = false, false
	out, err = encodeEndpoint(idn, body)
	return out, err == nil, err
}

// SetAfterChange sets the function that runs after each PubSub transaction
// of the package's runtime changes, outside the transaction, with its
// result; nil removes it.
func SetAfterChange(c *Connections, f func(error)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.afterChange = f
}

// StoredRecord returns the key in the store ("ac/sv/...") and the record of
// the stored Variable n with the value v, written with the NamespaceArray
// ns.
func StoredRecord(ns []string, n *ua.NodeID, v *ua.Variant) (string, []byte, error) {
	b, err := encodeStored(&storedRecord{Namespaces: ns, Variable: n, Value: v})
	return "ac/" + storedKey(n, ns), b, err
}

// Cleanup returns the CleanupTimeout of the ConnectionEndpoint ep.
func Cleanup(c *Connections, ep *ua.NodeID) time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range c.endpoints {
		if e.id.Equal(ep) {
			return e.cleanup
		}
	}
	return 0
}

// WithNamespaces returns the component record v of the PublishedDataSet name
// with uris as the Namespaces of its DataSetMetaData, another as it is.
func WithNamespaces(v []byte, name string, uris []string) ([]byte, error) {
	cr, err := decodeComponent(v)
	if err != nil {
		return nil, err
	}
	d, ok := cr.Config.Value.(*ua.PublishedDataSetDataType)
	if !ok || d.Name != name {
		return v, nil
	}
	d.DataSetMetaData.Namespaces = uris
	return encodeComponent(cr)
}

// BuildSet builds the nodes of a set named name with the configuration c, as
// for a set of the Manager, and drops them again after they showed v.
func BuildSet(cm *ConnectionManager, name string, c, v *uafx.ConnectionConfigurationSetConf) error {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	s, err := cm.buildSetLocked(fxcm.SetKey{Name: name}, c, shapeOf(c))
	if err != nil {
		return err
	}
	cm.refreshSetLocked(s, &cmView{conf: v, set: s, c: cm})
	cm.dropSetLocked(s)
	return nil
}

// UndoAt undoes a change of the component at path.
func UndoAt(c *Connections, path string, fn func(*pubsub.PubSub, pubsub.ComponentID) error) error {
	_, err := c.undoAt(path, fn)
	return err
}

// HoldCall takes the lock of the connection Methods until release is called.
func HoldCall(c *Connections) (release func()) {
	c.call <- struct{}{}
	return c.unlockCall
}

// HoldStoreWrite takes the gate of the writes of the store until release
// is called.
func HoldStoreWrite(c *Connections) (release func()) {
	c.pers.gate <- struct{}{}
	return func() { <-c.pers.gate }
}

// LockCall is the wait of a Method for the lock of the connection Methods.
func LockCall(ctx context.Context, c *Connections) ua.StatusCode { return c.lockCall(ctx) }

// SetBatchFault makes every batch of the records fail with err; nil ends it.
func SetBatchFault(c *Connections, err error) {
	c.pers.mu.Lock()
	c.pers.batchFault = err
	c.pers.mu.Unlock()
}

// SetCallWait sets ConnectionOptions.CallWait; call it while no call waits.
func SetCallWait(c *Connections, d time.Duration) { c.opts.CallWait = d }

// SetStoreTimeout sets ConnectionOptions.StoreTimeout of the store writes;
// call it while the test holds the gate (HoldStoreWrite).
func SetStoreTimeout(c *Connections, d time.Duration) {
	c.pers.mu.Lock()
	c.pers.timeout = d
	c.pers.mu.Unlock()
}
