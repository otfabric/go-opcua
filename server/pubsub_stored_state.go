// SPDX-License-Identifier: MIT

package server

import (
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"slices"

	"github.com/otfabric/go-opcua/ua"
)

// What the server keeps of a configuration in its store beside it (Part 14
// §9.1.2) is a property of the ConfigurationProperties of the stored
// configuration, in namespace 0, whose index a store does not map to another.
var pubsubStateKey = ua.QualifiedName{Name: "go-opcua.PubSubState"}

func isPubSubState(kv *ua.KeyValuePair) bool {
	return kv != nil && kv.Key != nil && *kv.Key == pubsubStateKey
}

// pubsubStored is that: the digest of the configuration that the
// ConfigurationVersion is of, and the mark of the GroupVersions
// (pubsub.PubSub.GroupVersionMark).
type pubsubStored struct {
	digest [sha256.Size]byte
	mark   uint32
}

// pubsubStateFormat is the first byte of the encoding.
const pubsubStateFormat = 1

func (p pubsubStored) encode() *ua.KeyValuePair {
	key := pubsubStateKey
	b := append([]byte{pubsubStateFormat}, p.digest[:]...)
	return &ua.KeyValuePair{Key: &key, Value: ua.MustVariant(binary.LittleEndian.AppendUint32(b, p.mark))}
}

// decodePubSubState returns the state in the ConfigurationProperties of a stored
// configuration, the zero one if there is none, as of a store that an earlier
// version wrote.
func decodePubSubState(props []*ua.KeyValuePair) (p pubsubStored, _ error) {
	i := slices.IndexFunc(props, isPubSubState)
	if i < 0 {
		return p, nil
	}
	var b []byte
	if v := props[i].Value; v != nil {
		b, _ = v.Value().([]byte)
	}
	if len(b) != 1+sha256.Size+4 || b[0] != pubsubStateFormat {
		return p, errors.New("the property " + pubsubStateKey.Name + " is not valid")
	}
	copy(p.digest[:], b[1:])
	p.mark = binary.LittleEndian.Uint32(b[1+sha256.Size:])
	return p, nil
}

// sksContent are the SecurityGroups and push targets that the PubSubConfiguration
// file shows.
type sksContent struct {
	groups  []*ua.SecurityGroupDataType
	targets []*ua.PubSubKeyPushTargetDataType
}

func (s *Server) sksContent() sksContent {
	h := s.ps.sks.Load()
	if h == nil {
		return sksContent{}
	}
	return sksContent{groups: h.securityGroups(), targets: h.pushTargets()}
}

// pubsubDigest is pubsubDigest of what the server has, sks (nil: that too) in place
// of the SecurityGroups and push targets.
func (s *Server) pubsubDigest(cfg *ua.PubSubConfigurationDataType, sks *sksContent) [sha256.Size]byte {
	if sks != nil {
		return pubsubDigest(cfg, s.pubsubTop(), *sks)
	}
	return pubsubDigest(cfg, s.pubsubTop(), s.sksContent())
}

// pubsubDigest identifies the configuration cfg of the runtime with the top-level
// fields top, and sks, whatever the order of the components: a change that is
// undone, or a component owner that restores, adds them in another one.
func pubsubDigest(cfg *ua.PubSubConfigurationDataType, top *pubsubTop, sks sksContent) [sha256.Size]byte {
	out := &ua.PubSubConfiguration2DataType{Enabled: cfg.Enabled}
	out.SecurityGroups = sortedBy(sks.groups, func(g *ua.SecurityGroupDataType) string { return g.Name })
	for _, t := range sortedBy(sks.targets, func(t *ua.PubSubKeyPushTargetDataType) string { return t.ApplicationURI }) {
		tt := *t
		tt.SecurityGroups = slices.Sorted(slices.Values(t.SecurityGroups))
		out.PubSubKeyPushTargets = append(out.PubSubKeyPushTargets, &tt)
	}
	out.PublishedDataSets = sortedBy(cfg.PublishedDataSets, func(d *ua.PublishedDataSetDataType) string { return d.Name })
	for _, c := range sortedBy(cfg.Connections, func(c *ua.PubSubConnectionDataType) string { return c.Name }) {
		cc := *c
		cc.WriterGroups, cc.ReaderGroups = nil, nil
		for _, g := range sortedBy(c.WriterGroups, func(g *ua.WriterGroupDataType) string { return g.Name }) {
			gg := *g
			gg.DataSetWriters = sortedBy(g.DataSetWriters, func(w *ua.DataSetWriterDataType) string { return w.Name })
			cc.WriterGroups = append(cc.WriterGroups, &gg)
		}
		for _, g := range sortedBy(c.ReaderGroups, func(g *ua.ReaderGroupDataType) string { return g.Name }) {
			gg := *g
			gg.DataSetReaders = sortedBy(g.DataSetReaders, func(r *ua.DataSetReaderDataType) string { return r.Name })
			cc.ReaderGroups = append(cc.ReaderGroups, &gg)
		}
		out.Connections = append(out.Connections, &cc)
	}
	top.fill(out)
	b, _ := ua.Encode(out) // it was decoded
	return sha256.Sum256(b)
}

// sortedBy returns a copy of xs sorted by name, nil for none.
func sortedBy[T any](xs []*T, name func(*T) string) []*T {
	out := append([]*T(nil), xs...)
	slices.SortStableFunc(out, func(a, b *T) int { return cmp.Compare(name(a), name(b)) })
	return out
}
