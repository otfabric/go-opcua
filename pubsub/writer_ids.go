// SPDX-License-Identifier: MIT

package pubsub

import (
	"fmt"

	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/ua"
)

// A WriterGroupId "shall be unique across all WriterGroups for a PublisherId"
// (Part 14 §6.2.6.1) and a DataSetWriterId "shall be unique across all
// DataSetWriters for a PublisherId" (§6.2.4.1), whatever the WriterGroup and the
// connection. PublisherIds of another DataType, such as the default ones of UADP
// and of the JSON message mapping, are others.

// publisherScope is the PublisherId of a connection in a configuration. Without
// one it is the default one of its message mapping, which is not known here
// (§6.2.7.1).
type publisherScope struct {
	id       message.PublisherID
	json, no bool
}

func publisherScopeOf(c *ua.PubSubConnectionDataType) publisherScope {
	if id, ok, _ := publisherIDOf(c.PublisherID); ok {
		return publisherScope{id: id}
	}
	return publisherScope{json: isJSONProfile(c.TransportProfileURI), no: true}
}

// The PublisherId of an error, with the DataType: those of another one are others.
func (s publisherScope) String() string {
	if s.no {
		return "default PublisherId"
	}
	return publisherText(s.id)
}

func publisherText(id message.PublisherID) string {
	if id.Type == message.PublisherIDString {
		return fmt.Sprintf("PublisherId String %q", id.Str)
	}
	return fmt.Sprintf("PublisherId %v %d", id.Type, id.Num)
}

func (p *PubSub) publisherText(id message.PublisherID) string {
	if id == p.defaultPub || id == message.StringPublisherID(p.defaultPub.String()) {
		return "default " + publisherText(id)
	}
	return publisherText(id)
}

type scopedID struct {
	pub publisherScope
	id  uint16
}

// usedIDs are the WriterGroupIds and DataSetWriterIds of the connections of a
// configuration, with the group or writer each of them is of.
type usedIDs struct {
	groups, writers map[scopedID]string
}

func newUsedIDs() *usedIDs {
	return &usedIDs{groups: map[scopedID]string{}, writers: map[scopedID]string{}}
}

// add adds the ids of a valid connection. It refuses one that another connection,
// or another group of it, has.
func (u *usedIDs) add(c *ua.PubSubConnectionDataType) error {
	pub := publisherScopeOf(c)
	for _, g := range c.WriterGroups {
		path := fmt.Sprintf("connection %q: writer group %q", c.Name, g.Name)
		at := scopedID{pub, g.WriterGroupID}
		if other, dup := u.groups[at]; dup {
			return duplicateID(path, "WriterGroupId", g.WriterGroupID, other, pub.String())
		}
		u.groups[at] = groupName(g.Name, c.Name)
		for _, w := range g.DataSetWriters {
			at := scopedID{pub, w.DataSetWriterID}
			if other, dup := u.writers[at]; dup {
				return duplicateID(fmt.Sprintf("%s: writer %q", path, w.Name), "DataSetWriterId", w.DataSetWriterID, other, pub.String())
			}
			u.writers[at] = writerName(w.Name, g.Name, c.Name)
		}
	}
	return nil
}

func groupName(group, conn string) string {
	return fmt.Sprintf("writer group %q of connection %q", group, conn)
}

func writerName(writer, group, conn string) string {
	return fmt.Sprintf("writer %q of %s", writer, groupName(group, conn))
}

func duplicateID(path, kind string, id uint16, other, pub string) error {
	return configErr(path, "%s %d is used by %s: it is unique for the %s", kind, id, other, pub)
}

// checkIDs refuses a WriterGroup of a PublisherId whose WriterGroupId, or whose
// DataSetWriterId of a writer, one of the runtime with that PublisherId has.
// p.mu is held.
func (p *PubSub) checkIDs(path string, pub message.PublisherID, in *ua.WriterGroupDataType) error {
	for _, c := range p.conns {
		if c.pubID != pub {
			continue
		}
		for _, g := range c.wgs {
			if g.cfg.WriterGroupID == in.WriterGroupID {
				return duplicateID(path, "WriterGroupId", in.WriterGroupID, groupName(g.name, c.name), p.publisherText(pub))
			}
		}
	}
	for _, w := range in.DataSetWriters {
		if err := p.checkWriterID(fmt.Sprintf("%s: writer %q", path, w.Name), pub, w); err != nil {
			return err
		}
	}
	return nil
}

// checkWriterID is checkIDs for a DataSetWriter.
func (p *PubSub) checkWriterID(path string, pub message.PublisherID, in *ua.DataSetWriterDataType) error {
	for _, c := range p.conns {
		if c.pubID != pub {
			continue
		}
		for _, g := range c.wgs {
			for _, w := range g.writers {
				if w.cfg.DataSetWriterID == in.DataSetWriterID {
					return duplicateID(path, "DataSetWriterId", in.DataSetWriterID, writerName(w.name, g.name, c.name), p.publisherText(pub))
				}
			}
		}
	}
	return nil
}
