// SPDX-License-Identifier: MIT

package fxserver

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
)

// TestSKSValues: a null element of SecurityGroups or PubSubKeyPushTargets is
// the default structure, a null property is left out, and the configuration
// keeps its values.
func TestSKSValues(t *testing.T) {
	props := []*ua.KeyValuePair{nil, {Key: &ua.QualifiedName{Name: "a"}, Value: ua.MustVariant("secret")}}
	want := []*ua.KeyValuePair{{Key: &ua.QualifiedName{Name: "a"}, Value: ua.MustVariant(nil)}}
	gs := securityGroups([]*ua.SecurityGroupDataType{nil, {Name: "G", GroupProperties: props}})
	assert.Equal(t, &ua.SecurityGroupDataType{}, gs[0].Value)
	assert.Equal(t, &ua.SecurityGroupDataType{Name: "G", GroupProperties: want}, gs[1].Value)
	ts := pushTargets([]*ua.PubSubKeyPushTargetDataType{nil, {ApplicationURI: "u", PushTargetProperties: props}})
	assert.Equal(t, &ua.PubSubKeyPushTargetDataType{}, ts[0].Value)
	assert.Equal(t, &ua.PubSubKeyPushTargetDataType{ApplicationURI: "u", PushTargetProperties: want}, ts[1].Value)
	assert.Equal(t, "secret", props[1].Value.Value())
	assert.Equal(t, []*ua.ExtensionObject{}, securityGroups(nil))
	assert.Equal(t, []*ua.ExtensionObject{}, pushTargets(nil))
}

// TestSKSOf: a null SecurityKeyServer, absent or the default structure, is
// none (Table F.1).
func TestSKSOf(t *testing.T) {
	assert.Nil(t, sksOf(&conf{}))
	assert.Nil(t, sksOf(&conf{SecurityKeyServer: &uafx.SecurityKeyServerAddressConf{}}))
	s := &uafx.SecurityKeyServerAddressConf{UsePushModel: true}
	assert.Same(t, s, sksOf(&conf{SecurityKeyServer: s}))
}

// TestSKSStructure: a structure that cannot be encoded has a null value.
func TestSKSStructure(t *testing.T) {
	p := &projector{c: &ConnectionManager{}}
	assert.Nil(t, p.structure(&uafx.SecurityKeyServerAddress{}))
	assert.IsType(t, &ua.ExtensionObject{}, testProjector().structure(&uafx.SecurityKeyServerAddress{}))
}
