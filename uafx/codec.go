// SPDX-License-Identifier: MIT

package uafx

import (
	"errors"
	"fmt"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx/fxmethod"
	"github.com/otfabric/go-opcua/uamethod"
)

// ErrCodec reports a UAFX structure that cannot be encoded or decoded.
var ErrCodec = errors.New("uafx: codec")

// The arguments of EstablishConnections are structures of the UAFX Data
// namespace (Part 81 §10), which the functions here encode with the index
// data the server has for that namespace (see Structure), in the arguments
// of its contract (package fxmethod).

// EncodeEstablishConnectionsRequest returns the input arguments of
// EstablishConnections for the UAFX Data namespace index data.
func EncodeEstablishConnectionsRequest(r *EstablishConnectionsRequest, data uint16) ([]*ua.Variant, error) {
	c := dataCodec(data)
	in := fxmethod.AutomationComponentTypeEstablishConnectionsInput{CommandMask: uint32(r.CommandMask)}
	var err error
	if in.AssetVerifications, err = encodeAll(c, r.AssetVerifications); err != nil {
		return nil, err
	}
	if in.ConnectionEndpointConfigurations, err = encodeAll(c, r.ConnectionEndpointConfigurations); err != nil {
		return nil, err
	}
	if in.ReserveCommunicationIDs, err = encodeAll(c, r.ReserveCommunicationIDs); err != nil {
		return nil, err
	}
	if in.CommunicationConfigurations, err = encodeAll(c, r.CommunicationConfigurations); err != nil {
		return nil, err
	}
	return in.Pack(), nil
}

// DecodeEstablishConnectionsRequest decodes the input arguments of
// EstablishConnections for the UAFX Data namespace index data. An error is
// ErrCodec, and errors.As with a *uamethod.ArgumentError finds the argument
// and its StatusCode (OPC 10000-4 §5.12.2.4, Table 62): Bad_TypeMismatch for
// one that is not of the declared DataType and ValueRank
// (fxmethod.AutomationComponentTypeEstablishConnections), Bad_DecodingError
// for a structure that cannot be decoded.
func DecodeEstablishConnectionsRequest(args []*ua.Variant, data uint16) (*EstablishConnectionsRequest, error) {
	m := fxmethod.AutomationComponentTypeEstablishConnections
	var in fxmethod.AutomationComponentTypeEstablishConnectionsInput
	if err := in.Unpack(m.NullArguments(false, args)); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCodec, err)
	}
	c := dataCodec(data)
	r := &EstablishConnectionsRequest{CommandMask: FxCommandMask(in.CommandMask)}
	var err error
	if r.AssetVerifications, err = decodeAll[*AssetVerification](c, in.AssetVerifications, "AssetVerifications"); err != nil {
		return nil, argumentError(m, 1, err)
	}
	if r.ConnectionEndpointConfigurations, err = decodeAll[*ConnectionEndpointConfiguration](c, in.ConnectionEndpointConfigurations, "ConnectionEndpointConfigurations"); err != nil {
		return nil, argumentError(m, 2, err)
	}
	if r.ReserveCommunicationIDs, err = decodeAllWith(in.ReserveCommunicationIDs, "ReserveCommunicationIds", c.decodeReserve); err != nil {
		return nil, argumentError(m, 3, err)
	}
	if r.CommunicationConfigurations, err = decodeAll[*PubSubCommunicationConfiguration](c, in.CommunicationConfigurations, "CommunicationConfigurations"); err != nil {
		return nil, argumentError(m, 4, err)
	}
	return r, nil
}

// structureError is the error of an input argument whose structures do not
// decode.
type structureError struct {
	arg *uamethod.ArgumentError
	err error
}

func (e *structureError) Error() string   { return e.err.Error() }
func (e *structureError) Unwrap() []error { return []error{e.err, e.arg} }

// argumentError is the error err of the structures of the input argument i
// of m.
func argumentError(m *uamethod.Method, i int, err error) error {
	sc := ua.StatusBadTypeMismatch
	var d *decodingError
	if errors.As(err, &d) {
		sc = ua.StatusBadDecodingError
	}
	return &structureError{&uamethod.ArgumentError{
		Method: m.String(), Index: i, Name: m.InputArguments()[i].Name, Status: sc, Detail: err.Error(),
	}, err}
}

// EncodeEstablishConnectionsResult returns the output arguments of
// EstablishConnections for the UAFX Data namespace index data. The Status
// of r is the status of the call, not an argument.
func EncodeEstablishConnectionsResult(r *EstablishConnectionsResult, data uint16) ([]*ua.Variant, error) {
	c := dataCodec(data)
	var out fxmethod.AutomationComponentTypeEstablishConnectionsOutput
	var err error
	if out.AssetVerificationResults, err = encodeAll(c, r.AssetVerificationResults); err != nil {
		return nil, err
	}
	if out.ConnectionEndpointConfigurationResults, err = encodeAll(c, r.ConnectionEndpointConfigurationResults); err != nil {
		return nil, err
	}
	if out.ReserveCommunicationIDsResults, err = encodeAll(c, r.ReserveCommunicationIDsResults); err != nil {
		return nil, err
	}
	if out.CommunicationConfigurationResults, err = encodeAll(c, r.CommunicationConfigurationResults); err != nil {
		return nil, err
	}
	return out.Pack(), nil
}

// DecodeEstablishConnectionsResult decodes the output arguments of
// EstablishConnections for the UAFX Data namespace index data. It leaves
// Status, the status of the call, to the caller.
func DecodeEstablishConnectionsResult(args []*ua.Variant, data uint16) (*EstablishConnectionsResult, error) {
	var out fxmethod.AutomationComponentTypeEstablishConnectionsOutput
	if err := out.Unpack(fxmethod.AutomationComponentTypeEstablishConnections.NullArguments(true, args)); err != nil {
		// As text: a StatusCode in the chain of an error of the client is
		// that of a call.
		return nil, fmt.Errorf("%w: %v", ErrCodec, err)
	}
	c := dataCodec(data)
	r := new(EstablishConnectionsResult)
	var err error
	if r.AssetVerificationResults, err = decodeAll[*AssetVerificationResultData](c, out.AssetVerificationResults, "AssetVerificationResults"); err != nil {
		return nil, err
	}
	if r.ConnectionEndpointConfigurationResults, err = decodeAll[*ConnectionEndpointConfigurationResult](c, out.ConnectionEndpointConfigurationResults, "ConnectionEndpointConfigurationResults"); err != nil {
		return nil, err
	}
	if r.ReserveCommunicationIDsResults, err = decodeAllWith(out.ReserveCommunicationIDsResults, "ReserveCommunicationIdsResults", c.decodeReserveResult); err != nil {
		return nil, err
	}
	if r.CommunicationConfigurationResults, err = decodeAll[*PubSubCommunicationConfigurationResult](c, out.CommunicationConfigurationResults, "CommunicationConfigurationResults"); err != nil {
		return nil, err
	}
	return r, nil
}

// dataCodec is the codec of a server whose Data namespace has the index
// data; the arguments of EstablishConnections have no structures of the
// other UAFX namespaces.
func dataCodec(data uint16) codec { return codec{NamespaceIndexes{Data: data}} }

// decodeReserve decodes a PubSubReserveCommunicationIds2DataType or the
// older PubSubReserveCommunicationIdsDataType (Part 81 §10.44.1), which
// has no RequestTransportSpecificInfo.
func (c codec) decodeReserve(eo *ua.ExtensionObject) (*PubSubReserveCommunicationIDs, error) {
	v, err := decodeAs[ReserveCommunicationIDs](c, eo)
	if err != nil {
		return nil, err
	}
	if v1, ok := v.(*PubSubReserveCommunicationIDs1); ok {
		return &PubSubReserveCommunicationIDs{TransportProfileURI: v1.TransportProfileURI, NumReqWriterGroupIDs: v1.NumReqWriterGroupIDs, NumReqDataSetWriterIDs: v1.NumReqDataSetWriterIDs}, nil
	}
	return v.(*PubSubReserveCommunicationIDs), nil
}

// decodeReserveResult decodes a PubSubReserveCommunicationIdsResult2DataType
// or the older PubSubReserveCommunicationIdsResultDataType (Part 81
// §10.43.3), which has no TransportSpecificInfo.
func (c codec) decodeReserveResult(eo *ua.ExtensionObject) (*PubSubReserveCommunicationIDsResult, error) {
	v, err := decodeAs[ReserveCommunicationIDsResult](c, eo)
	if err != nil {
		return nil, err
	}
	if v1, ok := v.(*PubSubReserveCommunicationIDsResult1); ok {
		return &PubSubReserveCommunicationIDsResult{Result: v1.Result, DefaultPublisherID: v1.DefaultPublisherID, WriterGroupIDs: v1.WriterGroupIDs, DataSetWriterIDs: v1.DataSetWriterIDs}, nil
	}
	return v.(*PubSubReserveCommunicationIDsResult), nil
}

// encodeAll encodes the elements of vs, which must not be nil.
func encodeAll[T Structure](c codec, vs []T) ([]*ua.ExtensionObject, error) {
	out := make([]*ua.ExtensionObject, len(vs))
	for i, v := range vs {
		if isNil(v) {
			return nil, fmt.Errorf("%w: element %d of a %T array is nil", ErrCodec, i, v)
		}
		eo, err := c.encode(v)
		if err != nil {
			return nil, err
		}
		out[i] = eo
	}
	return out, nil
}

// decodeAll decodes the ExtensionObjects eos of the argument name as
// structures of type T.
func decodeAll[T Structure](c codec, eos []*ua.ExtensionObject, name string) ([]T, error) {
	return decodeAllWith(eos, name, func(eo *ua.ExtensionObject) (T, error) { return decodeAs[T](c, eo) })
}

func decodeAllWith[T any](eos []*ua.ExtensionObject, name string, f func(*ua.ExtensionObject) (T, error)) ([]T, error) {
	if eos == nil {
		return nil, nil
	}
	out := make([]T, len(eos))
	for i, eo := range eos {
		x, err := f(eo)
		if err != nil {
			return nil, fmt.Errorf("%s[%d]: %w", name, i, err)
		}
		out[i] = x
	}
	return out, nil
}
