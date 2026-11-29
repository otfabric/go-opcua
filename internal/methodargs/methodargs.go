// SPDX-License-Identifier: MIT

// Package methodargs checks the arguments of the Methods the library serves
// against their generated contracts (package uamethod), for packages server,
// gds/gdsserver and uafx/fxserver: the null values, the results of refused
// arguments, and the packing of the contracts outside namespace 0.
package methodargs

import (
	"context"
	"errors"
	"reflect"
	"slices"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
)

// Results are the inputArgumentResults of a call (OPC 10000-4 §5.12.2.2) of
// a Method with N input arguments.
type Results struct {
	N int
	// Codes has a StatusCode per input argument; nil when none was refused.
	Codes []ua.StatusCode
}

// resultsKey is the context key of the Results of a call.
type resultsKey struct{}

// With returns a context in which Refuse, Error and Unpack set r.
func With(ctx context.Context, r *Results) context.Context {
	return context.WithValue(ctx, resultsKey{}, r)
}

// Refuse returns Bad_InvalidArgument, "that one or more of the input
// arguments are invalid", and makes codes the inputArgumentResults of the
// call of ctx, "the specific status code for each invalid argument" (OPC
// 10000-4 §5.12.2.4, Table 61). Without a call, or for codes of another
// length than its arguments, there are no inputArgumentResults.
func Refuse(ctx context.Context, codes []ua.StatusCode) ua.StatusCode {
	if r, ok := ctx.Value(resultsKey{}).(*Results); ok && len(codes) == r.N {
		r.Codes = slices.Clone(codes)
	}
	return ua.StatusBadInvalidArgument
}

// OutOfRange returns sc, the result of a call of m. For Bad_InvalidArgument
// the arguments of the names are Bad_OutOfRange in the inputArgumentResults,
// "Used to indicate that an input argument is outside the acceptable range"
// (OPC 10000-4 §5.12.2.4, Table 62); without names there are none.
func OutOfRange(ctx context.Context, sc ua.StatusCode, m *uamethod.Method, names ...string) ua.StatusCode {
	if sc != ua.StatusBadInvalidArgument || len(names) == 0 {
		return sc
	}
	in := m.InputArguments()
	codes := make([]ua.StatusCode, len(in))
	for i, a := range in {
		if slices.Contains(names, a.Name) {
			codes[i] = ua.StatusBadOutOfRange
		}
	}
	return Refuse(ctx, codes)
}

// Error is the result of a call for an error of the Unpack of a contract:
// for an input argument that is refused, Bad_InvalidArgument with its
// StatusCode in the inputArgumentResults; otherwise uamethod.StatusOf(err).
func Error(ctx context.Context, err error) ua.StatusCode {
	var ae *uamethod.ArgumentError
	r, ok := ctx.Value(resultsKey{}).(*Results)
	if !errors.As(err, &ae) || ae.Output || ae.Index < 0 || !ok || ae.Index >= r.N {
		return uamethod.StatusOf(err)
	}
	codes := make([]ua.StatusCode, r.N)
	codes[ae.Index] = ae.Status
	return Refuse(ctx, codes)
}

// Input is an Input of a contract: a pointer to a structure with a field per
// input argument.
type Input interface {
	Pack() []*ua.Variant
	Unpack([]*ua.Variant) error
}

// Unpack sets in, which has its zero value, from the input arguments of a
// call of m. A null Variant is the null value of the DataType of the
// argument, where the DataType has one (Method.NullArguments); for a Boolean,
// number or StatusCode it is the wrong type (OPC 10000-6 §5.1.2, Table 1), as
// it is in the Call service. An argument that is not of the declared DataType
// is refused, and a Structure (or an array with one) of a DataType package ua
// does not know, or null unless m has a meaning for a null one: defaults are
// the names of those arguments. The result is Bad_InvalidArgument, with
// Bad_TypeMismatch in the inputArgumentResults of each of them (OPC 10000-4
// §5.12.2.4, Tables 61 and 62). The Structures of in are not nil then, except
// the defaults. A Structure of another namespace, which the Input has
// undecoded, is the caller's to check.
func Unpack(ctx context.Context, m *uamethod.Method, args []*ua.Variant, in Input, defaults ...string) ua.StatusCode {
	zero, declared := in.Pack(), m.InputArguments()
	vs, codes := m.NullArguments(false, args), make([]ua.StatusCode, len(args))
	for i, v := range vs {
		if i < len(declared) && hasNull(v, slices.Contains(defaults, declared[i].Name)) && decodes(in, i) {
			codes[i] = ua.StatusBadTypeMismatch
		}
	}
	// Unpack stops at the first argument it refuses: with the zero value in
	// its place it goes on to the next.
	for err := in.Unpack(vs); err != nil; err = in.Unpack(vs) {
		var ae *uamethod.ArgumentError
		if !errors.As(err, &ae) || ae.Index < 0 {
			return uamethod.StatusOf(err)
		}
		codes[ae.Index], vs[ae.Index] = ae.Status, zero[ae.Index]
	}
	if slices.ContainsFunc(codes, func(sc ua.StatusCode) bool { return sc != ua.StatusOK }) {
		return Refuse(ctx, codes)
	}
	return ua.StatusOK
}

// hasNull reports an ExtensionObject without a value, or an array with one:
// one of a DataType package ua does not know, and unless ok a null one.
func hasNull(v *ua.Variant, ok bool) bool {
	if v == nil {
		return false
	}
	null := func(eo *ua.ExtensionObject) bool {
		if eo == nil || eo.TypeID == nil || eo.TypeID.NodeID == nil || eo.TypeID.NodeID.Equal(ua.NewTwoByteNodeID(0)) {
			return !ok
		}
		return eo.Value == nil
	}
	switch x := v.Value().(type) {
	case *ua.ExtensionObject:
		return null(x)
	case []*ua.ExtensionObject:
		return slices.ContainsFunc(x, null)
	}
	return false
}

// undecoded are the types of the fields that have an ExtensionObject as it is.
var undecoded = []reflect.Type{
	reflect.TypeFor[*ua.ExtensionObject](), reflect.TypeFor[[]*ua.ExtensionObject](), reflect.TypeFor[*ua.Variant](),
}

// decodes reports whether field i of in has the body of its ExtensionObject.
func decodes(in Input, i int) bool {
	return !slices.Contains(undecoded, reflect.TypeOf(in).Elem().Field(i).Type)
}

// Pack returns the arguments of m (the output arguments if output) with
// values, the fields of a generated Input or Output type. The fields have the
// Go types of the declared arguments, so an error is a fault of the generated
// code: Pack panics.
func Pack(m *uamethod.Method, output bool, values ...any) []*ua.Variant {
	args, err := m.PackArguments(output, values...)
	if err != nil {
		panic(err)
	}
	return args
}
