// Package fieldwalk changes a value one field at a time, for tests that ask
// whether a signature covers everything it should. The fields come from the
// type, by reflection, so a field somebody adds later is walked too: a test
// that keeps the fields left out of a signature by name fails until the new one
// is signed or put on that list with a reason.
package fieldwalk

import (
	"fmt"
	"maps"
	"reflect"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// Struct returns one copy of the sample for every leaf field its type has, with
// that leaf changed, by the leaf's path ("Invocation.Quote[0].Unit"). sample
// builds a new value each time, so the copies share nothing. A nil pointer or
// an empty slice hides the fields below it, so it fails the test.
func Struct[T any](t testing.TB, sample func() T) map[string]T {
	t.Helper()
	out := map[string]T{}
	var walk func(path string, at func(reflect.Value) reflect.Value)
	walk = func(path string, at func(reflect.Value) reflect.Value) {
		first := sample()
		v := at(reflect.ValueOf(&first).Elem())
		if leaf(v.Type()) {
			changed := sample()
			changeValue(t, path, at(reflect.ValueOf(&changed).Elem()))
			out[path] = changed
			return
		}
		switch v.Kind() {
		case reflect.Pointer:
			if v.IsNil() {
				t.Fatalf("fieldwalk: the sample leaves %s nil, so the fields below it are not walked", path)
			}
			walk(path, func(root reflect.Value) reflect.Value { return at(root).Elem() })
		case reflect.Slice:
			if v.Len() == 0 {
				t.Fatalf("fieldwalk: the sample leaves %s empty, so its elements are not walked", path)
			}
			for i := range v.Len() {
				walk(fmt.Sprintf("%s[%d]", path, i), func(root reflect.Value) reflect.Value { return at(root).Index(i) })
			}
		case reflect.Struct:
			for i := range v.NumField() {
				name := v.Type().Field(i).Name
				if path != "" {
					name = path + "." + name
				}
				walk(name, func(root reflect.Value) reflect.Value { return settable(at(root).Field(i)) })
			}
		default:
			t.Fatalf("fieldwalk: %s is a %s, which this walk does not change", path, v.Type())
		}
	}
	walk("", func(root reflect.Value) reflect.Value { return root })
	return out
}

func leaf(t reflect.Type) bool {
	switch t.Kind() {
	case reflect.String, reflect.Bool, reflect.Int, reflect.Int32, reflect.Int64, reflect.Uint32, reflect.Uint64:
		return true
	case reflect.Slice:
		return t.Elem().Kind() == reflect.Uint8
	}
	return t == reflect.TypeFor[time.Time]()
}

// settable is the field itself, also where its name is unexported: a test
// beside the code walks that code's own types.
func settable(field reflect.Value) reflect.Value {
	return reflect.NewAt(field.Type(), field.Addr().UnsafePointer()).Elem()
}

func changeValue(t testing.TB, path string, v reflect.Value) {
	t.Helper()
	switch {
	case v.Type() == reflect.TypeFor[time.Time]():
		v.Set(reflect.ValueOf(v.Interface().(time.Time).Add(time.Second)))
	case v.Kind() == reflect.String:
		v.SetString(v.String() + "x")
	case v.Kind() == reflect.Bool:
		v.SetBool(!v.Bool())
	case v.CanInt():
		v.SetInt(v.Int() + 1)
	case v.CanUint():
		v.SetUint(v.Uint() + 1)
	default:
		if v.Len() == 0 {
			t.Fatalf("fieldwalk: the sample leaves %s empty", path)
		}
		v.SetBytes(flipped(v.Bytes()))
	}
}

func flipped(b []byte) []byte {
	out := slices.Clone(b)
	out[len(out)-1] ^= 1
	return out
}

// Message is Struct for a protobuf message, by the fields of its descriptor
// ("effect.effect_type", "quote[0].amount"). other gives the value of a leaf
// whose change must stay a valid one, such as another provider that exists. A
// field the sample does not set fails the test, except the other members of a
// oneof, which are walked as a switch to that member.
func Message[M proto.Message](t testing.TB, sample M, other map[string]any) map[string]M {
	t.Helper()
	out := map[string]M{}
	unused := maps.Clone(other)
	var walk func(prefix string, at func(protoreflect.Message) protoreflect.Message)
	walk = func(prefix string, at func(protoreflect.Message) protoreflect.Message) {
		m := at(sample.ProtoReflect())
		fields := m.Descriptor().Fields()
		for i := range fields.Len() {
			f := fields.Get(i)
			path := prefix + string(f.Name())
			switch {
			case f.IsMap() || f.IsList() && f.Message() == nil:
				t.Fatalf("fieldwalk: %s is a kind of field this walk does not change", path)
			case !m.Has(f) && f.ContainingOneof() == nil:
				t.Fatalf("fieldwalk: the sample does not set %s: set it, and decide whether it is signed", path)
			case f.IsList():
				for j := range m.Get(f).List().Len() {
					walk(fmt.Sprintf("%s[%d].", path, j), func(root protoreflect.Message) protoreflect.Message {
						return at(root).Mutable(f).List().Get(j).Message()
					})
				}
			case f.Message() != nil && f.Message().FullName() != "google.protobuf.Timestamp":
				walk(path+".", func(root protoreflect.Message) protoreflect.Message { return at(root).Mutable(f).Message() })
			default:
				changed := proto.CloneOf(sample)
				if value, ok := other[path]; ok {
					delete(unused, path)
					at(changed.ProtoReflect()).Set(f, protoreflect.ValueOf(value))
				} else {
					changeField(t, path, at(changed.ProtoReflect()), f)
				}
				out[path] = changed
			}
		}
	}
	walk("", func(root protoreflect.Message) protoreflect.Message { return root })
	for path := range unused {
		t.Errorf("fieldwalk: another value is given for %s, which the message does not have", path)
	}
	return out
}

func changeField(t testing.TB, path string, m protoreflect.Message, f protoreflect.FieldDescriptor) {
	t.Helper()
	v := m.Get(f)
	switch f.Kind() {
	case protoreflect.StringKind:
		v = protoreflect.ValueOfString(v.String() + "x")
	case protoreflect.BytesKind:
		v = protoreflect.ValueOfBytes(flipped(v.Bytes()))
	case protoreflect.Int32Kind:
		v = protoreflect.ValueOfInt32(int32(v.Int()) + 1) // #nosec G115 -- a test's own small number
	case protoreflect.Int64Kind:
		v = protoreflect.ValueOfInt64(v.Int() + 1)
	case protoreflect.EnumKind:
		next := v.Enum() + 1
		if f.Enum().Values().ByNumber(next) == nil {
			next = v.Enum() - 1
		}
		v = protoreflect.ValueOfEnum(next)
	case protoreflect.MessageKind: // a Timestamp
		seconds := f.Message().Fields().ByName("seconds")
		at := m.Mutable(f).Message()
		at.Set(seconds, protoreflect.ValueOfInt64(at.Get(seconds).Int()+1))
		return
	default:
		t.Fatalf("fieldwalk: %s is a %s, which this walk does not change", path, f.Kind())
	}
	m.Set(f, v)
}

// Decided compares which changes a signature noticed with the fields that are
// meant to stay out of it, each with its reason. It fails for a field that is
// in neither, for one on the list that is signed after all, and for one on the
// list that no longer exists.
func Decided(t testing.TB, what string, noticed map[string]bool, leftOut map[string]string) {
	t.Helper()
	if len(noticed) == 0 {
		t.Fatalf("%s: no field was walked", what)
	}
	for _, path := range slices.Sorted(maps.Keys(noticed)) {
		reason, out := leftOut[path]
		switch {
		case !noticed[path] && !out:
			t.Errorf("%s: %s changes and the signature does not notice it. Sign it, or list it with the reason it stays out", what, path)
		case noticed[path] && out:
			t.Errorf("%s: %s is signed; take it off the list of fields left out (%s)", what, path, reason)
		}
	}
	for path := range leftOut {
		if _, ok := noticed[path]; !ok {
			t.Errorf("%s: %s is listed as left out, and there is no such field", what, path)
		}
	}
}
