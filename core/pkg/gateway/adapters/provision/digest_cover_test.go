package provision

// A plan is signed as the argument bytes of its attempt. This walks what apply
// reads (applyInput and the compiled plan in it, by reflection) and shows for
// every field that another value of it is other bytes, and another plan digest:
// the digest the next plan's base_plan_digest names, and by which a repeated
// apply and the read-back tell that a plan is applied already.
//
// quantum_posture: SHA-256 digests only; the ES256 and Ed25519 keys are never
// used to sign.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/internal/testkit/fieldwalk"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/internal/testkit/passkey"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/effectargs"
)

type doc = map[string]any

// at is the member path names, below d: "mandates.1.terms".
func at(d any, path string) doc {
	for step := range strings.SplitSeq(path, ".") {
		if list, ok := d.([]any); ok {
			d = list[int(step[0]-'0')]
		} else {
			d = d.(doc)[step]
		}
	}
	return d.(doc)
}

func credentialDoc(key *passkey.Authenticator) doc {
	b64 := base64.RawURLEncoding.EncodeToString
	return doc{"credential_id": b64(key.ID), "alg": key.Alg, "public_key_spki": b64(key.SPKI), "rp_id": key.RPID}
}

// fullPlan sets every member a provision plan has.
func fullPlan(key *passkey.Authenticator) doc {
	terms := func(targets []any, more doc) doc {
		out := doc{"effect_types": []any{"mail.send", "mail.read"}, "targets": targets}
		maps.Copy(out, more)
		return out
	}
	return doc{"schema": effectargs.AuthorityProvision, "org_ref": "org:acme", "version_ref": "v2", "stage": "constrained-live",
		"base_plan_digest": strings.Repeat("a", 64), "valid_from": "2026-09-26T12:00:00Z", "valid_until": "2026-12-26T12:00:00Z",
		"effect_types": []any{doc{"effect_type": "mail.send", "risk_class": "medium"}, doc{"effect_type": "mail.read", "risk_class": "low"},
			doc{"effect_type": "mail.sort", "risk_class": "low"}},
		"principals": []any{doc{"id": "org:acme", "kind": "service"}, doc{"id": "agt:a", "kind": "agent"}, doc{"id": "agt:b", "kind": "agent"},
			doc{"id": "usr_b", "kind": "human", "external_subject": doc{"system": "helm-control-plane", "id": "b"}, "credentials": []any{credentialDoc(key)}},
			doc{"id": "svc:x", "kind": "service", "ensure_only": true}},
		"disable_principals": []any{"agt:gone"},
		"mandates": []any{
			doc{"node": "org:acme", "holder": "org:acme", "parent": nil, "terms": terms([]any{"mail/1", "mail/2"}, nil)},
			doc{"node": "team", "holder": "agt:b", "parent": "org:acme", "terms": terms([]any{"mail/1", "mail/2"}, nil)},
			doc{"node": "seat", "holder": "agt:a", "parent": "org:acme", "terms": terms([]any{"mail/1"}, doc{"per_call_limit": 5, "approval_threshold": 4,
				"condition": `input.args.to == "a"`, "approval_required": []any{"mail.send"}, "risk_classes": doc{"mail.send": "high"}})}},
		"limits": []any{doc{"node": "org:acme", "unit": "cents", "measure": "sum", "window": "day", "span": 1, "value": 100},
			doc{"node": "seat", "unit": "cents", "measure": "sum", "window": "day", "span": 1, "value": 50}}}
}

func TestAPlanSignsWhatApplyReads(t *testing.T) {
	key, other, edwards := passkey.New(t, passkey.ES256, "app.helm.example"), passkey.New(t, passkey.ES256, "app.helm.example"), passkey.New(t, passkey.EdDSA, "app.helm.example")
	const seat, limit, human, enrolled = "mandates.2", "limits.1", "principals.3", "principals.3.credentials.0"
	set := func(path, member string, value any) func(doc) {
		return func(d doc) { at(d, path)[member] = value }
	}
	top := func(member string, value any) func(doc) { return func(d doc) { d[member] = value } }
	edits := map[string]func(doc){
		// The root mandate, its holder and its limits carry the organization's name.
		"org": func(d doc) {
			raw, err := json.Marshal(d)
			if err != nil {
				t.Fatal(err)
			}
			clear(d)
			if err := json.Unmarshal(bytes.ReplaceAll(raw, []byte("org:acme"), []byte("org:other")), &d); err != nil {
				t.Fatal(err)
			}
		},
		"version": top("version_ref", "v3"), "stage": top("stage", "certified-live"), "base": top("base_plan_digest", strings.Repeat("b", 64)),
		"from": top("valid_from", "2026-09-26T12:00:01Z"), "until": top("valid_until", "2026-12-26T12:00:01Z"),
		"disabled": top("disable_principals", []any{"agt:gone", "agt:too"}), "effect type": set("effect_types.2", "effect_type", "mail.move"),
		"risk": set("effect_types.2", "risk_class", "medium"), "principal": set("principals.4", "id", "svc:y"), "kind": set("principals.4", "kind", "agent"),
		"ensure only": set("principals.4", "ensure_only", false), "system": set(human+".external_subject", "system", "elsewhere"),
		"subject": set(human+".external_subject", "id", "c"), "credential": set(enrolled, "credential_id", base64.RawURLEncoding.EncodeToString(other.ID)),
		"key": set(enrolled, "public_key_spki", base64.RawURLEncoding.EncodeToString(other.SPKI)), "relying party": set(enrolled, "rp_id", "b.example"),
		"algorithm": func(d doc) { at(d, human)["credentials"] = []any{credentialDoc(edwards)} },
		"node": func(d doc) {
			at(d, seat)["node"], at(d, limit)["node"] = "seat-2", "seat-2"
		},
		"holder": set(seat, "holder", "agt:b"), "parent": set(seat, "parent", "team"), "effect types": set(seat+".terms", "effect_types", []any{"mail.send"}),
		"targets": set(seat+".terms", "targets", []any{"mail/2"}), "approval": set(seat+".terms", "approval_required", []any{"mail.read"}),
		"threshold": set(seat+".terms", "approval_threshold", 3), "ceiling": set(seat+".terms", "per_call_limit", 6),
		"condition": set(seat+".terms", "condition", `input.args.to == "b"`), "raised": set(seat+".terms", "risk_classes", doc{"mail.send": "irreversible"}),
		"limited node": set(limit, "node", "team"), "unit": set(limit, "unit", "euros"), "measure": set(limit, "measure", "count"),
		"window": set(limit, "window", "hour"), "span": set(limit, "span", 2), "value": set(limit, "value", 51),
	}
	check := func(effectType string, edit func(doc)) (*Compiled, []byte) {
		t.Helper()
		d := fullPlan(key)
		edit(d)
		raw, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		c, err := Check(effectType, raw)
		if err != nil {
			t.Fatalf("a changed plan must stay a plan: %v", err)
		}
		return c, raw
	}
	base, signed := check(effectargs.AuthorityProvision, func(doc) {})
	before := map[string]string{}
	flatten("", reflect.ValueOf(base).Elem(), before)

	noticed := map[string]bool{}
	for path := range fieldsOf("", reflect.TypeFor[Compiled]()) {
		noticed[path] = false
	}
	compare := func(name string, c *Compiled, raw []byte) {
		after := map[string]string{}
		flatten("", reflect.ValueOf(c).Elem(), after)
		moved := 0
		for path := range maps.Keys(noticed) {
			if before[path] == after[path] {
				continue
			}
			moved++
			noticed[path] = noticed[path] || !bytes.Equal(signed, raw)
			if path != "Plan.BaseDigest" && c.Plan.Digest == base.Plan.Digest {
				t.Errorf("%s: %s differs and the plan digest is the same", name, path)
			}
		}
		if moved == 0 {
			t.Errorf("%s changes nothing that apply reads", name)
		}
	}
	for name, edit := range edits {
		c, raw := check(effectargs.AuthorityProvision, edit)
		compare(name, c, raw)
	}
	narrowed, raw := check(effectargs.AuthorityNarrow, func(d doc) {
		d["schema"] = effectargs.AuthorityNarrow
		delete(at(d, human), "credentials")
	})
	compare("the schema", narrowed, raw)
	fieldwalk.Decided(t, "a plan", noticed, map[string]string{
		"Nodes[].Limits[].MandateID": "the mandate the node becomes; apply sets it",
	})

	// Beside the plan, apply reads who asked, who approved and which attempt.
	input := map[string]bool{}
	for field := range fieldNames(reflect.TypeFor[applyInput]()) {
		input[field] = slices.Contains([]string{"compiled", "approver", "attemptID"}, field)
	}
	fieldwalk.Decided(t, "applying a plan", input, map[string]string{
		"requester": "a column of the attempt's row, which the signed attempt id names; the plan may not disable it, and mandates record it",
	})
}

// The plan digest is over the plan as it is spelled: two normal forms of one
// letter are two conditions, and the order of a list is part of the plan. The
// order of members and the space between them are not.
func TestThePlanDigestTellsSpellingsApart(t *testing.T) {
	key := passkey.New(t, passkey.ES256, "app.helm.example")
	digest := func(edit func(doc), indent string) string {
		t.Helper()
		d := fullPlan(key)
		edit(d)
		raw, err := json.MarshalIndent(d, "", indent)
		if err != nil {
			t.Fatal(err)
		}
		c, err := Check(effectargs.AuthorityProvision, raw)
		if err != nil {
			t.Fatal(err)
		}
		return c.Plan.Digest
	}
	condition := func(to string) func(doc) {
		return func(d doc) { at(d, "mandates.2.terms")["condition"] = fmt.Sprintf("input.args.to == %q", to) }
	}
	seen := map[string]string{}
	for name, d := range map[string]string{
		"the plan": digest(func(doc) {}, ""), "a composed letter": digest(condition("\u00e9"), ""), "a decomposed letter": digest(condition("e\u0301"), ""),
		"another order of targets": digest(func(d doc) { slices.Reverse(at(d, "mandates.0.terms")["targets"].([]any)) }, ""),
	} {
		if first, ok := seen[d]; ok {
			t.Errorf("one plan digest for %s and %s", first, name)
		}
		seen[d] = name
	}
	if digest(func(doc) {}, "") != digest(func(doc) {}, "\t") {
		t.Error("space between the members moves the plan digest")
	}
}

func isLeaf(t reflect.Type) bool {
	switch t.Kind() {
	case reflect.Struct:
		return t == reflect.TypeFor[time.Time]()
	case reflect.Slice:
		return isLeaf(t.Elem())
	case reflect.Pointer:
		return t.Elem().Kind() != reflect.Struct
	}
	return true
}

// fieldsOf is every leaf field below t, with "[]" for any element of a list.
func fieldsOf(path string, t reflect.Type) map[string]bool {
	out := map[string]bool{}
	switch {
	case isLeaf(t):
		out[path] = true
	case t.Kind() == reflect.Struct:
		for i := range t.NumField() {
			maps.Copy(out, fieldsOf(strings.TrimPrefix(path+"."+t.Field(i).Name, "."), t.Field(i).Type))
		}
	case t.Kind() == reflect.Slice:
		return fieldsOf(path+"[]", t.Elem())
	default:
		return fieldsOf(path, t.Elem())
	}
	return out
}

// flatten writes the values below v by the paths of fieldsOf, all the elements
// of a list under one path.
func flatten(path string, v reflect.Value, into map[string]string) {
	switch {
	case isLeaf(v.Type()):
		if v.Kind() == reflect.Pointer && !v.IsNil() {
			v = v.Elem()
		}
		into[path] += fmt.Sprintf("%#v;", v.Interface())
	case v.Kind() == reflect.Struct:
		for i := range v.NumField() {
			flatten(strings.TrimPrefix(path+"."+v.Type().Field(i).Name, "."), v.Field(i), into)
		}
	case v.Kind() == reflect.Slice:
		for i := range v.Len() {
			flatten(path+"[]", v.Index(i), into)
		}
	case !v.IsNil():
		flatten(path, v.Elem(), into)
	}
}

func fieldNames(t reflect.Type) map[string]bool {
	out := map[string]bool{}
	for i := range t.NumField() {
		out[t.Field(i).Name] = true
	}
	return out
}
