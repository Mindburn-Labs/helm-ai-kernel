package sandbox

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts/actuators"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
)

// Only the immutable image with the qualified BusyBox implementation is accepted.
const aggregateImage = "alpine@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab"
const aggregateDir = "/tmp/helm-two-tasks"
const aggregateSchemaID = "helm.sandbox.aggregate_tsv.v1"
const aggregateResultID = "helm.sandbox.aggregate_tsv.result.v1"

const aggregateArgumentSchema = `{
  "$schema":"https://json-schema.org/draft/2020-12/schema",
  "type":"object","additionalProperties":false,"required":["schema","source_tsv"],
  "properties":{
    "schema":{"const":"helm.sandbox.aggregate_tsv.v1"},
    "source_tsv":{"type":"string","maxLength":4096,
      "pattern":"^item\\tunits\\n([^\\x00-\\x1f\\x7f]{1,64}\\t-?[0-9]{1,6}\\n)+$"}
  }
}`
const aggregateResultSchema = `{
  "$id":"helm.sandbox.aggregate_tsv.result.v1",
  "type":"object","additionalProperties":false,"required":["provider","sandbox_id","state"],
  "properties":{
    "provider":{"const":"docker"},
    "sandbox_id":{"type":"string","pattern":"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$"},
    "state":{"enum":["completed","failed"]},
    "source_sha256":{"type":"string","pattern":"^[a-f0-9]{64}$"},
    "output_sha256":{"type":"string","pattern":"^[a-f0-9]{64}$"}
  },
  "if":{"properties":{"state":{"const":"completed"}}},
  "then":{"required":["source_sha256","output_sha256"]},
  "else":{"not":{"anyOf":[{"required":["source_sha256"]},{"required":["output_sha256"]}]}}
}`

func aggregateDeclaration() adapters.Declaration {
	return adapters.Declaration{
		EffectType: EffectAggregateTSV, RiskClass: adapters.RiskMedium, Idempotent: adapters.IdempotentConditional,
		Observable: adapters.ObservablePartial, Reversible: adapters.ReversibleYes, Mediation: adapters.MediationEnforced,
		Grantable: true, Quote: []adapters.Amount{{Unit: "count", Amount: 1}},
		TargetForm: "sandbox/docker/{sandbox_id}", ArgumentSchema: []byte(aggregateArgumentSchema),
		ResultSchemaID: aggregateResultID, ResultSchema: []byte(aggregateResultSchema),
		Description: "Groups item/units TSV rows in a tenant-owned Docker sandbox and writes source.tsv and totals.tsv.",
		Notes: "One transform per sandbox. Requires the pinned Alpine image " + aggregateImage +
			". The sandbox reports the resulting file bytes. Terminating it removes the files.",
	}
}

type aggregateArgs struct {
	Schema string `json:"schema"`
	Source string `json:"source_tsv"`
}

var aggregateSource = regexp.MustCompile(`^item\tunits\n([^\x00-\x1f\x7f]{1,64}\t-?[0-9]{1,6}\n)+$`)

func parseAggregate(raw []byte) (aggregateArgs, *adapters.Refusal) {
	// Decode to a map so that field names match JSON Schema case-sensitively.
	var fields map[string]string
	if r := decode(raw, &fields); r != nil {
		return aggregateArgs{}, r
	}
	a := aggregateArgs{Schema: fields["schema"], Source: fields["source_tsv"]}
	if len(fields) != 2 || a.Schema != aggregateSchemaID || utf8.RuneCountInString(a.Source) > 4096 || !aggregateSource.MatchString(a.Source) {
		return a, schemaViolation("expected helm.sandbox.aggregate_tsv.v1 and bounded item/units TSV rows")
	}
	return a, nil
}

func (o *op) ownedForEffect(effectType string) (*actuators.Info, *adapters.Refusal) {
	info, r := o.owned()
	if r != nil {
		return nil, r
	}
	if (effectType == EffectAggregateTSV || effectType == EffectReadTSV) && (o.name != "docker" || info.Runtime != aggregateImage) {
		return nil, adapters.Refuse(contracts.ReasonPreconditionFailed, "%s requires the pinned Docker runtime %s", effectType, aggregateImage)
	}
	return info, nil
}

// The input is a positional argument to a fixed program. mkdir claims the
// output directory exclusively. A different attempt cannot overwrite it.
// Prefix awk keys so numeric-looking item names retain their spelling.
func (a aggregateArgs) command() execArgs {
	const script = `export LC_ALL=C
umask 077
mkdir "$1"
cd "$1"
printf '%s' "$2" > source.tsv
awk -F '\t' 'NR > 1 { k = ":" $1; rows[k]++; units[k] += $2 }
END { for (k in rows) printf "%s\t%d\t%.0f\n", substr(k, 2), rows[k], units[k] }' source.tsv > groups.tsv
printf 'item\trows\tunits\n' > totals.tsv
sort groups.tsv >> totals.tsv`
	return execArgs{Command: []string{"sh", "-eu", "-c", script, "aggregate-tsv", aggregateDir, a.Source},
		Workdir: "/tmp", TimeoutSeconds: 30}
}

// expectedTotals computes an independent oracle for the files read from Docker.
func (a aggregateArgs) expectedTotals() string {
	type group struct{ rows, units int }
	groups := map[string]group{}
	var items []string
	for _, row := range strings.Split(strings.TrimSuffix(strings.TrimPrefix(a.Source, "item\tunits\n"), "\n"), "\n") {
		item, value, _ := strings.Cut(row, "\t")
		units, _ := strconv.Atoi(value) // parseAggregate validated every field.
		g, seen := groups[item]
		if !seen {
			items = append(items, item)
		}
		g.rows++
		g.units += units
		groups[item] = g
	}
	sort.Strings(items)
	var out strings.Builder
	out.WriteString("item\trows\tunits\n")
	for _, item := range items {
		g := groups[item]
		fmt.Fprintf(&out, "%s\t%d\t%d\n", item, g.rows, g.units)
	}
	return out.String()
}

func (o *op) observeAggregate(a *Adapter, args aggregateArgs) adapters.ObserveResult {
	info, r := o.ownedForEffect(EffectAggregateTSV)
	if r != nil {
		return unknown(r)
	}
	if info.Status != actuators.StatusRunning {
		return unknown(adapters.Refuse(contracts.ReasonPreconditionFailed, "the sandbox is not running"))
	}
	raw, r := o.readRecord(statusArgv(o.attempt))
	if r != nil {
		return unknown(r)
	}
	st, err := parseStatus(raw)
	if err != nil {
		return unknown(adapters.Refuse(contracts.ReasonConnectorContractDrift, "%s", describe(err)))
	}
	if st.kind != "done" {
		return unknown(adapters.Refuse(contracts.ReasonProviderError, "no completed aggregation record for this attempt"))
	}
	result := map[string]any{"provider": o.name, "sandbox_id": o.id, "state": "failed"}
	evidence := map[string]any{"record": string(raw)}
	mismatch := "aggregation exited unsuccessfully"
	if st.rc == 0 {
		mismatch = ""
		for _, file := range []struct{ name, field, expected string }{
			{"source.tsv", "source_sha256", args.Source},
			{"totals.tsv", "output_sha256", args.expectedTotals()},
		} {
			const readFile = `[ -d "$1" ] && [ ! -L "$1" ] && [ -f "$1/$2" ] && [ ! -L "$1/$2" ] && head -c "$3" "$1/$2"`
			body, r := o.readRecord([]string{"sh", "-c", readFile, "aggregate-read", aggregateDir, file.name, strconv.Itoa(len(file.expected) + 1)})
			if r != nil {
				return unknown(r)
			}
			sum := fmt.Sprintf("%x", sha256.Sum256(body))
			evidence[file.field+"_bounded"] = sum
			if !bytes.Equal(body, []byte(file.expected)) {
				mismatch = file.name + " differs from the expected TSV"
				break
			}
			result[file.field] = sum
		}
	}
	if mismatch == "" {
		result["state"] = "completed"
	} else {
		delete(result, "source_sha256")
		delete(result, "output_sha256")
	}
	obs, err := a.observation(trustSandbox, aggregateResultID, result, evidence)
	if err != nil {
		return unknown(adapters.Refuse(contracts.ReasonConnectorContractDrift, "%s", describe(err)))
	}
	return settle(obs, mismatch, false)
}
