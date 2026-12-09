package sandbox

import (
	"context"
	"crypto/sha256"
	"fmt"
	"regexp"
	"strconv"
	"unicode/utf8"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/contracts/actuators"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
)

const readTSVSchemaID = "helm.sandbox.read_tsv.v1"
const readTSVResultID = "helm.sandbox.read_tsv.result.v1"
const maxTotalsBytes = 16 * 1024

const readTSVArgumentSchema = `{
  "$schema":"https://json-schema.org/draft/2020-12/schema",
  "type":"object","additionalProperties":false,"required":["schema"],
  "properties":{"schema":{"const":"helm.sandbox.read_tsv.v1"}}
}`
const readTSVResultSchema = `{
  "$id":"helm.sandbox.read_tsv.result.v1",
  "type":"object","additionalProperties":false,
  "required":["provider","sandbox_id","content_tsv","content_sha256"],
  "properties":{
    "provider":{"const":"docker"},
    "sandbox_id":{"type":"string","pattern":"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$"},
    "content_tsv":{"type":"string","minLength":1,"maxLength":16384},
    "content_sha256":{"type":"string","pattern":"^[a-f0-9]{64}$"}
  }
}`

func readTSVDeclaration() adapters.Declaration {
	return adapters.Declaration{
		EffectType: EffectReadTSV, RiskClass: adapters.RiskLow, Idempotent: adapters.IdempotentYes,
		Observable: adapters.ObservablePartial, Reversible: adapters.ReversibleNotApplicable, Mediation: adapters.MediationEnforced,
		Grantable: true, RequiresDisclosurePolicy: true, TargetForm: "sandbox/docker/{sandbox_id}",
		ArgumentSchema: []byte(readTSVArgumentSchema), ResultSchemaID: readTSVResultID, ResultSchema: []byte(readTSVResultSchema),
		Description: "Reads the existing totals.tsv produced by sandbox.aggregate_tsv in a tenant-owned Docker sandbox.",
		Notes:       "Returns up to 16 KiB of complete UTF-8 totals and their SHA-256 digest. The file is sandbox-reported.",
	}
}

func validateReadTSV(raw []byte) *adapters.Refusal {
	var fields map[string]string
	if r := decode(raw, &fields); r != nil {
		return r
	}
	if len(fields) != 1 || fields["schema"] != readTSVSchemaID {
		return schemaViolation("expected the single field schema with value %s", readTSVSchemaID)
	}
	return nil
}

// The pinned image provides Linux procfs. Compare the kernel path of the open
// descriptor before reading it, so replacing a directory entry cannot redirect
// the read between a path check and head. Neither paths nor commands are input.
const readTotals = `[ -d "$1" ] && [ ! -L "$1" ] && [ -f "$1/$2" ] && [ ! -L "$1/$2" ] || exit 1
exec 3<"$1/$2"
[ -f "/proc/$$/fd/3" ] && [ "$(readlink "/proc/$$/fd/3")" = "$1/$2" ] || exit 1
head -c "$3" <&3`

var totalsFormat = regexp.MustCompile(`^item\trows\tunits\n([^\x00-\x1f\x7f]{1,64}\t[1-9][0-9]*\t-?[0-9]+\n)+$`)

type totalsFile struct {
	sandboxID string
	content   []byte
}

func (a *Adapter) readTSV(ctx context.Context, creds adapters.TokenSource, effect adapters.Effect) (totalsFile, *adapters.Refusal) {
	if r := validateReadTSV(effect.Arguments); r != nil {
		return totalsFile{}, r
	}
	o, r := a.resolve(ctx, creds, effect, true)
	if r != nil {
		return totalsFile{}, r
	}
	info, r := o.ownedForEffect(EffectReadTSV)
	if r != nil {
		return totalsFile{}, r
	}
	if info.Status != actuators.StatusRunning {
		return totalsFile{}, adapters.Refuse(contracts.ReasonPreconditionFailed, "the sandbox is not running")
	}
	body, r := o.readRecord([]string{"sh", "-c", readTotals, "read-tsv", aggregateDir, "totals.tsv", strconv.Itoa(maxTotalsBytes + 1)})
	if r != nil {
		return totalsFile{}, r
	}
	if len(body) > maxTotalsBytes {
		return totalsFile{}, adapters.Refuse(contracts.ReasonProviderResponseTooLarge, "totals.tsv exceeds %d bytes", maxTotalsBytes)
	}
	if !utf8.Valid(body) || !totalsFormat.Match(body) {
		return totalsFile{}, adapters.Refuse(contracts.ReasonConnectorContractDrift, "the file does not match the aggregate totals format")
	}
	return totalsFile{sandboxID: o.id, content: body}, nil
}

func (a *Adapter) observeReadTSV(ctx context.Context, creds adapters.TokenSource, effect adapters.Effect) adapters.ObserveResult {
	file, r := a.readTSV(ctx, creds, effect)
	if r != nil {
		return unknown(r)
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(file.content))
	result := map[string]any{"provider": "docker", "sandbox_id": file.sandboxID, "content_tsv": string(file.content), "content_sha256": digest}
	evidence := map[string]any{"sandbox_id": file.sandboxID, "file": "totals.tsv", "content_sha256": digest}
	obs, err := a.observation(trustSandbox, readTSVResultID, result, evidence)
	if err != nil {
		return unknown(adapters.Refuse(contracts.ReasonConnectorContractDrift, "%s", describe(err)))
	}
	return settle(obs, "", false)
}
