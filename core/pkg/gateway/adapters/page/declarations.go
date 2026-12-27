package page

import (
	"crypto/sha256"
	"time"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/adapters"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/interfaces"
)

const (
	digestSchema = `{"type":"string","pattern":"^[0-9a-f]{64}$","maxLength":64}`
	priorSchema  = `{"type":"string","pattern":"^([0-9a-f]{64})?$","maxLength":64}`
	siteSchema   = `{"type":"string","maxLength":128}`
	hostSchema   = `{"type":"string","minLength":4,"maxLength":253}`
	labelSchema  = `{"type":"string","maxLength":63}`
	idSchema     = `{"type":"string","maxLength":64}`
)

func closed(required, properties string) []byte {
	return []byte(`{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","additionalProperties":false,"required":[` +
		required + `],"properties":{` + properties + `}}`)
}

// argumentSchema names the act in its arguments. The approval digest covers the
// arguments and not the effect type, so this is how an approver signs the act.
func argumentSchema(effectType string) string { return "helm." + effectType + ".v1" }

func arguments(effectType, required, properties string) []byte {
	return closed(`"schema",`+required, `"schema":{"const":"`+argumentSchema(effectType)+`"},`+properties)
}

var (
	// The results are the signed payloads themselves.
	liveResult = closed(`"site","release","attempt"`, `"site":`+siteSchema+`,"release":`+priorSchema+`,"attempt":`+idSchema)
	hostResult = closed(`"host","site","name","attempt"`,
		`"host":`+hostSchema+`,"site":`+siteSchema+`,"name":`+labelSchema+`,"release":`+digestSchema+`,"attempt":`+idSchema)
)

var declarations = []adapters.Declaration{
	{
		EffectType: Publish, RiskClass: adapters.RiskMedium, Reversible: adapters.ReversibleYes,
		Description: "Puts one finished, screened release of a site's pages at its public address. Publishing the release that was there before undoes it.",
		ArgumentSchema: arguments(Publish, `"release","expected_release"`,
			`"release":`+digestSchema+`,"expected_release":`+priorSchema),
		ResultSchemaID: liveType, ResultSchema: liveResult,
	},
	{
		EffectType: Close, RiskClass: adapters.RiskLow, Reversible: adapters.ReversibleYes,
		Description:    "Takes a site's pages down: its addresses show that nothing is published.",
		ArgumentSchema: arguments(Close, `"expected_release"`, `"expected_release":`+digestSchema),
		ResultSchemaID: liveType, ResultSchema: liveResult,
	},
	{
		EffectType: Attach, RiskClass: adapters.RiskLow, Reversible: adapters.ReversibleYes,
		Description: "Makes a host name show a site: its own name under the pages' domain, or a domain whose DNS names the site. With a release, the host shows that release only.",
		ArgumentSchema: arguments(Attach, `"host","name"`,
			`"host":`+hostSchema+`,"name":`+labelSchema+`,"release":`+digestSchema),
		ResultSchemaID: hostType, ResultSchema: hostResult,
	},
	{
		EffectType: Detach, RiskClass: adapters.RiskLow, Reversible: adapters.ReversibleYes,
		Description:    "Stops a host name from showing a site and frees the name.",
		ArgumentSchema: arguments(Detach, `"host"`, `"host":`+hostSchema),
		ResultSchemaID: hostType, ResultSchema: hostResult,
	},
}

func init() {
	for i := range declarations {
		d := &declarations[i]
		d.Idempotent, d.Observable, d.Mediation = adapters.IdempotentConditional, adapters.ObservableYes, adapters.MediationEnforced
		d.TargetForm, d.Grantable, d.Quote = "page/{site}", true, []adapters.Amount{{Unit: "count", Amount: 1}}
		d.Notes = "One conditional write of a record the gateway signs. The page edge serves nothing without that signature, " +
			"so another writer of the bucket can break or delete a page but not put one up. An operator with the bucket's " +
			"own credential can put an earlier signed record back."
	}
}

func declarationOf(effectType string) adapters.Declaration {
	for _, d := range declarations {
		if d.EffectType == effectType {
			return d
		}
	}
	return adapters.Declaration{}
}

// Declarations implements adapters.Adapter.
func (a *Adapter) Declarations() []adapters.Declaration {
	return append([]adapters.Declaration(nil), declarations...)
}

func observation(evidence []byte, result *interfaces.Artifact) *adapters.Observation {
	sum := sha256.Sum256(evidence)
	return &adapters.Observation{Source: "page.readback", TrustClass: "provider_readback",
		EvidenceDigest: sum[:], ObservedAt: time.Now().UTC(), Artifact: result}
}
