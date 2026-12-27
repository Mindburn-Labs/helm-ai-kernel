package modelgw

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"strings"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/admission"
	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/gateway/modelbound"
)

// OpenRouterUpstream identifies the provider allowed to receive a route's
// requests. OpenRouter uses slugs in requests and display names in responses.
type OpenRouterUpstream admission.ModelServingProvider

var (
	openRouterModelPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*/[a-zA-Z0-9][a-zA-Z0-9._-]*$`)
	errUpstreamAttribution = errors.New("the response did not establish the configured OpenRouter provider")
)

// Preserve the distinction between an omitted pin and a malformed attempt to
// configure one. encoding/json otherwise accepts null as an absent pointer.
func (r *Route) UnmarshalJSON(raw []byte) error {
	type routeFields Route
	var fields struct {
		*routeFields
		Pin json.RawMessage `json:"openrouter_upstream"`
	}
	fields.routeFields = (*routeFields)(r)
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&fields); err != nil {
		return err
	}
	if fields.Pin == nil {
		return nil
	}
	var pin OpenRouterUpstream
	dec = json.NewDecoder(bytes.NewReader(fields.Pin))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&pin); err != nil {
		return err
	}
	r.OpenRouterUpstream = &pin
	return nil
}

// requestPreference is the provider object a pinned route forwards: the one
// provider first in order and alone in only, no fallback, and data_collection
// deny, so OpenRouter refuses the call rather than send it to an endpoint that
// may store or train on the request. The base slug never matches a service-tier
// endpoint such as openai/fast.
func (pin OpenRouterUpstream) requestPreference() json.RawMessage {
	// Slug is restricted to ASCII letters, digits and hyphens at config load.
	return json.RawMessage(`{"order":["` + pin.Slug + `"],"only":["` + pin.Slug + `"],"allow_fallbacks":false,"data_collection":"deny"}`)
}

// reportedProvider reads only router-owned envelope fields. A provider name
// in generated text, tool arguments or a user's own metadata is not evidence.
func (pin OpenRouterUpstream) reportedProvider(raw []byte, stream bool) (string, error) {
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("[DONE]")) {
		return "", nil
	}
	if err := modelbound.CheckNoDuplicateKeys(raw); err != nil {
		return "", errUpstreamAttribution
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return "", errUpstreamAttribution
	}
	// The Responses and Messages streaming APIs put their response envelope
	// inside specific events. Other nested objects may contain model output.
	if stream {
		var eventType string
		_ = json.Unmarshal(fields["type"], &eventType)
		inner := ""
		switch eventType {
		case "response.created", "response.in_progress", "response.completed", "response.incomplete":
			inner = "response"
		case "message_start":
			inner = "message"
		}
		if inner != "" {
			var nested map[string]json.RawMessage
			if json.Unmarshal(fields[inner], &nested) != nil || nested == nil {
				return "", errUpstreamAttribution
			}
			top, err := pin.envelopeProvider(fields)
			if err != nil {
				return "", err
			}
			inside, err := pin.envelopeProvider(nested)
			if err != nil || inside != "" {
				return inside, err
			}
			return top, nil
		}
	}
	return pin.envelopeProvider(fields)
}

func (pin OpenRouterUpstream) envelopeProvider(fields map[string]json.RawMessage) (string, error) {
	var actual string
	if name, ok := fields["provider"]; ok {
		if json.Unmarshal(name, &actual) != nil || actual != pin.Name {
			return "", errUpstreamAttribution
		}
	}
	if metadata, ok := fields["openrouter_metadata"]; ok {
		var routing struct {
			Attempts []struct {
				Provider string `json:"provider"`
				Status   int    `json:"status"`
			} `json:"attempts"`
		}
		if json.Unmarshal(metadata, &routing) != nil {
			return "", errUpstreamAttribution
		}
		for _, attempt := range routing.Attempts {
			// A list of eligible or selected endpoints alone describes a
			// routing decision. Only a successful attempt identifies service.
			if attempt.Provider != pin.Name && attempt.Provider != pin.Slug {
				return "", errUpstreamAttribution
			}
			if actual == "" && attempt.Status >= 200 && attempt.Status < 300 {
				actual = attempt.Provider
			}
		}
	}
	return actual, nil
}

// matchesObservation requires the archived response to have passed attribution
// under this pin, including when a retry finds an attempt from an older config.
func (pin OpenRouterUpstream) matchesObservation(ob *admission.Observation) bool {
	if ob == nil {
		return false
	}
	source, _, _ := strings.Cut(ob.Source, "?") // without the reported model
	served := admission.ModelServingProvider(pin)
	if source == served.ObservationSource() {
		return true
	}
	served.Name = pin.Slug
	return source == served.ObservationSource()
}
