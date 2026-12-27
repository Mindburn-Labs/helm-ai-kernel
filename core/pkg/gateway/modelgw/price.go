package modelgw

import (
	"errors"
	"math"
)

const microsPerMillion int64 = 1_000_000

// errOverflow: a price computation that does not fit an int64 is refused,
// never wrapped (ARITHMETIC_OVERFLOW at the gateway's edge).
var errOverflow = errors.New("the price of the call overflows")

// Usage is what a provider reported for one call, normalized: InputTokens are
// the tokens billed at the input price (cached and cache-written tokens are
// counted separately), OutputTokens include reasoning and thinking tokens.
// The two write counts are the shorter and the longer cache lifetime: 5 minutes
// and 1 hour at Anthropic, 30 minutes and 12 hours at OpenAI.
type Usage struct {
	InputTokens        int64
	CacheReadTokens    int64
	CacheWrite5mTokens int64
	CacheWrite1hTokens int64
	OutputTokens       int64
}

func (u Usage) valid() bool {
	return u.InputTokens >= 0 && u.CacheReadTokens >= 0 && u.CacheWrite5mTokens >= 0 && u.CacheWrite1hTokens >= 0 && u.OutputTokens >= 0
}

// Quote prices an input-token bound and the whole maximum output in
// usd_micros. Input uses the dearest of the input and cache-read prices, and of
// the shorter cache-write price on a route whose provider writes its cache
// without being asked; a cache-writing request also includes both cache-write
// prices in that maximum. An input bound above the route's long-context mark is
// priced at the long-context tariff.
// The sum is rounded up once, to whole micros.
//
// The handler passes call.inputBound: one token per request byte, which bounds
// the text a request carries, plus the floors of the inline images and hidden
// tool definitions bytes do not bound (bound.go). Everything else the provider
// could bill as input (a stored conversation, a stored prompt, remote or
// uploaded media, an unknown member) is refused before a quote exists, so the
// quote is an upper bound of the call's bill at the route's price, provided
// the provider honours the output maximum and the route's price is the
// provider's highest for a request of the gateway's maximum size.
func (r *Route) Quote(inputTokens, maxOutputTokens int64, mayWriteCache bool) (int64, error) {
	if inputTokens < 0 || maxOutputTokens < 0 {
		return 0, errors.New("a call cannot have a negative size")
	}
	rates := r.rates(inputTokens)
	in := max(rates.input, rates.cacheRead)
	if r.writesCacheUnasked {
		in = max(in, rates.cacheWrite5m)
	}
	if mayWriteCache {
		in = max(in, rates.cacheWrite5m, rates.cacheWrite1h)
	}
	a, err := mulChecked(inputTokens, in)
	if err != nil {
		return 0, err
	}
	b, err := mulChecked(maxOutputTokens, rates.output)
	if err != nil {
		return 0, err
	}
	total, err := addChecked(a, b)
	if err != nil {
		return 0, err
	}
	return ceilMicros(total)
}

// Cost prices a provider-reported usage at the route's tariff, in usd_micros,
// rounded up once. The tariff is the configured price, not the provider's
// invoice.
func (r *Route) Cost(u Usage) (int64, error) {
	if !u.valid() {
		return 0, errors.New("a usage report cannot hold a negative count")
	}
	input := u.InputTokens
	for _, part := range []int64{u.CacheReadTokens, u.CacheWrite5mTokens, u.CacheWrite1hTokens} {
		var err error
		if input, err = addChecked(input, part); err != nil {
			return 0, err
		}
	}
	rates := r.rates(input)
	var total int64
	for _, term := range []struct{ tokens, rate int64 }{
		{u.InputTokens, rates.input}, {u.CacheReadTokens, rates.cacheRead},
		{u.CacheWrite5mTokens, rates.cacheWrite5m}, {u.CacheWrite1hTokens, rates.cacheWrite1h},
		{u.OutputTokens, rates.output},
	} {
		part, err := mulChecked(term.tokens, term.rate)
		if err != nil {
			return 0, err
		}
		if total, err = addChecked(total, part); err != nil {
			return 0, err
		}
	}
	return ceilMicros(total)
}

type rates struct{ input, output, cacheRead, cacheWrite5m, cacheWrite1h int64 }

// rates is the route's tariff with the optional cache prices defaulted to the
// input price, at the long-context tariff for a request of more input tokens
// than the route's mark. Validation guarantees Input and Output are set.
func (r *Route) rates(inputTokens int64) rates {
	p := r.Price
	out := rates{input: *p.Input, output: *p.Output}
	out.cacheRead, out.cacheWrite5m, out.cacheWrite1h = out.input, out.input, out.input
	if p.CacheRead != nil {
		out.cacheRead = *p.CacheRead
	}
	if p.CacheWrite5m != nil {
		out.cacheWrite5m = *p.CacheWrite5m
	}
	if p.CacheWrite1h != nil {
		out.cacheWrite1h = *p.CacheWrite1h
	}
	if p.LongContextAbove != nil && inputTokens > *p.LongContextAbove {
		// OpenAI's published long-context tariff: every input price twice, the
		// output price one and a half times, for the whole request.
		out.input *= 2
		out.cacheRead *= 2
		out.cacheWrite5m *= 2
		out.cacheWrite1h *= 2
		out.output = (out.output*3 + 1) / 2
	}
	return out
}

func mulChecked(a, b int64) (int64, error) {
	if a < 0 || b < 0 {
		return 0, errors.New("a price term cannot be negative")
	}
	if a != 0 && b > math.MaxInt64/a {
		return 0, errOverflow
	}
	return a * b, nil
}

func addChecked(a, b int64) (int64, error) {
	if a > math.MaxInt64-b {
		return 0, errOverflow
	}
	return a + b, nil
}

// ceilMicros converts a sum of token-times-rate terms (usd_micros times
// tokens per million) to usd_micros, rounding up.
func ceilMicros(total int64) (int64, error) {
	q, r := total/microsPerMillion, total%microsPerMillion
	if r == 0 {
		return q, nil
	}
	return addChecked(q, 1)
}
