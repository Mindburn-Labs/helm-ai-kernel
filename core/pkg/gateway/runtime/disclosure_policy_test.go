package runtime

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLoadDisclosurePolicyFromOperatorMount(t *testing.T) {
	const document = `[{"source":{"target_prefix":"private/workspaces"},"allowed_destinations":[{"target":"private/archive"}]}]`
	path := filepath.Join(t.TempDir(), "policy.json")
	load := func() (string, error) {
		cfg, err := admissionConfigFromEnv(getenvOf(map[string]string{envDisclosurePolicyFile: path}))
		if err != nil {
			return "", err
		}
		require.Len(t, cfg.DisclosureRules, 1)
		require.Equal(t, "private/workspaces", cfg.DisclosureRules[0].Source.TargetPrefix)
		return cfg.DisclosureRules[0].AllowedDestinations[0].Target, nil
	}
	_, err := load()
	require.ErrorContains(t, err, envDisclosurePolicyFile)
	require.NoError(t, os.WriteFile(path, []byte(document), 0600))
	target, err := load()
	require.NoError(t, err)
	require.Equal(t, "private/archive", target)
	for _, invalid := range []string{
		"[]", "null", document + document,
		strings.Replace(document, "source", "Source", 1),
		strings.Replace(document, "allowed_destinations", "destinations", 1),
		strings.Replace(document, `"target_prefix":`, `"target_prefix":"a","target_prefix":`, 1),
		strings.Replace(document, `"target_prefix":`, `"target":"a","target_prefix":`, 1),
		strings.Replace(document, "private/archive", string([]byte{0xff}), 1),
		document + strings.Repeat(" ", maxDisclosurePolicyBytes),
	} {
		require.NoError(t, os.WriteFile(path, []byte(invalid), 0600))
		_, err := load()
		require.ErrorContains(t, err, envDisclosurePolicyFile)
	}
	absent, err := disclosureRulesFromEnv(getenvOf(nil))
	require.NoError(t, err)
	require.Empty(t, absent)
}
