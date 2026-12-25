package main

// setup deepseek is a Kernel adapter hop only. Grok/Hermes/Claude/DeepSeek
// stay adapters on Kernel. This file writes a Kernel-owned hook file and
// points the stock DSH dsh-hooks-claude-code/codex bridge configPath at it.
// It does not add a Cordis plugin, a new harness, a new agent class, or a
// HELM-native agent runtime / bot platform. If a hop would require those,
// stop instead of inventing one.
//
// The hook file is Claude-shaped PreToolUse JSON, so setup writes the stock
// Claude-code bridge. The Codex sibling is the other stock bridge, not a
// HELM plugin; this hop does not rewrite a user's Codex bridge.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	deepseekHookEvent          = "PreToolUse"
	deepseekHookTimeoutSeconds = 30
	deepseekHooksPluginID      = "hooks-claude-code"
	deepseekHooksPluginName    = "@deepseek-ai/dsh-hooks-claude-code"
	deepseekHooksPluginShort   = "dsh-hooks-claude-code"
	deepseekHooksPluginAltID   = "hooks-cc"
	deepseekProfileFilename    = "cordis.patch.yml"
	deepseekHookFilename       = "hooks.json"
)

func deepseekHomeDir() string {
	if home := strings.TrimSpace(os.Getenv("DSH_HOME")); home != "" && filepath.IsAbs(home) {
		return filepath.Clean(home)
	}
	return setupUserPath(".dsh")
}

func deepseekDir(opts setupOptions) string {
	if opts.Scope == "project" {
		return filepath.Join(opts.Workspace, ".dsh")
	}
	return deepseekHomeDir()
}

func deepseekHookPath(opts setupOptions) string {
	dir := deepseekDir(opts)
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, deepseekHookFilename)
}

func deepseekProfilePath(opts setupOptions) string {
	dir := deepseekDir(opts)
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, deepseekProfileFilename)
}

func upsertDeepSeekHookConfig(path, matcher, command, allowedRoot string) error {
	if _, err := privateFileWritePath(path, allowedRoot); err != nil {
		return err
	}
	root, err := readJSONObject(path)
	if err != nil {
		return fmt.Errorf("parse existing DeepSeek hook config: %w", err)
	}
	hooks := objectValue(root, "hooks")
	pre := arrayValue(hooks, deepseekHookEvent)
	key := hookCommandKey(command)
	updated := false
	kept := make([]any, 0, len(pre)+1)
	for _, item := range pre {
		obj, ok := item.(map[string]any)
		if !ok {
			kept = append(kept, item)
			continue
		}
		hookItems, ok := obj["hooks"].([]any)
		if !ok {
			kept = append(kept, item)
			continue
		}
		// One HELM hook stays: two would sign two receipts for one call.
		keptHooks := make([]any, 0, len(hookItems))
		for _, h := range hookItems {
			hookObj, ok := h.(map[string]any)
			if !ok || hookCommandKey(hookCommandFromAny(h)) != key {
				keptHooks = append(keptHooks, h)
				continue
			}
			if updated {
				continue
			}
			hookObj["type"] = "command"
			hookObj["command"] = command
			hookObj["timeout"] = deepseekHookTimeoutSeconds
			// Earlier releases wrote this field. No DSH release reads it.
			delete(hookObj, "fail_closed")
			obj["matcher"] = matcher
			updated = true
			keptHooks = append(keptHooks, h)
		}
		if len(keptHooks) > 0 || len(hookItems) == 0 {
			obj["hooks"] = keptHooks
			kept = append(kept, obj)
		}
	}
	if !updated {
		kept = append(kept, map[string]any{
			"matcher": matcher,
			"hooks": []any{
				map[string]any{
					"type":    "command",
					"command": command,
					"timeout": deepseekHookTimeoutSeconds,
				},
			},
		})
	}
	hooks[deepseekHookEvent] = kept
	root["hooks"] = hooks
	return writeJSONObject(path, root, allowedRoot)
}

func removeDeepSeekHookConfig(path, command, allowedRoot string) error {
	return removeHookConfig(path, command, allowedRoot)
}

// deepseekHookInstalled reports whether the HELM hook is there exactly once,
// with the configuration of command.
func deepseekHookInstalled(path, command string) bool {
	root, err := readJSONObject(path)
	if err != nil {
		return false
	}
	hooks, ok := root["hooks"].(map[string]any)
	if !ok {
		return false
	}
	identity, config, found := hookCommandKey(command), hookCommandConfigKey(command), 0
	for _, item := range arrayValue(hooks, deepseekHookEvent) {
		obj, ok := item.(map[string]any)
		if !ok {
			continue
		}
		hookItems, ok := obj["hooks"].([]any)
		if !ok {
			continue
		}
		for _, h := range hookItems {
			hookObj, ok := h.(map[string]any)
			if !ok {
				continue
			}
			installed := hookCommandFromAny(h)
			if hookCommandKey(installed) != identity {
				continue
			}
			if hookCommandConfigKey(installed) != config || !deepseekTimeoutOK(hookObj) {
				return false
			}
			found++
		}
	}
	return found == 1
}

func deepseekTimeoutOK(entry map[string]any) bool {
	return yamlInt(entry["timeout"]) == deepseekHookTimeoutSeconds
}

func deepseekInstalledHookCommands(path string) []string {
	root, err := readJSONObject(path)
	if err != nil {
		return nil
	}
	hooks, ok := root["hooks"].(map[string]any)
	if !ok {
		return nil
	}
	var commands []string
	for _, item := range arrayValue(hooks, deepseekHookEvent) {
		obj, ok := item.(map[string]any)
		if !ok {
			continue
		}
		for _, h := range arrayValue(obj, "hooks") {
			if command := hookCommandFromAny(h); command != "" {
				commands = append(commands, command)
			}
		}
	}
	return commands
}

func upsertDeepSeekProfile(path, hookPath, allowedRoot string) error {
	if _, err := privateFileWritePath(path, allowedRoot); err != nil {
		return err
	}
	entries, err := readYAMLList(path)
	if err != nil {
		return fmt.Errorf("parse existing DeepSeek profile: %w", err)
	}
	absHook, err := filepath.Abs(hookPath)
	if err != nil {
		absHook = hookPath
	}
	updated := false
	for i, item := range entries {
		obj, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if !deepseekProfileEntryOwned(obj) {
			continue
		}
		entries[i] = deepseekProfileEntry(absHook)
		updated = true
	}
	if !updated {
		entries = append(entries, deepseekProfileEntry(absHook))
	}
	return writeYAMLList(path, entries, allowedRoot)
}

func removeDeepSeekProfile(path, hookPath, allowedRoot string) error {
	if _, err := privateFileWritePath(path, allowedRoot); err != nil {
		return err
	}
	entries, err := readYAMLList(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("parse existing DeepSeek profile: %w", err)
	}
	absHook := deepseekAbsPath(hookPath)
	filtered := make([]any, 0, len(entries))
	for _, item := range entries {
		obj, ok := item.(map[string]any)
		if !ok {
			filtered = append(filtered, item)
			continue
		}
		if deepseekProfileEntryOwned(obj) && deepseekProfileConfigPath(obj) == absHook {
			continue
		}
		if deepseekProfileEntryOwned(obj) && absHook == "" {
			continue
		}
		filtered = append(filtered, obj)
	}
	if len(filtered) == 0 {
		return writeYAMLList(path, []any{}, allowedRoot)
	}
	return writeYAMLList(path, filtered, allowedRoot)
}

func deepseekProfileInstalled(path, hookPath string) bool {
	entries, err := readYAMLList(path)
	if err != nil {
		return false
	}
	absHook := deepseekAbsPath(hookPath)
	if absHook == "" {
		return false
	}
	for _, item := range entries {
		obj, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if deepseekProfileEntryOwned(obj) && deepseekProfileConfigPath(obj) == absHook {
			return true
		}
	}
	return false
}

func deepseekProfileEntryOwned(obj map[string]any) bool {
	if cfg, ok := obj[deepseekHooksPluginShort].(map[string]any); ok && cfg != nil {
		return true
	}
	id := yamlString(obj["id"])
	name := yamlString(obj["name"])
	return id == deepseekHooksPluginID ||
		id == deepseekHooksPluginShort ||
		id == deepseekHooksPluginAltID ||
		name == deepseekHooksPluginName ||
		name == deepseekHooksPluginShort
}

func deepseekProfileConfigPath(obj map[string]any) string {
	if cfg, ok := obj[deepseekHooksPluginShort].(map[string]any); ok {
		return deepseekAbsPath(yamlString(cfg["configPath"]))
	}
	if cfg, ok := obj["config"].(map[string]any); ok {
		return deepseekAbsPath(yamlString(cfg["configPath"]))
	}
	return deepseekAbsPath(yamlString(obj["configPath"]))
}

func deepseekProfileEntry(hookPath string) map[string]any {
	// Stock DSH Claude-code hook bridge. Not a HELM/Cordis plugin package.
	return map[string]any{
		"id":   deepseekHooksPluginID,
		"name": deepseekHooksPluginName,
		"config": map[string]any{
			"configPath": hookPath,
		},
	}
}

func deepseekAbsPath(path string) string {
	if strings.TrimSpace(path) == "" {
		return ""
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return filepath.Clean(path)
	}
	return abs
}

func readYAMLList(path string) ([]any, error) {
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return []any{}, nil
	}
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return []any{}, nil
	}
	var entries []any
	if err := yaml.Unmarshal(raw, &entries); err != nil {
		return nil, err
	}
	if entries == nil {
		entries = []any{}
	}
	return entries, nil
}

func writeYAMLList(path string, entries []any, allowedRoot string) error {
	data, err := yaml.Marshal(entries)
	if err != nil {
		return err
	}
	return writePrivateFileAtomic(path, data, allowedRoot)
}
