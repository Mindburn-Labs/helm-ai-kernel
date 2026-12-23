package main

import (
	"bytes"
	"os"
	"reflect"
	"slices"

	"gopkg.in/yaml.v3"
)

// writeYAMLObject writes root to path. It keeps the comments, the key order and
// the value style of the file that is already there, because the file is the
// user's and HELM owns only a few of its keys.
func writeYAMLObject(path string, root map[string]any, allowedRoot string) error {
	//nolint:gosec // G304: the client's own configuration file, which the caller has just read.
	current, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	data, err := updateYAML(current, root)
	if err != nil {
		return err
	}
	return writePrivateFileAtomic(path, data, allowedRoot)
}

// updateYAML returns current with its value changed to root. When the edited
// text does not read back as root, it returns a fresh document instead: the
// right value matters more than the comments.
func updateYAML(current []byte, root map[string]any) ([]byte, error) {
	fresh, err := yaml.Marshal(root)
	if err != nil {
		return nil, err
	}
	var document, wanted yaml.Node
	if err := yaml.Unmarshal(current, &document); err != nil {
		return nil, err
	}
	if err := yaml.Unmarshal(fresh, &wanted); err != nil {
		return nil, err
	}
	var edited []byte
	if document.Kind != yaml.DocumentNode {
		// The file is empty or holds only comments. After a blank line they do not
		// belong to the first key, so they stay when that key is removed.
		edited = fresh
		if comments := bytes.TrimRight(current, "\n"); len(comments) > 0 {
			edited = slices.Concat(comments, []byte("\n\n"), fresh)
		}
	} else {
		mergeYAMLNode(document.Content[0], wanted.Content[0])
		untagMergeKeys(&document)
		var buffer bytes.Buffer
		encoder := yaml.NewEncoder(&buffer)
		encoder.SetIndent(yamlIndent(document.Content[0]))
		if err := encoder.Encode(&document); err != nil {
			return nil, err
		}
		if err := encoder.Close(); err != nil {
			return nil, err
		}
		edited = buffer.Bytes()
	}
	var written map[string]any
	if yaml.Unmarshal(edited, &written) != nil || !reflect.DeepEqual(written, yamlValue(wanted.Content[0])) {
		return fresh, nil
	}
	return edited, nil
}

// yamlIndent is the indentation of the first nested mapping, or 2.
func yamlIndent(root *yaml.Node) int {
	for i := 1; i < len(root.Content); i += 2 {
		value := root.Content[i]
		if value.Kind == yaml.MappingNode && value.Style&yaml.FlowStyle == 0 && value.Line > root.Content[i-1].Line {
			return value.Column - root.Column
		}
	}
	return 2
}

// mergeYAMLNode gives current the value of wanted. A part that already has the
// wanted value is not touched, so its comments, style and aliases stay.
func mergeYAMLNode(current, wanted *yaml.Node) {
	if reflect.DeepEqual(yamlValue(current), yamlValue(wanted)) {
		return
	}
	switch {
	case current.Kind == yaml.MappingNode && wanted.Kind == yaml.MappingNode:
		mergeYAMLMapping(current, wanted)
	case current.Kind == yaml.SequenceNode && wanted.Kind == yaml.SequenceNode:
		mergeYAMLSequence(current, wanted)
	default:
		*current = *wanted
	}
}

func mergeYAMLMapping(current, wanted *yaml.Node) {
	missing := slices.Clone(wanted.Content)
	kept := make([]*yaml.Node, 0, len(current.Content)+2)
	for i := 0; i+1 < len(current.Content); i += 2 {
		for j := 0; j+1 < len(missing); j += 2 {
			if missing[j].Value != current.Content[i].Value {
				continue
			}
			mergeYAMLNode(current.Content[i+1], missing[j+1])
			kept = append(kept, current.Content[i], current.Content[i+1])
			missing = slices.Delete(missing, j, j+2)
			break
		}
	}
	current.Content = append(kept, missing...)
}

func mergeYAMLSequence(current, wanted *yaml.Node) {
	merged := make([]*yaml.Node, 0, len(wanted.Content))
	rest := current.Content
	for _, item := range wanted.Content {
		value := yamlValue(item)
		same := slices.IndexFunc(rest, func(node *yaml.Node) bool { return reflect.DeepEqual(yamlValue(node), value) })
		if same < 0 {
			merged = append(merged, item)
			continue
		}
		merged, rest = append(merged, rest[same]), rest[same+1:]
	}
	current.Content = merged
}

// untagMergeKeys keeps "<<: *base" as it is. The encoder prints the tag that the
// parser gave to the key, "!!merge <<: *base".
func untagMergeKeys(node *yaml.Node) {
	if node.Tag == "!!merge" {
		node.Tag = ""
	}
	for _, child := range node.Content {
		untagMergeKeys(child)
	}
}

func yamlValue(node *yaml.Node) any {
	var value any
	if err := node.Decode(&value); err != nil {
		return err
	}
	return value
}
