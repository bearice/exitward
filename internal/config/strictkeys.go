package config

import (
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// strictSections are the top-level server config sections where an unknown
// key is a load error, not a warning: a misspelled key there silently
// changes what is alerted or mailed (a digest turned off by "enable: true"
// floods the owner; a misspelled triage key silently drops a noise control
// or a detection setting).
var strictSections = map[string]bool{"notifications": true, "triage": true}

// UnknownKey is a mapping key in a YAML config that no field reads.
type UnknownKey struct {
	Path string // dotted path, e.g. notifications.digest.enable
	Line int
}

func (u UnknownKey) String() string { return fmt.Sprintf("%s (line %d)", u.Path, u.Line) }

var yamlUnmarshalerType = reflect.TypeOf((*yaml.Unmarshaler)(nil)).Elem()

// findUnknownKeys walks node against the yaml tags of t and returns every
// mapping key no field reads. Types with their own UnmarshalYAML are not
// descended into (they validate themselves).
func findUnknownKeys(node *yaml.Node, t reflect.Type, path string, out *[]UnknownKey) {
	if node == nil {
		return
	}
	if node.Kind == yaml.DocumentNode {
		for _, c := range node.Content {
			findUnknownKeys(c, t, path, out)
		}
		return
	}
	if node.Kind == yaml.AliasNode {
		node = node.Alias
		if node == nil {
			return
		}
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if reflect.PointerTo(t).Implements(yamlUnmarshalerType) || t.Implements(yamlUnmarshalerType) {
		return
	}
	switch t.Kind() {
	case reflect.Struct:
		if node.Kind != yaml.MappingNode {
			return
		}
		fields := map[string]reflect.Type{}
		collectYAMLFields(t, fields)
		for i := 0; i+1 < len(node.Content); i += 2 {
			k, v := node.Content[i], node.Content[i+1]
			if k.Value == "<<" { // merge key: check the merged mapping(s)
				findUnknownKeys(v, t, path, out)
				continue
			}
			p := k.Value
			if path != "" {
				p = path + "." + k.Value
			}
			ft, ok := fields[k.Value]
			if !ok {
				*out = append(*out, UnknownKey{Path: p, Line: k.Line})
				continue
			}
			findUnknownKeys(v, ft, p, out)
		}
	case reflect.Slice, reflect.Array:
		if node.Kind != yaml.SequenceNode {
			return
		}
		for i, c := range node.Content {
			findUnknownKeys(c, t.Elem(), fmt.Sprintf("%s[%d]", path, i), out)
		}
	case reflect.Map:
		if node.Kind != yaml.MappingNode {
			return
		}
		for i := 0; i+1 < len(node.Content); i += 2 {
			findUnknownKeys(node.Content[i+1], t.Elem(), path+"."+node.Content[i].Value, out)
		}
	}
}

func collectYAMLFields(t reflect.Type, fields map[string]reflect.Type) {
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		parts := strings.Split(f.Tag.Get("yaml"), ",")
		if slices.Contains(parts[1:], "inline") {
			ft := f.Type
			for ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct {
				collectYAMLFields(ft, fields)
			}
			continue
		}
		name := parts[0]
		if name == "-" {
			continue
		}
		if name == "" {
			name = strings.ToLower(f.Name) // yaml.v3 default
		}
		fields[name] = f.Type
	}
}

// checkServerConfigKeys returns an error naming every unknown key under a
// strict section, and the unknown keys elsewhere as warnings.
func checkServerConfigKeys(raw []byte) ([]UnknownKey, error) {
	var root yaml.Node
	if err := yaml.Unmarshal(raw, &root); err != nil {
		return nil, fmt.Errorf("parse server config: %w", err)
	}
	var unknown []UnknownKey
	findUnknownKeys(&root, reflect.TypeOf(ServerConfig{}), "", &unknown)
	sort.SliceStable(unknown, func(i, j int) bool { return unknown[i].Line < unknown[j].Line })
	var strict, warn []UnknownKey
	for _, u := range unknown {
		top, _, _ := strings.Cut(u.Path, ".")
		if strictSections[top] {
			strict = append(strict, u)
		} else {
			warn = append(warn, u)
		}
	}
	if len(strict) > 0 {
		names := make([]string, len(strict))
		for i, u := range strict {
			names[i] = u.String()
		}
		return warn, fmt.Errorf("server config: unknown key(s) %s: notifications and triage keys must be spelled exactly (see configs/server.example.yaml)", strings.Join(names, ", "))
	}
	return warn, nil
}
