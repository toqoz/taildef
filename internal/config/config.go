// Package config reads and writes the taildef configuration file.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/tailscale/hujson"
	"go.yaml.in/yaml/v3"

	"github.com/toqoz/taildef/internal/tailnet"
)

// Version is the only supported configuration version.
const Version = 1

// The collections that can be listed under prune.
const (
	PruneServices = "services"
	PruneSplitDNS = "splitDNS"
)

// Prunes reports whether undeclared entries of the collection are deleted.
func (c *Config) Prunes(collection string) bool {
	return slices.Contains(c.Prune, collection)
}

// Config is the desired state of one tailnet. A nil section is unmanaged.
type Config struct {
	Version int    `yaml:"version"`
	Tailnet string `yaml:"tailnet"`
	// Prune lists the collections in which entries that the file does not
	// declare are deleted. Elsewhere such entries are left alone.
	Prune []string `yaml:"prune,omitempty"`
	// Policy is the path of the policy file, relative to the configuration
	// file. When set, the whole policy file is managed.
	Policy   *string                         `yaml:"policy,omitempty"`
	Settings *tailnet.Settings               `yaml:"settings,omitempty"`
	DNS      *tailnet.DNS                    `yaml:"dns,omitempty"`
	Contacts *tailnet.Contacts               `yaml:"contacts,omitempty"`
	Services *map[string]tailnet.ServiceSpec `yaml:"services,omitempty"`

	// PolicyHuJSON is the content of the policy file. It is set when Policy
	// is set.
	PolicyHuJSON string `yaml:"-"`
}

// Load reads and validates the configuration file at path, including the
// policy file it refers to. It does not contact the API.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if cfg.Policy != nil {
		policyPath := *cfg.Policy
		if !filepath.IsAbs(policyPath) {
			policyPath = filepath.Join(filepath.Dir(path), policyPath)
		}
		policy, err := os.ReadFile(policyPath)
		if err != nil {
			return nil, fmt.Errorf("policy: %w", err)
		}
		if _, err := hujson.Parse(policy); err != nil {
			return nil, fmt.Errorf("%s: %w", policyPath, err)
		}
		cfg.PolicyHuJSON = string(policy)
	}
	return cfg, nil
}

// tabLine returns the line whose indentation holds the tab that made the
// parser fail with msg, or 0 if the failure is not about a tab. The parser has
// several messages for a tab, none of which says what to fix. One names the
// line of the tab and carries no line number on line 1. The others name the
// last line the parser accepted, so the tab is on a line after that one. A tab
// that the parser did not complain about is never reported: tabs are valid
// inside a flow collection and between a key and its value.
func tabLine(data []byte, msg string) int {
	n := 1
	if m := yamlErrorLine.FindStringSubmatch(msg); m != nil {
		n, _ = strconv.Atoi(m[1])
	}
	var last int
	lines := strings.Split(string(data), "\n")
	switch {
	case strings.Contains(msg, "found character that cannot start any token"):
		last = n
	case strings.Contains(msg, "found a tab character that violates indentation"),
		strings.Contains(msg, "found a tab character where an indentation space is expected"):
		last = len(lines)
	default:
		return 0
	}
	for i := n; i >= 1 && i <= last && i <= len(lines); i++ {
		l := lines[i-1]
		if indent := l[:len(l)-len(strings.TrimLeft(l, " \t"))]; strings.Contains(indent, "\t") {
			return i
		}
	}
	return 0
}

// Parse decodes and validates the content of a configuration file. It does
// not read the policy file.
func Parse(data []byte) (*Config, error) {
	// Constructs that would be decoded into something other than what is
	// written are rejected on the syntax tree, before decoding.
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		if n := tabLine(data, err.Error()); n > 0 {
			return nil, fmt.Errorf("line %d: indent with spaces, not with tabs", n)
		}
		return nil, err
	}
	if err := checkNodes(&root); err != nil {
		return nil, err
	}
	if err := checkShape(&root, reflect.TypeFor[Config](), ""); err != nil {
		return nil, err
	}

	var cfg Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); errors.Is(err, io.EOF) {
		return nil, errors.New("the file is empty")
	} else if err != nil {
		return nil, err
	}
	// A second document would be ignored, and with it whatever the author
	// declared there.
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, errors.New("the file must contain exactly one YAML document")
	}
	// A section without keys manages nothing. It is dropped, so that it is
	// not read either: reading it would need a scope the file has no use
	// for.
	if len(cfg.Prune) == 0 {
		// An empty list prunes nothing, like no list.
		cfg.Prune = nil
	}
	if cfg.Settings != nil && *cfg.Settings == (tailnet.Settings{}) {
		cfg.Settings = nil
	}
	if cfg.DNS != nil && *cfg.DNS == (tailnet.DNS{}) {
		cfg.DNS = nil
	}
	if cfg.Contacts != nil && *cfg.Contacts == (tailnet.Contacts{}) {
		cfg.Contacts = nil
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// checkNodes rejects explicit tags, aliases, nulls, and mapping keys that are not distinct
// plain strings. An explicit null is ambiguous between "unmanaged" and
// "empty". A key with another type, such as !!binary, can decode to the same
// string as its neighbor and silently replace it.
func checkNodes(n *yaml.Node) error {
	switch {
	case n.Style&yaml.TaggedStyle != 0:
		// A tag such as !!binary makes the value something other than
		// the text that is written.
		return fmt.Errorf("line %d: the tag %s is not supported; write the value itself", n.Line, n.Tag)
	case n.Kind == yaml.AliasNode:
		return fmt.Errorf("line %d: aliases are not supported", n.Line)
	case n.Kind == yaml.ScalarNode && n.Tag == "!!null":
		return fmt.Errorf("line %d: null is not allowed; omit the key to leave it unmanaged", n.Line)
	case n.Kind == yaml.MappingNode:
		seen := map[string]bool{}
		for i := 0; i < len(n.Content); i += 2 {
			key := n.Content[i]
			if key.Tag == "!!merge" {
				return fmt.Errorf("line %d: merge keys (<<) are not supported; write the keys out", key.Line)
			}
			if key.Kind != yaml.ScalarNode || key.Tag != "!!str" {
				return fmt.Errorf("line %d: keys must be strings; quote the key if it looks like another type", key.Line)
			}
			if seen[key.Value] {
				return fmt.Errorf("line %d: key %q is already defined", key.Line, key.Value)
			}
			seen[key.Value] = true
		}
	}
	for _, c := range n.Content {
		if err := checkNodes(c); err != nil {
			return err
		}
	}
	return nil
}

// checkShape compares the file with the shape of the configuration and
// reports the first place where they differ, in terms of the file: which key
// is not known, and which value has the wrong form. The decoder would report
// the same in terms of Go types.
//
// It also rejects a number or a truth value that is not written the one plain
// way: a whole number in decimal, and true or false. Decoding accepts more and
// changes it without an error. It cuts the fraction off 90.5, reads 030 as the
// octal number 24, and reads yes as true. A text field needs no such check,
// because it receives a scalar exactly as written.
func checkShape(n *yaml.Node, t reflect.Type, path string) error {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch n.Kind {
	case 0:
		return nil // an empty file, which the decoder reports
	case yaml.DocumentNode:
		if len(n.Content) != 1 {
			return nil
		}
		return checkShape(n.Content[0], t, path)
	}
	where := path
	if where == "" {
		where = "the file"
	}
	wrong := func(format string, args ...any) error {
		return fmt.Errorf("line %d: %s: %s", n.Line, where, fmt.Sprintf(format, args...))
	}
	quoted := n.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle) != 0

	switch t.Kind() {
	case reflect.Struct:
		if n.Kind != yaml.MappingNode {
			return wrong("must be a map of keys")
		}
		fields := map[string]reflect.Type{}
		for i := range t.NumField() {
			if name, _, _ := strings.Cut(t.Field(i).Tag.Get("yaml"), ","); name != "-" {
				fields[name] = t.Field(i).Type
			}
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			key := n.Content[i]
			field, ok := fields[key.Value]
			if !ok {
				hint := "its keys are " + strings.Join(slices.Sorted(maps.Keys(fields)), ", ")
				// A key under the wrong section is a common slip, and the
				// list above would not show where it belongs.
				if home := sectionOf(key.Value); home != "" && home != path {
					hint = fmt.Sprintf("the key belongs under %s", home)
				}
				return fmt.Errorf("line %d: %s has no key %q; %s", key.Line, where, key.Value, hint)
			}
			if err := checkShape(n.Content[i+1], field, strings.TrimPrefix(path+"."+key.Value, ".")); err != nil {
				return err
			}
		}
	case reflect.Map:
		if n.Kind != yaml.MappingNode {
			return wrong("must be a map")
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			if err := checkShape(n.Content[i+1], t.Elem(), fmt.Sprintf("%s[%q]", path, n.Content[i].Value)); err != nil {
				return err
			}
		}
	case reflect.Slice:
		if n.Kind != yaml.SequenceNode {
			return wrong("must be a list")
		}
		for i, c := range n.Content {
			if err := checkShape(c, t.Elem(), fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
	case reflect.String:
		if n.Kind != yaml.ScalarNode {
			return wrong("must be a single value, not a list or a map")
		}
	case reflect.Int:
		switch {
		case n.Kind != yaml.ScalarNode:
			return wrong("must be a number, not a list or a map")
		case quoted:
			return wrong("must be a number, without quotes")
		case !decimal.MatchString(n.Value):
			return wrong("%s is not a whole number in decimal", n.Value)
		}
		if _, err := strconv.Atoi(n.Value); err != nil {
			return wrong("%s is too large", n.Value)
		}
	case reflect.Bool:
		switch {
		case n.Kind != yaml.ScalarNode:
			return wrong("must be true or false, not a list or a map")
		case quoted:
			return wrong("must be true or false, without quotes")
		case n.Value != "true" && n.Value != "false":
			return wrong("write true or false, not %s", n.Value)
		}
	}
	return nil
}

// sectionOf returns the section of the configuration that has the key, or ""
// if none or more than one has it.
func sectionOf(key string) string {
	found := ""
	top := reflect.TypeFor[Config]()
	for i := range top.NumField() {
		section, _, _ := strings.Cut(top.Field(i).Tag.Get("yaml"), ",")
		t := top.Field(i).Type
		for t.Kind() == reflect.Pointer {
			t = t.Elem()
		}
		if t.Kind() != reflect.Struct {
			continue
		}
		for j := range t.NumField() {
			if name, _, _ := strings.Cut(t.Field(j).Tag.Get("yaml"), ","); name == key {
				if found != "" {
					return ""
				}
				found = section
			}
		}
	}
	return found
}

var yamlErrorLine = regexp.MustCompile(`^yaml: line (\d+):`)

var decimal = regexp.MustCompile(`^(0|-?[1-9][0-9]*)$`)

func (c *Config) validate() error {
	var errs []error
	fail := func(format string, args ...any) {
		errs = append(errs, fmt.Errorf(format, args...))
	}

	if c.Version != Version {
		fail("version: must be %d", Version)
	}
	// The tailnet is named explicitly so that credentials for another
	// tailnet are rejected by the API instead of silently applied.
	if err := tailnet.CheckName(c.Tailnet); err != nil {
		fail("tailnet: %v", err)
	}
	// Without a section nothing is read, so not even a wrong tailnet name
	// would be noticed, and every plan would report a match. Sections
	// without keys were dropped before.
	if c.Policy == nil && c.Settings == nil && c.DNS == nil && c.Contacts == nil && c.Services == nil {
		fail("the file manages nothing: add at least one of policy, settings, dns, contacts, services")
	}
	for i, name := range c.Prune {
		switch {
		case slices.Contains(c.Prune[:i], name):
			fail("prune: %q is listed twice", name)
		case name == PruneServices && c.Services == nil:
			fail("prune: %q needs a services section to compare against", name)
		case name == PruneSplitDNS && (c.DNS == nil || c.DNS.SplitDNS == nil):
			fail("prune: %q needs dns.splitDNS to compare against", name)
		case name != PruneServices && name != PruneSplitDNS:
			fail("prune: unknown collection %q; valid collections are %s, %s", name, PruneServices, PruneSplitDNS)
		}
	}
	if c.Policy != nil && *c.Policy == "" {
		fail("policy: must not be empty")
	}
	if s := c.Settings; s != nil && s.DevicesKeyDurationDays != nil && *s.DevicesKeyDurationDays < 1 {
		fail("settings.devicesKeyDurationDays: must be at least 1")
	}
	if s := c.Settings; s != nil && s.AdminConsoleSessionTimeoutMinutes != nil {
		if n := *s.AdminConsoleSessionTimeoutMinutes; n != 0 && n < 5 {
			fail("settings.adminConsoleSessionTimeoutMinutes: must be 0, which turns the timeout off, or at least 5")
		}
	}
	if d := c.DNS; d != nil {
		checkList := func(name string, list *[]string) {
			if list == nil {
				return
			}
			for i, v := range *list {
				if v == "" {
					fail("dns.%s[%d]: must not be empty", name, i)
				}
			}
		}
		checkList("nameservers", d.Nameservers)
		checkList("searchPaths", d.SearchPaths)
		if d.SplitDNS != nil {
			for _, domain := range slices.Sorted(maps.Keys(*d.SplitDNS)) {
				servers := (*d.SplitDNS)[domain]
				if domain == "" {
					fail("dns.splitDNS: domain must not be empty")
				}
				if len(servers) == 0 {
					fail("dns.splitDNS[%q]: must list at least one nameserver; to delete the domain, remove it and list splitDNS under prune", domain)
				}
				for i, server := range servers {
					if server == "" {
						fail("dns.splitDNS[%q][%d]: must not be empty", domain, i)
					}
				}
			}
		}
	}
	if ct := c.Contacts; ct != nil {
		for _, contact := range []struct {
			name  string
			email *string
		}{{"account", ct.Account}, {"support", ct.Support}, {"security", ct.Security}} {
			if contact.email != nil && !strings.Contains(*contact.email, "@") {
				fail("contacts.%s: must be an email address", contact.name)
			}
		}
	}
	if c.Services != nil {
		// Maps are walked in key order, so that the same file always gives
		// the same errors in the same order.
		for _, name := range slices.Sorted(maps.Keys(*c.Services)) {
			spec := (*c.Services)[name]
			if !strings.HasPrefix(name, "svc:") || name == "svc:" {
				fail("services[%q]: name must have the form svc:<name>", name)
			}
			if spec.Tags != nil {
				for _, tag := range *spec.Tags {
					if !strings.HasPrefix(tag, "tag:") {
						fail("services[%q].tags: %q must have the form tag:<name>", name, tag)
					}
				}
			}
		}
	}
	return errors.Join(errs...)
}

// file and fileService are Config and tailnet.ServiceSpec as Marshal writes
// them. They differ from those only in the type of a service comment. A test
// compares the keys and their order, and Marshal fills both without naming
// the fields, so a new field that Marshal does not copy does not compile.
type file struct {
	Version  int                     `yaml:"version"`
	Tailnet  string                  `yaml:"tailnet"`
	Prune    []string                `yaml:"prune,omitempty"`
	Policy   *string                 `yaml:"policy,omitempty"`
	Settings *tailnet.Settings       `yaml:"settings,omitempty"`
	DNS      *tailnet.DNS            `yaml:"dns,omitempty"`
	Contacts *tailnet.Contacts       `yaml:"contacts,omitempty"`
	Services *map[string]fileService `yaml:"services,omitempty"`
}

type fileService struct {
	Ports   *[]string `yaml:"ports,omitempty"`
	Tags    *[]string `yaml:"tags,omitempty"`
	Comment any       `yaml:"comment,omitempty"`
}

// Marshal renders the configuration file content.
func (c *Config) Marshal() ([]byte, error) {
	// A service comment is free text. The encoder writes text with a line
	// break as a block, and it cannot read back a block whose first line
	// starts with a tab. Such a comment is written as a quoted scalar.
	out := file{c.Version, c.Tailnet, c.Prune, c.Policy, c.Settings, c.DNS, c.Contacts, nil}
	if c.Services != nil {
		services := map[string]fileService{}
		for name, spec := range *c.Services {
			s := fileService{spec.Ports, spec.Tags, nil}
			switch {
			case spec.Comment == nil:
			case strings.Contains(*spec.Comment, "\n"):
				s.Comment = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Style: yaml.DoubleQuotedStyle, Value: *spec.Comment}
			default:
				s.Comment = spec.Comment
			}
			services[name] = s
		}
		out.Services = &services
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(out); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
