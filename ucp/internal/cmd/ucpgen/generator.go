package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/format"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// LockFileEntry records the SHA-256 digest of a tracked specification file.
type LockFileEntry struct {
	SHA256 string `json:"sha256"`
}

// LockFile captures the pinned UCP specification version and file SHA-256 digests.
type LockFile struct {
	Spec       string                   `json:"spec"`
	Version    string                   `json:"version"`
	Repository string                   `json:"repository"`
	Ref        string                   `json:"ref"`
	Files      map[string]LockFileEntry `json:"files"`
}

type orderedProps struct {
	order []string
	m     map[string]*schemaNode
}

func (o orderedProps) MarshalJSON() ([]byte, error) {
	if len(o.m) == 0 {
		return []byte("{}"), nil
	}
	return json.Marshal(o.m)
}

func (o *orderedProps) UnmarshalJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return fmt.Errorf("expected object for properties")
	}

	o.m = make(map[string]*schemaNode)
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := kt.(string)
		if !ok {
			return fmt.Errorf("expected string property key")
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return err
		}
		var child schemaNode
		if err := json.Unmarshal(raw, &child); err != nil {
			return err
		}
		o.order = append(o.order, key)
		o.m[key] = &child
	}
	_, err = dec.Token()
	return err
}

type schemaNode struct {
	Schema               string                 `json:"$schema"`
	ID                   string                 `json:"$id"`
	Title                string                 `json:"title"`
	Description          string                 `json:"description"`
	Ref                  string                 `json:"$ref"`
	Type                 string                 `json:"type"`
	Format               string                 `json:"format"`
	Pattern              string                 `json:"pattern"`
	Enum                 []string               `json:"enum"`
	MinLength            *int                   `json:"minLength"`
	MaxLength            *int                   `json:"maxLength"`
	Minimum              *float64               `json:"minimum"`
	Maximum              *float64               `json:"maximum"`
	MinItems             *int                   `json:"minItems"`
	Required             []string               `json:"required"`
	Properties           orderedProps           `json:"properties"`
	Items                *schemaNode            `json:"items"`
	AdditionalProperties json.RawMessage        `json:"additionalProperties"`
	Defs                 map[string]*schemaNode `json:"$defs"`
	GoType               string                 `json:"x-go-type"`
	GoPointer            bool                   `json:"x-go-pointer"`
	Extensible           bool                   `json:"x-ucp-extensible"`
	RawJSON              bool                   `json:"x-ucp-raw-json"`
}

type defRecord struct {
	name     string
	node     *schemaNode
	rawCanon string
	files    []string
	rootIn   []string
}

// Generate reads lock.json and schemas/*.schema.json under specDir, verifies
// SHA-256 checksums, and emits deterministic *_gen.go files into outDir.
func Generate(specDir, outDir string) error {
	return GenerateWithSpecRoot(specDir, filepath.Dir(filepath.Clean(specDir)), outDir)
}

// GenerateWithSpecRoot reads lock.json and schemas/*.schema.json under specDir,
// discovers all versioned lockfiles under specRoot, verifies SHA-256 checksums,
// and emits deterministic *_gen.go files into outDir.
func GenerateWithSpecRoot(specDir, specRoot, outDir string) error {
	rootFS, err := os.OpenRoot(specDir)
	if err != nil {
		return fmt.Errorf("opening spec dir: %w", err)
	}
	defer func() { _ = rootFS.Close() }()

	lockBytes, err := rootFS.ReadFile("lock.json")
	if err != nil {
		return fmt.Errorf("reading lock.json: %w", err)
	}
	var lock LockFile
	if err := json.Unmarshal(lockBytes, &lock); err != nil {
		return fmt.Errorf("parsing lock.json: %w", err)
	}
	if lock.Version == "" {
		return errors.New("lock.json missing version")
	}
	if lock.Spec != "" && lock.Spec != "UCP" {
		return fmt.Errorf("lock.json spec = %q, want %q", lock.Spec, "UCP")
	}

	schemaPaths := make([]string, 0, len(lock.Files))
	for _, relPath := range slices.Sorted(maps.Keys(lock.Files)) {
		if strings.HasPrefix(relPath, "schemas/") && strings.HasSuffix(relPath, ".schema.json") {
			schemaPaths = append(schemaPaths, relPath)
		}
	}
	if len(schemaPaths) == 0 {
		return errors.New("lock.json contains no schemas/*.schema.json entries")
	}

	defs := make(map[string]*defRecord)
	schemaStems := make([]string, 0, len(schemaPaths))

	for _, relPath := range schemaPaths {
		wantSum := strings.ToLower(strings.TrimSpace(lock.Files[relPath].SHA256))
		if wantSum == "" {
			return fmt.Errorf("lock.json missing sha256 for %s", relPath)
		}
		raw, err := rootFS.ReadFile(relPath)
		if err != nil {
			return fmt.Errorf("reading %s: %w", relPath, err)
		}
		sum := sha256.Sum256(raw)
		if gotSum := hex.EncodeToString(sum[:]); gotSum != wantSum {
			return fmt.Errorf("sha256 mismatch for %s: got %s, want %s", relPath, gotSum, wantSum)
		}

		var root schemaNode
		if err := json.Unmarshal(raw, &root); err != nil {
			return fmt.Errorf("parsing %s: %w", relPath, err)
		}

		stem := strings.TrimSuffix(filepath.Base(relPath), ".schema.json")
		schemaStems = append(schemaStems, stem)

		rootTarget := strings.TrimPrefix(root.Ref, "#/$defs/")
		for _, defName := range slices.Sorted(maps.Keys(root.Defs)) {
			def := root.Defs[defName]
			canonBytes, err := json.Marshal(def)
			if err != nil {
				return fmt.Errorf("canonicalizing %s.%s: %w", stem, defName, err)
			}
			canonStr := string(canonBytes)
			rec, exists := defs[defName]
			if exists {
				if rec.rawCanon != canonStr {
					return fmt.Errorf("conflicting $defs/%s across %v and %s", defName, rec.files, stem)
				}
				rec.files = append(rec.files, stem)
			} else {
				rec = &defRecord{
					name:     defName,
					node:     def,
					rawCanon: canonStr,
					files:    []string{stem},
				}
				defs[defName] = rec
			}
			if defName == rootTarget {
				rec.rootIn = append(rec.rootIn, stem)
			}
		}
	}

	if err := os.MkdirAll(outDir, 0o750); err != nil {
		return fmt.Errorf("creating out dir: %w", err)
	}

	filesMap := make(map[string][]*defRecord)
	for _, defName := range slices.Sorted(maps.Keys(defs)) {
		rec := defs[defName]
		owner := chooseOwnerFile(rec, schemaStems)
		filesMap[owner] = append(filesMap[owner], rec)
	}

	supportedVersions := discoverSpecVersions(specRoot, lock.Version)
	outputs := make(map[string][]byte)
	verSrc, err := formatGo(renderVersionFile(lock.Version, supportedVersions))
	if err != nil {
		return fmt.Errorf("formatting version_gen.go: %w", err)
	}
	outputs["version_gen.go"] = verSrc

	for _, fileBase := range slices.Sorted(maps.Keys(filesMap)) {
		recs := filesMap[fileBase]
		slices.SortFunc(recs, func(a, b *defRecord) int {
			return strings.Compare(a.name, b.name)
		})
		src := renderTypesFile(recs)
		formatted, err := formatGo(src)
		if err != nil {
			return fmt.Errorf("formatting %s_gen.go: %w\n%s", fileBase, err, src)
		}
		outputs[fileBase+"_gen.go"] = formatted
	}

	for _, name := range slices.Sorted(maps.Keys(outputs)) {
		dst := filepath.Join(outDir, name)
		if err := os.WriteFile(dst, outputs[name], 0o600); err != nil {
			return fmt.Errorf("writing %s: %w", name, err)
		}
	}
	return nil
}

func chooseOwnerFile(rec *defRecord, stems []string) string {
	if len(rec.files) == 1 {
		return rec.files[0]
	}
	if len(rec.rootIn) == 1 {
		return rec.rootIn[0]
	}
	lowerName := strings.ToLower(rec.name)
	for _, stem := range stems {
		if strings.HasPrefix(lowerName, stem) && slices.Contains(rec.files, stem) {
			return stem
		}
	}
	return "common"
}

func formatGo(src string) ([]byte, error) {
	return format.Source([]byte(src))
}

func discoverSpecVersions(specRoot, fallbackVersion string) []string {
	versions := map[string]struct{}{
		fallbackVersion: {},
	}
	if specRoot == "" {
		return []string{fallbackVersion}
	}
	entries, err := os.ReadDir(specRoot)
	if err != nil {
		return []string{fallbackVersion}
	}
	rootFS, err := os.OpenRoot(specRoot)
	if err != nil {
		return []string{fallbackVersion}
	}
	defer func() { _ = rootFS.Close() }()

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		raw, err := rootFS.ReadFile(filepath.Join(entry.Name(), "lock.json"))
		if err != nil {
			continue
		}
		var sub LockFile
		if err := json.Unmarshal(raw, &sub); err != nil {
			continue
		}
		if sub.Version != "" && (sub.Spec == "" || sub.Spec == "UCP") {
			versions[sub.Version] = struct{}{}
		}
	}
	return slices.Sorted(maps.Keys(versions))
}

func renderVersionFile(version string, supportedVersions []string) string {
	var b strings.Builder
	b.WriteString("// Code generated by ucpgen; DO NOT EDIT.\n\n")
	b.WriteString("package schema\n\n")
	fmt.Fprintf(&b, "// SpecVersion is the pinned UCP specification version for generated models.\n")
	fmt.Fprintf(&b, "const SpecVersion = %q\n\n", version)
	b.WriteString("// SupportedSpecVersions lists all UCP specification versions discovered under spec-root.\n")
	b.WriteString("var SupportedSpecVersions = []string{")
	for i, v := range supportedVersions {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%q", v)
	}
	b.WriteString("}\n")
	return b.String()
}

type importTracker struct {
	used map[string]bool
}

func newImportTracker() *importTracker {
	return &importTracker{used: make(map[string]bool)}
}

func (it *importTracker) add(pkg string) {
	it.used[pkg] = true
}

func (it *importTracker) sorted() []string {
	return slices.Sorted(maps.Keys(it.used))
}

func renderTypesFile(recs []*defRecord) string {
	imps := newImportTracker()
	var patterns strings.Builder
	var body strings.Builder

	for _, rec := range recs {
		renderStruct(&body, &patterns, imps, rec.name, rec.node)
		body.WriteByte('\n')
	}

	var out strings.Builder
	out.WriteString("// Code generated by ucpgen; DO NOT EDIT.\n\n")
	out.WriteString("package schema\n\n")
	if sorted := imps.sorted(); len(sorted) > 0 {
		out.WriteString("import (\n")
		for _, pkg := range sorted {
			fmt.Fprintf(&out, "\t%q\n", pkg)
		}
		out.WriteString(")\n\n")
	}
	if patterns.Len() > 0 {
		out.WriteString(patterns.String())
		out.WriteByte('\n')
	}
	out.WriteString(body.String())
	return out.String()
}

func renderStruct(body, patterns *strings.Builder, imps *importTracker, name string, s *schemaNode) {
	reqSet := make(map[string]bool, len(s.Required))
	for _, r := range s.Required {
		reqSet[r] = true
	}

	fmt.Fprintf(body, "// %s represents the UCP %s schema type.\n", name, name)
	fmt.Fprintf(body, "type %s struct {\n", name)
	for _, propName := range s.Properties.order {
		prop := s.Properties.m[propName]
		req := reqSet[propName]
		goName := goIdentifier(propName)
		goType := resolveGoType(imps, prop, req)
		tag := propName
		if !req {
			tag += ",omitzero"
		}
		fmt.Fprintf(body, "\t%s %s `json:%q`\n", goName, goType, tag)
	}
	if s.Extensible {
		imps.add("encoding/json")
		body.WriteString("\tExtensions map[string]json.RawMessage `json:\"-\"`\n")
	}
	if s.RawJSON {
		body.WriteString("\twireJSON []byte\n")
	}
	body.WriteString("}\n\n")

	if s.Extensible {
		renderExtensibleMethods(body, imps, name, s)
	} else if s.RawJSON {
		renderNonExtensibleRawJSONUnmarshal(body, imps, name)
	}
	if s.RawJSON {
		renderRawJSONAccessors(body, imps, name)
	}
	renderValidateMethod(body, patterns, imps, name, s, reqSet)
}

func renderExtensibleMethods(body *strings.Builder, imps *importTracker, name string, s *schemaNode) {
	imps.add("encoding/json")
	imps.add("encoding/json/jsontext")
	if s.RawJSON {
		imps.add("slices")
	}
	lowerName := lowerFirst(name)
	knownVar := lowerName + "KnownKeys"
	aliasType := lowerName + "Alias"
	unmarshalType := lowerName + "Unmarshal"

	fmt.Fprintf(body, "var %s = map[string]struct{}{\n", knownVar)
	for _, propName := range s.Properties.order {
		fmt.Fprintf(body, "\t%q: {},\n", propName)
	}
	body.WriteString("}\n\n")

	fmt.Fprintf(body, "type %s %s\n\n", aliasType, name)
	fmt.Fprintf(body, "type %s struct {\n", unmarshalType)
	fmt.Fprintf(body, "\t%s\n", aliasType)
	body.WriteString("\tExtensions map[string]json.RawMessage `json:\",embed\"`\n")
	body.WriteString("}\n\n")

	fmt.Fprintf(body, "// MarshalJSON implements json.Marshaler while preserving Extensions.\n")
	fmt.Fprintf(body, "func (v %s) MarshalJSON() ([]byte, error) {\n", name)
	fmt.Fprintf(body, "\ttype alias %s\n", name)
	fmt.Fprintf(body, "\treturn marshalWithExtensions(alias(v), v.Extensions, %s)\n", knownVar)
	body.WriteString("}\n\n")

	fmt.Fprintf(body, "// UnmarshalJSON implements json.Unmarshaler while preserving Extensions.\n")
	fmt.Fprintf(body, "func (v *%s) UnmarshalJSON(data []byte) error {\n", name)
	fmt.Fprintf(body, "\tvar a %s\n", unmarshalType)
	body.WriteString("\tok, err := unmarshalWithExtensions(data, &a, &a.Extensions)\n")
	body.WriteString("\tif err != nil || !ok {\n")
	body.WriteString("\t\treturn err\n")
	body.WriteString("\t}\n")
	fmt.Fprintf(body, "\t*v = %s(a.%s)\n", name, aliasType)
	body.WriteString("\tv.Extensions = a.Extensions\n")
	if s.RawJSON {
		body.WriteString("\tv.wireJSON = slices.Clone(data)\n")
	}
	body.WriteString("\treturn nil\n")
	body.WriteString("}\n\n")

	fmt.Fprintf(body, "// UnmarshalJSONFrom implements encoding/json/v2.UnmarshalerFrom while preserving Extensions.\n")
	fmt.Fprintf(body, "func (v *%s) UnmarshalJSONFrom(dec *jsontext.Decoder) error {\n", name)
	if s.RawJSON {
		body.WriteString("\tif dec.PeekKind() == 'n' {\n")
		body.WriteString("\t\treturn dec.SkipValue()\n")
		body.WriteString("\t}\n")
		body.WriteString("\traw, err := dec.ReadValue()\n")
		body.WriteString("\tif err != nil {\n")
		body.WriteString("\t\treturn err\n")
		body.WriteString("\t}\n")
		body.WriteString("\treturn v.UnmarshalJSON(raw)\n")
	} else {
		fmt.Fprintf(body, "\tvar a %s\n", unmarshalType)
		body.WriteString("\tok, err := unmarshalWithExtensionsFrom(dec, &a, &a.Extensions)\n")
		body.WriteString("\tif err != nil || !ok {\n")
		body.WriteString("\t\treturn err\n")
		body.WriteString("\t}\n")
		fmt.Fprintf(body, "\t*v = %s(a.%s)\n", name, aliasType)
		body.WriteString("\tv.Extensions = a.Extensions\n")
		body.WriteString("\treturn nil\n")
	}
	body.WriteString("}\n\n")
}

func renderNonExtensibleRawJSONUnmarshal(body *strings.Builder, imps *importTracker, name string) {
	imps.add("encoding/json")
	imps.add("slices")
	fmt.Fprintf(body, "// UnmarshalJSON implements json.Unmarshaler while recording wireJSON.\n")
	fmt.Fprintf(body, "func (v *%s) UnmarshalJSON(data []byte) error {\n", name)
	fmt.Fprintf(body, "\ttype alias %s\n", name)
	body.WriteString("\tvar a alias\n")
	body.WriteString("\tif err := json.Unmarshal(data, &a); err != nil {\n")
	body.WriteString("\t\treturn err\n")
	body.WriteString("\t}\n")
	fmt.Fprintf(body, "\t*v = %s(a)\n", name)
	body.WriteString("\tv.wireJSON = slices.Clone(data)\n")
	body.WriteString("\treturn nil\n")
	body.WriteString("}\n\n")
}

func renderRawJSONAccessors(body *strings.Builder, imps *importTracker, name string) {
	imps.add("slices")
	fmt.Fprintf(body, "// WireJSON returns a defensive clone of the raw JSON wire bytes recorded during UnmarshalJSON or SetWireJSON.\n")
	fmt.Fprintf(body, "func (v *%s) WireJSON() []byte {\n", name)
	body.WriteString("\tif v == nil {\n\t\treturn nil\n\t}\n")
	body.WriteString("\treturn slices.Clone(v.wireJSON)\n")
	body.WriteString("}\n\n")

	fmt.Fprintf(body, "// SetWireJSON stores a defensive clone of raw as the raw JSON wire bytes.\n")
	fmt.Fprintf(body, "func (v *%s) SetWireJSON(raw []byte) {\n", name)
	body.WriteString("\tif v == nil {\n\t\treturn\n\t}\n")
	body.WriteString("\tv.wireJSON = slices.Clone(raw)\n")
	body.WriteString("}\n\n")

	fmt.Fprintf(body, "// ClearWireJSON clears any recorded raw JSON wire bytes.\n")
	fmt.Fprintf(body, "func (v *%s) ClearWireJSON() {\n", name)
	body.WriteString("\tif v == nil {\n\t\treturn\n\t}\n")
	body.WriteString("\tv.wireJSON = nil\n")
	body.WriteString("}\n\n")
}

func renderValidateMethod(body, patterns *strings.Builder, imps *importTracker, name string, s *schemaNode, reqSet map[string]bool) {
	imps.add("errors")
	fmt.Fprintf(body, "// Validate checks schema constraints on %s.\n", name)
	fmt.Fprintf(body, "func (v *%s) Validate() error {\n", name)
	fmt.Fprintf(body, "\tif v == nil {\n\t\treturn errors.New(%q)\n\t}\n", name+": nil value")
	body.WriteString("\tvar errs []error\n")

	for _, propName := range s.Properties.order {
		prop := s.Properties.m[propName]
		req := reqSet[propName]
		goName := goIdentifier(propName)
		renderFieldValidation(body, patterns, imps, name, goName, propName, prop, req)
	}
	if s.Extensible {
		body.WriteString("\tif err := validateKnownExtensions(v.Extensions); err != nil {\n\t\terrs = append(errs, err)\n\t}\n")
	}

	body.WriteString("\tif len(errs) > 0 {\n\t\treturn errors.Join(errs...)\n\t}\n")
	body.WriteString("\treturn nil\n")
	body.WriteString("}\n")
}

func renderFieldValidation(body, patterns *strings.Builder, imps *importTracker, structName, goName, jsonName string, prop *schemaNode, req bool) {
	if prop.GoType != "" {
		return
	}
	if prop.Ref != "" {
		if req {
			imps.add("fmt")
			fmt.Fprintf(body, "\tif err := v.%s.Validate(); err != nil {\n\t\terrs = append(errs, fmt.Errorf(%q, err))\n\t}\n", goName, jsonName+": %w")
		} else {
			imps.add("fmt")
			fmt.Fprintf(body, "\tif v.%s != nil {\n\t\tif err := v.%s.Validate(); err != nil {\n\t\t\terrs = append(errs, fmt.Errorf(%q, err))\n\t\t}\n\t}\n", goName, goName, jsonName+": %w")
		}
		return
	}

	switch prop.Type {
	case "string":
		renderStringValidation(body, patterns, imps, structName, goName, jsonName, prop, req)
	case "integer":
		renderIntValidation(body, imps, goName, jsonName, prop, req)
	case "number":
		renderFloatValidation(body, imps, goName, jsonName, prop)
	case "array":
		if req {
			if prop.MinItems != nil && *prop.MinItems > 0 {
				imps.add("fmt")
				fmt.Fprintf(body, "\tif len(v.%s) < %d {\n\t\terrs = append(errs, fmt.Errorf(%q, %d))\n\t}\n", goName, *prop.MinItems, jsonName+": requires at least %d item(s)", *prop.MinItems)
			} else {
				fmt.Fprintf(body, "\tif v.%s == nil {\n\t\terrs = append(errs, errors.New(%q))\n\t}\n", goName, jsonName+": required")
			}
		}
		if prop.Items != nil {
			renderSliceItemValidation(body, imps, goName, jsonName, prop.Items)
		}
	case "object":
		if isMapSchema(prop) {
			imps.add("fmt")
			imps.add("maps")
			imps.add("slices")
			fmt.Fprintf(body, "\tfor _, k := range slices.Sorted(maps.Keys(v.%s)) {\n", goName)
			fmt.Fprintf(body, "\t\telem := v.%s[k]\n", goName)
			fmt.Fprintf(body, "\t\tif err := elem.Validate(); err != nil {\n\t\t\terrs = append(errs, fmt.Errorf(%q, k, err))\n\t\t}\n\t}\n", jsonName+"[%q]: %w")
		}
	}
}

func renderStringValidation(body, patterns *strings.Builder, imps *importTracker, structName, goName, jsonName string, prop *schemaNode, req bool) {
	if req {
		fmt.Fprintf(body, "\tif v.%s == \"\" {\n\t\terrs = append(errs, errors.New(%q))\n\t}\n", goName, jsonName+": required")
	}
	hasChecks := len(prop.Enum) > 0 || prop.Pattern != "" || prop.Format != "" || (prop.MinLength != nil && *prop.MinLength > 1) || (prop.MinLength != nil && *prop.MinLength == 1 && !req) || prop.MaxLength != nil
	if !hasChecks {
		return
	}
	fmt.Fprintf(body, "\tif v.%s != \"\" {\n", goName)
	if len(prop.Enum) > 0 {
		imps.add("fmt")
		fmt.Fprintf(body, "\t\tswitch v.%s {\n\t\tcase ", goName)
		for i, ev := range prop.Enum {
			if i > 0 {
				body.WriteString(", ")
			}
			fmt.Fprintf(body, "%q", ev)
		}
		body.WriteString(":\n\t\tdefault:\n")
		fmt.Fprintf(body, "\t\t\terrs = append(errs, fmt.Errorf(%q, v.%s))\n\t\t}\n", jsonName+": invalid enum value %q", goName)
	}
	if prop.MinLength != nil && *prop.MinLength > 0 {
		imps.add("fmt")
		imps.add("unicode/utf8")
		fmt.Fprintf(body, "\t\tif utf8.RuneCountInString(v.%s) < %d {\n\t\t\terrs = append(errs, fmt.Errorf(%q, %d))\n\t\t}\n", goName, *prop.MinLength, jsonName+": minLength is %d", *prop.MinLength)
	}
	if prop.MaxLength != nil {
		imps.add("fmt")
		imps.add("unicode/utf8")
		fmt.Fprintf(body, "\t\tif utf8.RuneCountInString(v.%s) > %d {\n\t\t\terrs = append(errs, fmt.Errorf(%q, %d))\n\t\t}\n", goName, *prop.MaxLength, jsonName+": maxLength is %d", *prop.MaxLength)
	}
	if prop.Pattern != "" {
		imps.add("fmt")
		imps.add("regexp")
		patName := "pattern" + structName + goName
		fmt.Fprintf(patterns, "var %s = regexp.MustCompile(%q)\n", patName, prop.Pattern)
		fmt.Fprintf(body, "\t\tif !%s.MatchString(v.%s) {\n\t\t\terrs = append(errs, fmt.Errorf(%q, v.%s))\n\t\t}\n", patName, goName, jsonName+": value %q does not match pattern", goName)
	}
	if prop.Format != "" {
		fmt.Fprintf(body, "\t\tif err := validateStringFormat(%q, %q, v.%s); err != nil {\n\t\t\terrs = append(errs, err)\n\t\t}\n", jsonName, prop.Format, goName)
	}
	body.WriteString("\t}\n")
}

func renderIntValidation(body *strings.Builder, imps *importTracker, goName, jsonName string, prop *schemaNode, req bool) {
	if prop.Minimum == nil && prop.Maximum == nil {
		return
	}
	imps.add("fmt")
	if prop.GoPointer {
		fmt.Fprintf(body, "\tif v.%s != nil {\n", goName)
		if prop.Minimum != nil {
			minVal := int64(*prop.Minimum)
			fmt.Fprintf(body, "\t\tif *v.%s < %d {\n\t\t\terrs = append(errs, fmt.Errorf(%q, %d))\n\t\t}\n", goName, minVal, jsonName+": minimum is %d", minVal)
		}
		if prop.Maximum != nil {
			maxVal := int64(*prop.Maximum)
			fmt.Fprintf(body, "\t\tif *v.%s > %d {\n\t\t\terrs = append(errs, fmt.Errorf(%q, %d))\n\t\t}\n", goName, maxVal, jsonName+": maximum is %d", maxVal)
		}
		body.WriteString("\t}\n")
		return
	}

	if prop.Minimum != nil {
		minVal := int64(*prop.Minimum)
		if req || minVal == 0 {
			fmt.Fprintf(body, "\tif v.%s < %d {\n\t\terrs = append(errs, fmt.Errorf(%q, %d))\n\t}\n", goName, minVal, jsonName+": minimum is %d", minVal)
		} else {
			fmt.Fprintf(body, "\tif v.%s != 0 && v.%s < %d {\n\t\terrs = append(errs, fmt.Errorf(%q, %d))\n\t}\n", goName, goName, minVal, jsonName+": minimum is %d", minVal)
		}
	}
	if prop.Maximum != nil {
		maxVal := int64(*prop.Maximum)
		fmt.Fprintf(body, "\tif v.%s > %d {\n\t\terrs = append(errs, fmt.Errorf(%q, %d))\n\t}\n", goName, maxVal, jsonName+": maximum is %d", maxVal)
	}
}

func renderFloatValidation(body *strings.Builder, imps *importTracker, goName, jsonName string, prop *schemaNode) {
	if prop.Minimum == nil && prop.Maximum == nil {
		return
	}
	imps.add("fmt")
	if prop.GoPointer {
		fmt.Fprintf(body, "\tif v.%s != nil {\n", goName)
		if prop.Minimum != nil {
			fmt.Fprintf(body, "\t\tif *v.%s < %v {\n\t\t\terrs = append(errs, fmt.Errorf(%q, %v))\n\t\t}\n", goName, *prop.Minimum, jsonName+": minimum is %v", *prop.Minimum)
		}
		if prop.Maximum != nil {
			fmt.Fprintf(body, "\t\tif *v.%s > %v {\n\t\t\terrs = append(errs, fmt.Errorf(%q, %v))\n\t\t}\n", goName, *prop.Maximum, jsonName+": maximum is %v", *prop.Maximum)
		}
		body.WriteString("\t}\n")
		return
	}
	if prop.Minimum != nil {
		fmt.Fprintf(body, "\tif v.%s < %v {\n\t\terrs = append(errs, fmt.Errorf(%q, %v))\n\t}\n", goName, *prop.Minimum, jsonName+": minimum is %v", *prop.Minimum)
	}
	if prop.Maximum != nil {
		fmt.Fprintf(body, "\tif v.%s > %v {\n\t\terrs = append(errs, fmt.Errorf(%q, %v))\n\t}\n", goName, *prop.Maximum, jsonName+": maximum is %v", *prop.Maximum)
	}
}

func renderSliceItemValidation(body *strings.Builder, imps *importTracker, goName, jsonName string, item *schemaNode) {
	if item.Ref != "" {
		imps.add("fmt")
		fmt.Fprintf(body, "\tfor i := range v.%s {\n\t\tif err := v.%s[i].Validate(); err != nil {\n\t\t\terrs = append(errs, fmt.Errorf(%q, i, err))\n\t\t}\n\t}\n", goName, goName, jsonName+"[%d]: %w")
		return
	}
	if item.Type == "string" && (len(item.Enum) > 0 || (item.MinLength != nil && *item.MinLength > 0)) {
		imps.add("fmt")
		fmt.Fprintf(body, "\tfor i, elem := range v.%s {\n", goName)
		if item.MinLength != nil && *item.MinLength > 0 {
			imps.add("unicode/utf8")
			fmt.Fprintf(body, "\t\tif utf8.RuneCountInString(elem) < %d {\n\t\t\terrs = append(errs, fmt.Errorf(%q, i, %d))\n\t\t}\n", *item.MinLength, jsonName+"[%d]: minLength is %d", *item.MinLength)
		}
		if len(item.Enum) > 0 {
			body.WriteString("\t\tswitch elem {\n\t\tcase ")
			for i, ev := range item.Enum {
				if i > 0 {
					body.WriteString(", ")
				}
				fmt.Fprintf(body, "%q", ev)
			}
			body.WriteString(":\n\t\tdefault:\n")
			fmt.Fprintf(body, "\t\t\terrs = append(errs, fmt.Errorf(%q, i, elem))\n\t\t}\n", jsonName+"[%d]: invalid enum value %q")
		}
		body.WriteString("\t}\n")
	}
}

func resolveGoType(imps *importTracker, prop *schemaNode, req bool) string {
	if prop.GoType != "" {
		if strings.Contains(prop.GoType, "json.") {
			imps.add("encoding/json")
		}
		return prop.GoType
	}
	if prop.Ref != "" {
		target := strings.TrimPrefix(prop.Ref, "#/$defs/")
		if req {
			return target
		}
		return "*" + target
	}
	switch prop.Type {
	case "string":
		return "string"
	case "boolean":
		return "bool"
	case "integer":
		if prop.GoPointer {
			return "*int64"
		}
		return "int64"
	case "number":
		if prop.GoPointer {
			return "*float64"
		}
		return "float64"
	case "array":
		if prop.Items == nil {
			return "[]any"
		}
		return "[]" + resolveArrayItemType(imps, prop.Items)
	case "object":
		if elemType, ok := mapValueType(prop); ok {
			return "map[string]" + elemType
		}
		return "map[string]any"
	default:
		return "any"
	}
}

func resolveArrayItemType(imps *importTracker, item *schemaNode) string {
	if item.Ref != "" {
		return strings.TrimPrefix(item.Ref, "#/$defs/")
	}
	return resolveGoType(imps, item, true)
}

func isMapSchema(prop *schemaNode) bool {
	_, ok := mapValueType(prop)
	return ok
}

func mapValueType(prop *schemaNode) (string, bool) {
	if len(prop.AdditionalProperties) == 0 {
		return "", false
	}
	var sub schemaNode
	if err := json.Unmarshal(prop.AdditionalProperties, &sub); err != nil {
		return "", false
	}
	if sub.Ref != "" {
		return strings.TrimPrefix(sub.Ref, "#/$defs/"), true
	}
	return "", false
}

var initialisms = map[string]string{
	"id":   "ID",
	"ids":  "IDs",
	"url":  "URL",
	"sku":  "SKU",
	"ucp":  "UCP",
	"ip":   "IP",
	"rest": "REST",
	"mcp":  "MCP",
	"a2a":  "A2A",
}

func goIdentifier(s string) string {
	parts := strings.Split(s, "_")
	var b strings.Builder
	for _, p := range parts {
		if p == "" {
			continue
		}
		lower := strings.ToLower(p)
		if acr, ok := initialisms[lower]; ok {
			b.WriteString(acr)
			continue
		}
		b.WriteString(strings.ToUpper(lower[:1]) + lower[1:])
	}
	return b.String()
}

func lowerFirst(s string) string {
	if s == "" {
		return ""
	}
	return strings.ToLower(s[:1]) + s[1:]
}

// VerifyGeneratedMatchesDir checks whether running Generate into a temporary directory
// produces byte-for-byte identical *_gen.go files as already present in targetDir.
func VerifyGeneratedMatchesDir(specDir, targetDir string) error {
	return VerifyGeneratedMatchesDirWithSpecRoot(specDir, filepath.Dir(filepath.Clean(specDir)), targetDir)
}

// VerifyGeneratedMatchesDirWithSpecRoot checks whether running GenerateWithSpecRoot
// into a temporary directory produces byte-for-byte identical *_gen.go files as targetDir.
func VerifyGeneratedMatchesDirWithSpecRoot(specDir, specRoot, targetDir string) error {
	tmp, err := os.MkdirTemp("", "ucpgen-verify-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()

	if err := GenerateWithSpecRoot(specDir, specRoot, tmp); err != nil {
		return err
	}

	tmpRoot, err := os.OpenRoot(tmp)
	if err != nil {
		return err
	}
	defer func() { _ = tmpRoot.Close() }()

	targetRoot, err := os.OpenRoot(targetDir)
	if err != nil {
		return err
	}
	defer func() { _ = targetRoot.Close() }()

	genEntries, err := os.ReadDir(tmp)
	if err != nil {
		return err
	}
	for _, entry := range genEntries {
		if entry.IsDir() {
			continue
		}
		got, err := tmpRoot.ReadFile(entry.Name())
		if err != nil {
			return err
		}
		want, err := targetRoot.ReadFile(entry.Name())
		if err != nil {
			return fmt.Errorf("missing generated file %s: %w", entry.Name(), err)
		}
		if !bytes.Equal(got, want) {
			return fmt.Errorf("generated file %s differs from committed output", entry.Name())
		}
	}
	_ = io.Discard
	return nil
}
