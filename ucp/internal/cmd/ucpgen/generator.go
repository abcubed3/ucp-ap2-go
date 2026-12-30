package main

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/format"
	"io"
	"maps"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

//go:embed overlay.json
var defaultOverlayJSON []byte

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

// OverlayConfig externalizes Go-specific code generation hints so wire JSON
// Schemas remain free of proprietary vendor extensions.
type OverlayConfig struct {
	Types            map[string]TypeOverlay            `json:"types"`
	DirectionalTypes map[string]DirectionalTypeOverlay `json:"directional_types,omitempty"`
}

// DirectionalTypeOverlay declares a Go struct to derive from a UCP schema using
// ucp_request or ucp_response directional annotations.
type DirectionalTypeOverlay struct {
	Source    string `json:"source"`
	Direction string `json:"direction,omitempty"` // "request" (default) or "response"
	Operation string `json:"operation,omitempty"`
	Owner     string `json:"owner,omitempty"`
}

// TypeOverlay declares Go generation hints for a single schema type.
type TypeOverlay struct {
	Extensible     *bool                      `json:"extensible,omitempty"`
	RawJSON        *bool                      `json:"raw_json,omitempty"`
	CustomJSON     *bool                      `json:"custom_json,omitempty"`
	CustomValidate *bool                      `json:"custom_validate,omitempty"`
	EnumType       *bool                      `json:"enum_type,omitempty"`
	Owner      string                     `json:"owner,omitempty"`
	Properties map[string]PropertyOverlay `json:"properties,omitempty"`
}

// PropertyOverlay declares Go generation hints for a single struct field.
type PropertyOverlay struct {
	GoType    string `json:"go_type,omitempty"`
	Pointer   *bool  `json:"pointer,omitempty"`
	ExtraEnum []any  `json:"extra_enum,omitempty"`
}

type schemaType struct {
	types []string
}

func (st *schemaType) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		st.types = nil
		return nil
	}
	if trimmed[0] == '"' {
		var single string
		if err := json.Unmarshal(trimmed, &single); err != nil {
			return err
		}
		if single != "" {
			st.types = []string{single}
		}
		return nil
	}
	if trimmed[0] == '[' {
		var list []string
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return err
		}
		st.types = list
		return nil
	}
	return fmt.Errorf("expected string or array for JSON Schema type, got %s", string(trimmed))
}

func (st schemaType) MarshalJSON() ([]byte, error) {
	switch len(st.types) {
	case 0:
		return []byte(`""`), nil
	case 1:
		return json.Marshal(st.types[0])
	default:
		return json.Marshal(st.types)
	}
}

func (st schemaType) primary() string {
	for _, t := range st.types {
		if t != "null" {
			return t
		}
	}
	return ""
}

func (st schemaType) nullable() bool {
	return slices.Contains(st.types, "null")
}

func (st schemaType) isOnlyNull() bool {
	return len(st.types) == 1 && st.types[0] == "null"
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
	Schema               string                 `json:"$schema,omitempty"`
	ID                   string                 `json:"$id,omitempty"`
	Title                string                 `json:"title,omitempty"`
	Description          string                 `json:"description,omitempty"`
	Ref                  string                 `json:"$ref,omitempty"`
	Type                 schemaType             `json:"type,omitempty"`
	Format               string                 `json:"format,omitempty"`
	Pattern              string                 `json:"pattern,omitempty"`
	Enum                 []any                  `json:"enum,omitempty"`
	MinLength            *int                   `json:"minLength,omitempty"`
	MaxLength            *int                   `json:"maxLength,omitempty"`
	Minimum              *float64               `json:"minimum,omitempty"`
	Maximum              *float64               `json:"maximum,omitempty"`
	MinItems             *int                   `json:"minItems,omitempty"`
	Required             []string               `json:"required,omitempty"`
	Properties           orderedProps           `json:"properties,omitempty"`
	Items                *schemaNode            `json:"items,omitempty"`
	AdditionalProperties json.RawMessage        `json:"additionalProperties,omitempty"`
	AllOf                []*schemaNode          `json:"allOf,omitempty"`
	OneOf                []*schemaNode          `json:"oneOf,omitempty"`
	AnyOf                []*schemaNode          `json:"anyOf,omitempty"`
	Defs                 map[string]*schemaNode `json:"$defs,omitempty"`
	UCPRequest           json.RawMessage        `json:"ucp_request,omitempty"`
	UCPResponse          json.RawMessage        `json:"ucp_response,omitempty"`
	UCPPresentation      string                 `json:"x-ucp-presentation,omitempty"`
	GoType               string                 `json:"x-go-type,omitempty"`
	GoPointer            bool                   `json:"x-go-pointer,omitempty"`
	Extensible           bool                   `json:"x-ucp-extensible,omitempty"`
	RawJSON              bool                   `json:"x-ucp-raw-json,omitempty"`
	CustomJSON           bool                   `json:"-"`
	CustomValidate       bool                   `json:"-"`
	EnumType             bool                   `json:"-"`
}

type schemaDoc struct {
	relPath string
	stem    string
	baseURI string
	root    *schemaNode
}

type bundleIndex struct {
	docs []*schemaDoc
	byID map[string]*schemaDoc
}

func (b *bundleIndex) addDoc(doc *schemaDoc) {
	b.docs = append(b.docs, doc)
	if doc.baseURI != "" {
		b.byID[doc.baseURI] = doc
	}
	cleanRel := path.Clean(strings.TrimPrefix(filepath.ToSlash(doc.relPath), "./"))
	b.byID[cleanRel] = doc
	if stripped, ok := strings.CutPrefix(cleanRel, "schemas/"); ok {
		b.byID[stripped] = doc
	}
	base := path.Base(cleanRel)
	if _, exists := b.byID[base]; !exists {
		b.byID[base] = doc
	}
	if doc.stem != "" {
		b.byID[doc.stem] = doc
		b.byID[doc.stem+".schema.json"] = doc
		b.byID[doc.stem+".json"] = doc
	}
}

func (b *bundleIndex) lookupDoc(from *schemaDoc, docRef string) (*schemaDoc, bool) {
	norm := normalizeRefURI(docRef)
	if norm == "" {
		return from, from != nil
	}
	if d, ok := b.byID[norm]; ok {
		return d, true
	}
	if from != nil && from.baseURI != "" {
		if resolved := resolveRefURI(from.baseURI, norm); resolved != "" {
			if d, ok := b.byID[resolved]; ok {
				return d, true
			}
		}
	}
	if from != nil && from.relPath != "" {
		dir := path.Dir(filepath.ToSlash(from.relPath))
		rel := path.Clean(path.Join(dir, norm))
		if d, ok := b.byID[rel]; ok {
			return d, true
		}
	}
	clean := path.Clean(strings.TrimPrefix(norm, "./"))
	if d, ok := b.byID[clean]; ok {
		return d, true
	}
	return nil, false
}

func (b *bundleIndex) resolveRefTarget(from *schemaDoc, ref string) (string, *schemaNode, *schemaDoc, error) {
	docRef, frag, hasFrag := strings.Cut(ref, "#")
	targetDoc := from
	if docRef != "" {
		resolved, ok := b.lookupDoc(from, docRef)
		if !ok {
			return "", nil, nil, fmt.Errorf("unresolved external $ref %q", ref)
		}
		targetDoc = resolved
	}
	if targetDoc == nil || targetDoc.root == nil {
		return "", nil, nil, fmt.Errorf("missing target document for $ref %q", ref)
	}
	if !hasFrag || frag == "" {
		if targetDoc.root.Ref != "" {
			return b.resolveRefTarget(targetDoc, targetDoc.root.Ref)
		}
		name := rootTypeName(targetDoc)
		return name, targetDoc.root, targetDoc, nil
	}
	if defName, ok := strings.CutPrefix(frag, "/$defs/"); ok && defName != "" {
		unescaped := unescapePointerSegment(defName)
		defNode, exists := targetDoc.root.Defs[unescaped]
		if !exists {
			return "", nil, nil, fmt.Errorf("missing $defs/%s in %s for $ref %q", unescaped, targetDoc.relPath, ref)
		}
		return unescaped, defNode, targetDoc, nil
	}
	return "", nil, nil, fmt.Errorf("unsupported $ref pointer %q", ref)
}

func unescapePointerSegment(seg string) string {
	return strings.ReplaceAll(strings.ReplaceAll(seg, "~1", "/"), "~0", "~")
}

func isObjectSchemaNode(n *schemaNode) bool {
	if n == nil {
		return false
	}
	return n.Type.primary() == "object" || len(n.Properties.order) > 0 || len(n.AllOf) > 0
}

func schemaStemFromRelPath(relPath string) string {
	rel := strings.TrimPrefix(filepath.ToSlash(relPath), "schemas/")
	if strings.HasSuffix(rel, ".schema.json") {
		return strings.TrimSuffix(rel, ".schema.json")
	}
	return strings.TrimSuffix(rel, ".json")
}

func rootTypeName(doc *schemaDoc) string {
	if doc.root != nil && strings.TrimSpace(doc.root.Title) != "" {
		return goTypeNameFromTitle(doc.root.Title)
	}
	base := path.Base(doc.stem)
	return goIdentifier(strings.NewReplacer("-", "_", "/", "_").Replace(base))
}

func goTypeNameFromTitle(rawTitle string) string {
	title := strings.TrimSpace(rawTitle)
	if !strings.ContainsAny(title, " \t/-.") {
		return title
	}
	return goIdentifier(strings.NewReplacer(" ", "_", "-", "_", ".", "_", "/", "_").Replace(title))
}

func normalizeRefURI(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if idx := strings.IndexByte(trimmed, '#'); idx >= 0 {
		trimmed = trimmed[:idx]
	}
	return trimmed
}

func resolveRefURI(baseURI, ref string) string {
	baseParsed, err := url.Parse(baseURI)
	if err != nil {
		return ref
	}
	refParsed, err := url.Parse(ref)
	if err != nil {
		return ref
	}
	return normalizeRefURI(baseParsed.ResolveReference(refParsed).String())
}

type defRecord struct {
	name      string
	node      *schemaNode
	doc       *schemaDoc
	rawCanon  string
	files     []string
	rootIn    []string
	ownerHint string
	isDraft   bool
	draftRef  string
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
	return GenerateWithOverlay(specDir, specRoot, "", outDir)
}

// GenerateWithOverlay reads lock.json and schemas/*.schema.json under specDir,
// loads Go-specific generation hints from overlayPath (falling back to
// <specDir>/ucpgen.overlay.json or the built-in overlay when overlayPath is
// empty), resolves multi-file Draft 2020-12 references, and emits deterministic
// *_gen.go files into outDir. When <specRoot>/draft/lock.json exists, draft
// vertical schemas are also verified and emitted without polluting stable types.
func GenerateWithOverlay(specDir, specRoot, overlayPath, outDir string) error {
	return GenerateWithDraftOverlay(specDir, specRoot, "", overlayPath, outDir)
}

// GenerateWithDraftOverlay behaves like [GenerateWithOverlay] with an explicit
// optional draftSpecDir (falling back to <specRoot>/draft when empty and
// <specRoot>/draft/lock.json exists).
func GenerateWithDraftOverlay(specDir, specRoot, draftSpecDir, overlayPath, outDir string) error {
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

	overlay, err := loadOverlayConfig(rootFS, overlayPath)
	if err != nil {
		return err
	}

	schemaPaths := make([]string, 0, len(lock.Files))
	for _, relPath := range slices.Sorted(maps.Keys(lock.Files)) {
		if strings.HasPrefix(relPath, "schemas/") && strings.HasSuffix(relPath, ".json") {
			schemaPaths = append(schemaPaths, relPath)
		}
	}
	if len(schemaPaths) == 0 {
		return errors.New("lock.json contains no schemas/*.json entries")
	}

	bundle := &bundleIndex{
		byID: make(map[string]*schemaDoc, len(schemaPaths)*4),
	}
	rawSchemas := make(map[string][]byte, len(schemaPaths))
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

		stem := schemaStemFromRelPath(relPath)
		rawSchemas[stem] = raw
		schemaStems = append(schemaStems, stem)
		doc := &schemaDoc{
			relPath: relPath,
			stem:    stem,
			baseURI: normalizeRefURI(root.ID),
			root:    &root,
		}
		bundle.addDoc(doc)
	}

	// Load optional draft vertical schemas below after stable defs are resolved.

	defs := make(map[string]*defRecord)
	addDef := func(defName string, def *schemaNode, doc *schemaDoc, isRoot bool) error {
		canonBytes, err := json.Marshal(def)
		if err != nil {
			return fmt.Errorf("canonicalizing %s.%s: %w", doc.stem, defName, err)
		}
		canonStr := string(canonBytes)
		rec, exists := defs[defName]
		if exists {
			if rec.rawCanon != canonStr {
				return fmt.Errorf("conflicting $defs/%s across %v and %s", defName, rec.files, doc.stem)
			}
			if !slices.Contains(rec.files, doc.stem) {
				rec.files = append(rec.files, doc.stem)
			}
		} else {
			rec = &defRecord{
				name:     defName,
				node:     def,
				doc:      doc,
				rawCanon: canonStr,
				files:    []string{doc.stem},
			}
			defs[defName] = rec
		}
		if isRoot && !slices.Contains(rec.rootIn, doc.stem) {
			rec.rootIn = append(rec.rootIn, doc.stem)
		}
		return nil
	}

	for _, doc := range bundle.docs {
		rootTarget := ""
		if doc.root.Ref != "" {
			if name, _, _, err := bundle.resolveRefTarget(doc, doc.root.Ref); err == nil {
				rootTarget = name
			}
		}
		for _, defName := range slices.Sorted(maps.Keys(doc.root.Defs)) {
			if err := addDef(defName, doc.root.Defs[defName], doc, defName == rootTarget); err != nil {
				return err
			}
		}
		// Standalone Draft 2020-12 root object schema (without root $ref to $defs).
		if doc.root.Ref == "" && (doc.root.Type.primary() == "object" || len(doc.root.Properties.order) > 0 || len(doc.root.AllOf) > 0) {
			name := rootTypeName(doc)
			if err := addDef(name, doc.root, doc, true); err != nil {
				return err
			}
		}
	}

	// Flatten allOf composition and apply Go overlay hints onto cloned nodes.
	enumTypes := collectOverlayEnumTypes(overlay)
	resolvedDefs := make(map[string]*defRecord, len(defs))
	for _, defName := range slices.Sorted(maps.Keys(defs)) {
		rec := defs[defName]
		flattened, err := flattenNode(bundle, rec.doc, rec.node, enumTypes, 0)
		if err != nil {
			return fmt.Errorf("resolving %s: %w", defName, err)
		}
		applyTypeOverlay(defName, flattened, overlay)
		if !isObjectSchemaNode(flattened) && !flattened.EnumType {
			continue
		}
		cp := *rec
		cp.node = flattened
		resolvedDefs[defName] = &cp
	}

	if err := generateDirectionalTypes(bundle, rawSchemas, overlay, resolvedDefs); err != nil {
		return err
	}

	resolvedDraftDir := resolveDraftSpecDir(draftSpecDir, specDir, specRoot)
	if resolvedDraftDir != "" {
		if err := loadDraftDefs(resolvedDraftDir, overlay, enumTypes, defs, resolvedDefs); err != nil {
			return err
		}
	}

	if err := os.MkdirAll(outDir, 0o750); err != nil {
		return fmt.Errorf("creating out dir: %w", err)
	}

	filesMap := make(map[string][]*defRecord)
	for _, defName := range slices.Sorted(maps.Keys(resolvedDefs)) {
		rec := resolvedDefs[defName]
		owner := ""
		if tOv, ok := overlay.Types[rec.name]; ok && strings.TrimSpace(tOv.Owner) != "" {
			owner = strings.TrimSpace(tOv.Owner)
		}
		if owner == "" {
			owner = rec.ownerHint
		}
		if owner == "" {
			owner = chooseOwnerFile(rec, schemaStems, overlay)
		}
		owner = sanitizeFileBase(owner)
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
		src := renderTypesFile(recs, enumTypes)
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

func loadOverlayConfig(specRootFS *os.Root, overlayPath string) (OverlayConfig, error) {
	var raw []byte
	var err error
	switch {
	case strings.TrimSpace(overlayPath) != "":
		cleanPath := filepath.Clean(overlayPath)
		overlayRoot, openErr := os.OpenRoot(filepath.Dir(cleanPath))
		if openErr != nil {
			return OverlayConfig{}, fmt.Errorf("opening overlay dir for %s: %w", overlayPath, openErr)
		}
		defer func() { _ = overlayRoot.Close() }()
		raw, err = overlayRoot.ReadFile(filepath.Base(cleanPath))
		if err != nil {
			return OverlayConfig{}, fmt.Errorf("reading overlay %s: %w", overlayPath, err)
		}
	default:
		if specOverlay, rErr := specRootFS.ReadFile("ucpgen.overlay.json"); rErr == nil {
			raw = specOverlay
		} else {
			raw = defaultOverlayJSON
		}
	}
	var cfg OverlayConfig
	if len(bytes.TrimSpace(raw)) == 0 {
		return cfg, nil
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return OverlayConfig{}, fmt.Errorf("parsing overlay config: %w", err)
	}
	return cfg, nil
}

func collectOverlayEnumTypes(overlay OverlayConfig) map[string]bool {
	out := make(map[string]bool)
	for name, tOv := range overlay.Types {
		if tOv.EnumType != nil && *tOv.EnumType {
			out[name] = true
		}
	}
	return out
}

func applyTypeOverlay(typeName string, node *schemaNode, overlay OverlayConfig) {
	tOv, ok := overlay.Types[typeName]
	if !ok || node == nil {
		return
	}
	if tOv.Extensible != nil {
		node.Extensible = *tOv.Extensible
	}
	if tOv.RawJSON != nil {
		node.RawJSON = *tOv.RawJSON
	}
	if tOv.CustomJSON != nil {
		node.CustomJSON = *tOv.CustomJSON
	}
	if tOv.CustomValidate != nil {
		node.CustomValidate = *tOv.CustomValidate
	}
	if tOv.EnumType != nil {
		node.EnumType = *tOv.EnumType
	}
	for propName, pOv := range tOv.Properties {
		prop, exists := node.Properties.m[propName]
		if !exists || prop == nil {
			continue
		}
		if pOv.GoType != "" {
			prop.GoType = pOv.GoType
		}
		if pOv.Pointer != nil {
			prop.GoPointer = *pOv.Pointer
		}
		if len(pOv.ExtraEnum) > 0 {
			for _, ev := range pOv.ExtraEnum {
				if !slices.Contains(prop.Enum, ev) {
					prop.Enum = append(prop.Enum, ev)
				}
			}
		}
	}
}

func resolveDraftSpecDir(explicit, specDir, specRoot string) string {
	if trimmed := strings.TrimSpace(explicit); trimmed != "" {
		if filepath.Clean(trimmed) == filepath.Clean(specDir) {
			return ""
		}
		return trimmed
	}
	if strings.TrimSpace(specRoot) == "" {
		return ""
	}
	candidate := filepath.Join(filepath.Clean(specRoot), "draft")
	if filepath.Clean(specDir) == candidate {
		return ""
	}
	if info, err := os.Stat(filepath.Join(candidate, "lock.json")); err == nil && !info.IsDir() {
		return candidate
	}
	return ""
}

func draftOwnerFile(stem string) string {
	clean := strings.TrimPrefix(filepath.ToSlash(stem), "./")
	seg, _, _ := strings.Cut(clean, "/")
	prefix, _, _ := strings.Cut(seg, ".")
	if prefix == "" {
		return "draft"
	}
	return prefix
}

func loadDraftDefs(draftSpecDir string, overlay OverlayConfig, enumTypes map[string]bool, stableDefs, resolvedDefs map[string]*defRecord) error {
	rootFS, err := os.OpenRoot(draftSpecDir)
	if err != nil {
		return fmt.Errorf("opening draft spec dir %s: %w", draftSpecDir, err)
	}
	defer func() { _ = rootFS.Close() }()

	lockBytes, err := rootFS.ReadFile("lock.json")
	if err != nil {
		return fmt.Errorf("reading draft lock.json: %w", err)
	}
	var lock LockFile
	if err := json.Unmarshal(lockBytes, &lock); err != nil {
		return fmt.Errorf("parsing draft lock.json: %w", err)
	}
	if lock.Version == "" {
		return errors.New("draft lock.json missing version")
	}
	if lock.Spec != "" && lock.Spec != "UCP" {
		return fmt.Errorf("draft lock.json spec = %q, want %q", lock.Spec, "UCP")
	}

	schemaPaths := make([]string, 0, len(lock.Files))
	for _, relPath := range slices.Sorted(maps.Keys(lock.Files)) {
		if strings.HasPrefix(relPath, "schemas/") && strings.HasSuffix(relPath, ".json") {
			schemaPaths = append(schemaPaths, relPath)
		}
	}
	if len(schemaPaths) == 0 {
		return errors.New("draft lock.json contains no schemas/*.json entries")
	}

	draftBundle := &bundleIndex{
		byID: make(map[string]*schemaDoc, len(schemaPaths)*4),
	}
	for _, relPath := range schemaPaths {
		wantSum := strings.ToLower(strings.TrimSpace(lock.Files[relPath].SHA256))
		if wantSum == "" {
			return fmt.Errorf("draft lock.json missing sha256 for %s", relPath)
		}
		raw, err := rootFS.ReadFile(relPath)
		if err != nil {
			return fmt.Errorf("reading draft %s: %w", relPath, err)
		}
		sum := sha256.Sum256(raw)
		if gotSum := hex.EncodeToString(sum[:]); gotSum != wantSum {
			return fmt.Errorf("draft sha256 mismatch for %s: got %s, want %s", relPath, gotSum, wantSum)
		}

		var root schemaNode
		if err := json.Unmarshal(raw, &root); err != nil {
			return fmt.Errorf("parsing draft %s: %w", relPath, err)
		}

		stem := schemaStemFromRelPath(relPath)
		doc := &schemaDoc{
			relPath: relPath,
			stem:    stem,
			baseURI: normalizeRefURI(root.ID),
			root:    &root,
		}
		draftBundle.addDoc(doc)
	}

	draftRef := cmp.Or(strings.TrimSpace(lock.Ref), "draft-verticals-2026-11")
	draftDefs := make(map[string]*defRecord)
	addDraftDef := func(defName string, def *schemaNode, doc *schemaDoc, isRoot bool) error {
		canonBytes, err := json.Marshal(def)
		if err != nil {
			return fmt.Errorf("canonicalizing draft %s.%s: %w", doc.stem, defName, err)
		}
		canonStr := string(canonBytes)
		if stable, collides := stableDefs[defName]; collides {
			if stable.rawCanon != canonStr {
				return fmt.Errorf("draft schema %s defines %s which collides with stable schema type; namespace draft types (e.g. Food*)", doc.stem, defName)
			}
			return nil
		}
		if _, existsResolved := resolvedDefs[defName]; existsResolved {
			return fmt.Errorf("draft schema %s defines %s which collides with generated stable schema type", doc.stem, defName)
		}
		rec, exists := draftDefs[defName]
		if exists {
			if rec.rawCanon != canonStr {
				return fmt.Errorf("conflicting draft $defs/%s across %v and %s", defName, rec.files, doc.stem)
			}
			if !slices.Contains(rec.files, doc.stem) {
				rec.files = append(rec.files, doc.stem)
			}
		} else {
			rec = &defRecord{
				name:      defName,
				node:      def,
				doc:       doc,
				rawCanon:  canonStr,
				files:     []string{doc.stem},
				ownerHint: draftOwnerFile(doc.stem),
				isDraft:   true,
				draftRef:  draftRef,
			}
			draftDefs[defName] = rec
		}
		if isRoot && !slices.Contains(rec.rootIn, doc.stem) {
			rec.rootIn = append(rec.rootIn, doc.stem)
		}
		return nil
	}

	for _, doc := range draftBundle.docs {
		rootTarget := ""
		if doc.root.Ref != "" {
			if name, _, _, err := draftBundle.resolveRefTarget(doc, doc.root.Ref); err == nil {
				rootTarget = name
			}
		}
		for _, defName := range slices.Sorted(maps.Keys(doc.root.Defs)) {
			if err := addDraftDef(defName, doc.root.Defs[defName], doc, defName == rootTarget); err != nil {
				return err
			}
		}
		if doc.root.Ref == "" && (doc.root.Type.primary() == "object" || len(doc.root.Properties.order) > 0 || len(doc.root.AllOf) > 0) {
			name := rootTypeName(doc)
			if err := addDraftDef(name, doc.root, doc, true); err != nil {
				return err
			}
		}
	}

	for _, defName := range slices.Sorted(maps.Keys(draftDefs)) {
		rec := draftDefs[defName]
		flattened, err := flattenNode(draftBundle, rec.doc, rec.node, enumTypes, 0)
		if err != nil {
			return fmt.Errorf("resolving draft %s: %w", defName, err)
		}
		applyTypeOverlay(defName, flattened, overlay)
		if !isObjectSchemaNode(flattened) && !flattened.EnumType {
			continue
		}
		cp := *rec
		cp.node = flattened
		resolvedDefs[defName] = &cp
	}
	return nil
}

func cloneNode(n *schemaNode) *schemaNode {
	if n == nil {
		return nil
	}
	cp := *n
	cp.Type.types = slices.Clone(n.Type.types)
	cp.Enum = slices.Clone(n.Enum)
	cp.Required = slices.Clone(n.Required)
	cp.AdditionalProperties = slices.Clone(n.AdditionalProperties)
	if len(n.Properties.order) > 0 {
		cp.Properties.order = slices.Clone(n.Properties.order)
		cp.Properties.m = make(map[string]*schemaNode, len(n.Properties.m))
		for k, v := range n.Properties.m {
			cp.Properties.m[k] = cloneNode(v)
		}
	}
	if n.Items != nil {
		cp.Items = cloneNode(n.Items)
	}
	if len(n.AllOf) > 0 {
		cp.AllOf = make([]*schemaNode, len(n.AllOf))
		for i, sub := range n.AllOf {
			cp.AllOf[i] = cloneNode(sub)
		}
	}
	if len(n.OneOf) > 0 {
		cp.OneOf = make([]*schemaNode, len(n.OneOf))
		for i, sub := range n.OneOf {
			cp.OneOf[i] = cloneNode(sub)
		}
	}
	if len(n.AnyOf) > 0 {
		cp.AnyOf = make([]*schemaNode, len(n.AnyOf))
		for i, sub := range n.AnyOf {
			cp.AnyOf[i] = cloneNode(sub)
		}
	}
	return &cp
}

func flattenNode(bundle *bundleIndex, doc *schemaDoc, n *schemaNode, enumTypes map[string]bool, depth int) (*schemaNode, error) {
	if n == nil {
		return nil, nil
	}
	if depth > 32 {
		return nil, errors.New("allOf/$ref composition recursion limit exceeded")
	}
	out := cloneNode(n)
	if len(out.AllOf) == 0 {
		if err := normalizeExternalRefs(bundle, doc, out, enumTypes); err != nil {
			return nil, err
		}
		return out, nil
	}

	merged := &schemaNode{
		Title:                out.Title,
		Description:          out.Description,
		Type:                 out.Type,
		AdditionalProperties: out.AdditionalProperties,
		UCPPresentation:      out.UCPPresentation,
		Extensible:           out.Extensible,
		RawJSON:              out.RawJSON,
		EnumType:             out.EnumType,
		GoType:               out.GoType,
		GoPointer:            out.GoPointer,
		Properties:           orderedProps{m: make(map[string]*schemaNode)},
	}
	reqSeen := make(map[string]bool)
	appendBranch := func(branch *schemaNode, branchDoc *schemaDoc) error {
		if branch == nil {
			return nil
		}
		if branch.Ref != "" {
			_, targetNode, targetDoc, err := bundle.resolveRefTarget(branchDoc, branch.Ref)
			if err != nil {
				return err
			}
			flatTarget, err := flattenNode(bundle, targetDoc, targetNode, enumTypes, depth+1)
			if err != nil {
				return err
			}
			if err := normalizeExternalRefs(bundle, targetDoc, flatTarget, enumTypes); err != nil {
				return err
			}
			branch = flatTarget
		} else if len(branch.AllOf) > 0 {
			var err error
			branch, err = flattenNode(bundle, branchDoc, branch, enumTypes, depth+1)
			if err != nil {
				return err
			}
		}
		if merged.Type.primary() == "" && branch.Type.primary() != "" {
			merged.Type = branch.Type
		}
		if merged.UCPPresentation == "" && branch.UCPPresentation != "" {
			merged.UCPPresentation = branch.UCPPresentation
		}
		if branch.Extensible {
			merged.Extensible = true
		}
		if branch.RawJSON {
			merged.RawJSON = true
		}
		for _, r := range branch.Required {
			if !reqSeen[r] {
				reqSeen[r] = true
				merged.Required = append(merged.Required, r)
			}
		}
		for _, propName := range branch.Properties.order {
			prop := cloneNode(branch.Properties.m[propName])
			if err := normalizeExternalRefs(bundle, branchDoc, prop, enumTypes); err != nil {
				return err
			}
			if _, exists := merged.Properties.m[propName]; !exists {
				merged.Properties.order = append(merged.Properties.order, propName)
			}
			merged.Properties.m[propName] = prop
		}
		return nil
	}

	for _, sub := range out.AllOf {
		if err := appendBranch(sub, doc); err != nil {
			return nil, err
		}
	}
	// Merge direct properties/required declared alongside allOf.
	for _, r := range out.Required {
		if !reqSeen[r] {
			reqSeen[r] = true
			merged.Required = append(merged.Required, r)
		}
	}
	for _, propName := range out.Properties.order {
		prop := cloneNode(out.Properties.m[propName])
		if err := normalizeExternalRefs(bundle, doc, prop, enumTypes); err != nil {
			return nil, err
		}
		if _, exists := merged.Properties.m[propName]; !exists {
			merged.Properties.order = append(merged.Properties.order, propName)
		}
		merged.Properties.m[propName] = prop
	}
	return merged, nil
}

func normalizeExternalRefs(bundle *bundleIndex, doc *schemaDoc, n *schemaNode, enumTypes map[string]bool) error {
	if n == nil {
		return nil
	}
	if n.Ref != "" {
		name, targetNode, targetDoc, err := bundle.resolveRefTarget(doc, n.Ref)
		if err != nil {
			return err
		}
		if targetNode != nil && !isObjectSchemaNode(targetNode) && !enumTypes[name] && targetNode.Ref == "" {
			inlined := cloneNode(targetNode)
			if err := normalizeExternalRefs(bundle, targetDoc, inlined, enumTypes); err != nil {
				return err
			}
			inlined.GoType = cmp.Or(n.GoType, inlined.GoType)
			inlined.GoPointer = n.GoPointer || inlined.GoPointer
			inlined.Description = cmp.Or(n.Description, inlined.Description)
			*n = *inlined
			return nil
		}
		n.Ref = "#/$defs/" + name
	}
	for _, propName := range n.Properties.order {
		prop := n.Properties.m[propName]
		if err := normalizeExternalRefs(bundle, doc, prop, enumTypes); err != nil {
			return err
		}
	}
	if n.Items != nil {
		if err := normalizeExternalRefs(bundle, doc, n.Items, enumTypes); err != nil {
			return err
		}
	}
	if len(n.AdditionalProperties) > 0 {
		trimmed := bytes.TrimSpace(n.AdditionalProperties)
		if len(trimmed) > 0 && trimmed[0] == '{' {
			var sub schemaNode
			if err := json.Unmarshal(trimmed, &sub); err == nil && (sub.Ref != "" || (sub.Items != nil && sub.Items.Ref != "")) {
				if err := normalizeExternalRefs(bundle, doc, &sub, enumTypes); err != nil {
					return err
				}
				if b, mErr := json.Marshal(&sub); mErr == nil {
					n.AdditionalProperties = b
				}
			}
		}
	}
	for _, sub := range n.OneOf {
		if err := normalizeExternalRefs(bundle, doc, sub, enumTypes); err != nil {
			return err
		}
	}
	for _, sub := range n.AnyOf {
		if err := normalizeExternalRefs(bundle, doc, sub, enumTypes); err != nil {
			return err
		}
	}
	return nil
}

func sanitizeFileBase(owner string) string {
	clean := strings.NewReplacer("/", "_", "-", "_", ".", "_").Replace(strings.TrimSpace(owner))
	if clean == "" {
		return "common"
	}
	return clean
}

func chooseOwnerFile(rec *defRecord, stems []string, overlay OverlayConfig) string {
	if tOv, ok := overlay.Types[rec.name]; ok && strings.TrimSpace(tOv.Owner) != "" {
		return strings.TrimSpace(tOv.Owner)
	}
	if prefix, ok := sharedDottedVerticalPrefix(rec.files); ok {
		return prefix
	}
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

func sharedDottedVerticalPrefix(files []string) (string, bool) {
	if len(files) == 0 {
		return "", false
	}
	prefix := ""
	hasDotted := false
	for _, f := range files {
		head, _, dotted := strings.Cut(f, ".")
		if dotted {
			hasDotted = true
		}
		if prefix == "" {
			prefix = head
		} else if prefix != head {
			return "", false
		}
	}
	if !hasDotted || prefix == "" {
		return "", false
	}
	return prefix, true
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
		if !entry.IsDir() || entry.Name() == "draft" {
			continue
		}
		if entry.Name() == "draft" && fallbackVersion != "draft" {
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
		if sub.Version == "draft" && fallbackVersion != "draft" {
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

func renderTypesFile(recs []*defRecord, enumTypes map[string]bool) string {
	imps := newImportTracker()
	var patterns strings.Builder
	var body strings.Builder

	isDraftFile := len(recs) > 0 && recs[0].isDraft
	for _, rec := range recs {
		if rec.node.EnumType {
			renderEnumType(&body, imps, rec.name, rec.node, rec.isDraft, rec.draftRef)
		} else {
			renderStruct(&body, &patterns, imps, rec.name, rec.node, enumTypes, rec.isDraft, rec.draftRef)
		}
		body.WriteByte('\n')
	}

	var out strings.Builder
	out.WriteString("// Code generated by ucpgen; DO NOT EDIT.\n\n")
	if isDraftFile {
		out.WriteString("//go:build ucpdraft\n\n")
	}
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

func renderEnumType(body *strings.Builder, imps *importTracker, name string, s *schemaNode, isDraft bool, draftRef string) {
	strEnums := stringEnumValues(s.Enum)
	imps.add("errors")
	imps.add("fmt")

	if isDraft {
		fmt.Fprintf(body, "// %s is EXPERIMENTAL (UCP %s; requires -tags ucpdraft; signatures may change without a major version bump).\n", name, draftRef)
	}
	fmt.Fprintf(body, "// %s represents the UCP %s enum type.\n", name, name)
	fmt.Fprintf(body, "type %s string\n\n", name)
	if len(strEnums) > 0 {
		if isDraft {
			fmt.Fprintf(body, "// EXPERIMENTAL (UCP %s; requires -tags ucpdraft; signatures may change without a major version bump).\n", draftRef)
		}
		fmt.Fprintf(body, "// Allowed values for [%s].\n", name)
		body.WriteString("const (\n")
		for _, ev := range strEnums {
			constName := name + goIdentifier(ev)
			fmt.Fprintf(body, "\t%s %s = %q\n", constName, name, ev)
		}
		body.WriteString(")\n\n")
	}
	fmt.Fprintf(body, "// Valid reports whether v is a recognized [%s] value.\n", name)
	fmt.Fprintf(body, "func (v %s) Valid() bool {\n", name)
	if len(strEnums) > 0 {
		body.WriteString("\tswitch v {\n\tcase ")
		for i, ev := range strEnums {
			if i > 0 {
				body.WriteString(", ")
			}
			body.WriteString(name + goIdentifier(ev))
		}
		body.WriteString(":\n\t\treturn true\n\tdefault:\n\t\treturn false\n\t}\n")
	} else {
		body.WriteString("\treturn v != \"\"\n")
	}
	body.WriteString("}\n\n")

	fmt.Fprintf(body, "// Validate checks schema constraints on [%s].\n", name)
	fmt.Fprintf(body, "func (v %s) Validate() error {\n", name)
	fmt.Fprintf(body, "\tif v == \"\" {\n\t\treturn errors.New(%q)\n\t}\n", name+": required")
	fmt.Fprintf(body, "\tif !v.Valid() {\n\t\treturn fmt.Errorf(%q, string(v))\n\t}\n", name+": invalid enum value %q")
	body.WriteString("\treturn nil\n")
	body.WriteString("}\n")
}

func renderStruct(body, patterns *strings.Builder, imps *importTracker, name string, s *schemaNode, enumTypes map[string]bool, isDraft bool, draftRef string) {
	reqSet := make(map[string]bool, len(s.Required))
	for _, r := range s.Required {
		reqSet[r] = true
	}

	var fields strings.Builder
	for _, propName := range s.Properties.order {
		prop := s.Properties.m[propName]
		req := reqSet[propName]
		goName := goIdentifier(propName)
		goType := resolveGoType(imps, prop, req, enumTypes)
		tag := propName
		if !req {
			tag += ",omitzero"
		}
		fmt.Fprintf(&fields, "\t%s %s `json:%q`\n", goName, goType, tag)
	}

	if isDraft {
		fmt.Fprintf(body, "// %s is EXPERIMENTAL (UCP %s; requires -tags ucpdraft; signatures may change without a major version bump).\n", name, draftRef)
	}
	fmt.Fprintf(body, "// %s represents the UCP %s schema type.\n", name, name)
	fmt.Fprintf(body, "type %s struct {\n", name)
	body.WriteString(fields.String())
	if s.Extensible {
		imps.add("encoding/json")
		body.WriteString("\tExtensions map[string]json.RawMessage `json:\"-\"`\n")
	}
	if s.RawJSON {
		body.WriteString("\twireJSON []byte\n")
	}
	body.WriteString("}\n\n")

	if s.UCPPresentation != "" {
		fmt.Fprintf(body, "// SchemaPresentation returns the UCP x-ucp-presentation hint declared by the schema for %s.\n", name)
		fmt.Fprintf(body, "func (%s) SchemaPresentation() string {\n\treturn %q\n}\n\n", name, s.UCPPresentation)
	}
	if s.Extensible {
		renderExtensibleMethods(body, imps, name, s, fields.String())
	} else if s.RawJSON {
		renderNonExtensibleRawJSONUnmarshal(body, imps, name)
	}
	if s.RawJSON {
		renderRawJSONAccessors(body, imps, name)
	}
	if !s.CustomValidate {
		renderValidateMethod(body, patterns, imps, name, s, reqSet, enumTypes)
	}
}

func renderExtensibleMethods(body *strings.Builder, imps *importTracker, name string, s *schemaNode, fields string) {
	imps.add("encoding/json")
	if !s.CustomJSON {
		imps.add("encoding/json/jsontext")
		if s.RawJSON {
			imps.add("slices")
		}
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

	if s.CustomJSON {
		fmt.Fprintf(body, "type %s %s\n\n", aliasType, name)
	}
	fmt.Fprintf(body, "type %s struct {\n", unmarshalType)
	body.WriteString(fields)
	body.WriteString("\tExtensions map[string]json.RawMessage `json:\",embed\"`\n")
	if s.RawJSON {
		body.WriteString("\twireJSON []byte\n")
	}
	body.WriteString("}\n\n")

	if s.CustomJSON {
		return
	}
	fmt.Fprintf(body, "// MarshalJSON implements json.Marshaler while preserving Extensions.\n")
	fmt.Fprintf(body, "func (v %s) MarshalJSON() ([]byte, error) {\n", name)
	fmt.Fprintf(body, "\ttype alias %s\n", name)
	fmt.Fprintf(body, "\treturn marshalWithExtensions(alias(v), v.Extensions, %s)\n", knownVar)
	body.WriteString("}\n\n")

	fmt.Fprintf(body, "// UnmarshalJSON implements json.Unmarshaler while preserving Extensions.\n")
	fmt.Fprintf(body, "func (v *%s) UnmarshalJSON(data []byte) error {\n", name)
	body.WriteString("\tif isJSONNull(data) {\n")
	body.WriteString("\t\treturn nil\n")
	body.WriteString("\t}\n")
	fmt.Fprintf(body, "\t*v = %s{}\n", name)
	fmt.Fprintf(body, "\tok, err := unmarshalWithExtensions(data, (*%s)(v), &v.Extensions)\n", unmarshalType)
	body.WriteString("\tif err != nil || !ok {\n")
	body.WriteString("\t\treturn err\n")
	body.WriteString("\t}\n")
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
		body.WriteString("\tif dec.PeekKind() == 'n' {\n")
		body.WriteString("\t\treturn dec.SkipValue()\n")
		body.WriteString("\t}\n")
		fmt.Fprintf(body, "\t*v = %s{}\n", name)
		fmt.Fprintf(body, "\t_, err := unmarshalWithExtensionsFrom(dec, (*%s)(v), &v.Extensions)\n", unmarshalType)
		body.WriteString("\treturn err\n")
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

func renderValidateMethod(body, patterns *strings.Builder, imps *importTracker, name string, s *schemaNode, reqSet map[string]bool, enumTypes map[string]bool) {
	imps.add("errors")
	fmt.Fprintf(body, "// Validate checks schema constraints on %s.\n", name)
	fmt.Fprintf(body, "func (v *%s) Validate() error {\n", name)
	fmt.Fprintf(body, "\tif v == nil {\n\t\treturn errors.New(%q)\n\t}\n", name+": nil value")
	body.WriteString("\tvar errs []error\n")

	for _, propName := range s.Properties.order {
		prop := s.Properties.m[propName]
		req := reqSet[propName]
		goName := goIdentifier(propName)
		renderFieldValidation(body, patterns, imps, name, goName, propName, prop, req, enumTypes)
	}
	if s.Extensible {
		body.WriteString("\tif err := validateKnownExtensions(v.Extensions); err != nil {\n\t\terrs = append(errs, err)\n\t}\n")
	}

	body.WriteString("\tif len(errs) > 0 {\n\t\treturn errors.Join(errs...)\n\t}\n")
	body.WriteString("\treturn nil\n")
	body.WriteString("}\n")
}

func unwrapNullableUnion(prop *schemaNode) (*schemaNode, bool) {
	branches := prop.AnyOf
	if len(branches) == 0 {
		branches = prop.OneOf
	}
	if len(branches) != 2 {
		return nil, false
	}
	if branches[0] != nil && branches[0].Type.isOnlyNull() && branches[1] != nil && !branches[1].Type.isOnlyNull() {
		return branches[1], true
	}
	if branches[1] != nil && branches[1].Type.isOnlyNull() && branches[0] != nil && !branches[0].Type.isOnlyNull() {
		return branches[0], true
	}
	return nil, false
}

func renderFieldValidation(body, patterns *strings.Builder, imps *importTracker, structName, goName, jsonName string, prop *schemaNode, req bool, enumTypes map[string]bool) {
	if prop.GoType != "" {
		if prop.GoType == "[]string" && prop.Items != nil && len(prop.Items.OneOf) > 0 {
			for _, branch := range prop.Items.OneOf {
				if branch != nil && branch.Type.primary() == "string" && len(stringEnumValues(branch.Enum)) > 0 {
					renderSliceItemValidation(body, imps, goName, jsonName, branch)
					break
				}
			}
		}
		return
	}
	if inner, isNullUnion := unwrapNullableUnion(prop); isNullUnion {
		cp := cloneNode(inner)
		cp.GoPointer = true
		renderFieldValidation(body, patterns, imps, structName, goName, jsonName, cp, false, enumTypes)
		return
	}
	if len(prop.OneOf) > 0 || len(prop.AnyOf) > 0 {
		return
	}
	if prop.Ref != "" {
		target := strings.TrimPrefix(prop.Ref, "#/$defs/")
		if enumTypes[target] {
			imps.add("fmt")
			isPtr := prop.GoPointer || prop.Type.nullable()
			switch {
			case isPtr:
				fmt.Fprintf(body, "\tif v.%s != nil {\n\t\tif err := v.%s.Validate(); err != nil {\n\t\t\terrs = append(errs, fmt.Errorf(%q, err))\n\t\t}\n\t}\n", goName, goName, jsonName+": %w")
			case req:
				fmt.Fprintf(body, "\tif err := v.%s.Validate(); err != nil {\n\t\terrs = append(errs, fmt.Errorf(%q, err))\n\t}\n", goName, jsonName+": %w")
			default:
				fmt.Fprintf(body, "\tif v.%s != \"\" {\n\t\tif err := v.%s.Validate(); err != nil {\n\t\t\terrs = append(errs, fmt.Errorf(%q, err))\n\t\t}\n\t}\n", goName, goName, jsonName+": %w")
			}
			return
		}
		if req && !prop.GoPointer {
			imps.add("fmt")
			fmt.Fprintf(body, "\tif err := v.%s.Validate(); err != nil {\n\t\terrs = append(errs, fmt.Errorf(%q, err))\n\t}\n", goName, jsonName+": %w")
		} else {
			imps.add("fmt")
			fmt.Fprintf(body, "\tif v.%s != nil {\n\t\tif err := v.%s.Validate(); err != nil {\n\t\t\terrs = append(errs, fmt.Errorf(%q, err))\n\t\t}\n\t}\n", goName, goName, jsonName+": %w")
		}
		return
	}

	isPtr := prop.GoPointer || prop.Type.nullable()
	switch prop.Type.primary() {
	case "string":
		renderStringValidation(body, patterns, imps, structName, goName, jsonName, prop, req, isPtr)
	case "integer":
		renderIntValidation(body, imps, goName, jsonName, prop, req, isPtr)
	case "number":
		renderFloatValidation(body, imps, goName, jsonName, prop, isPtr)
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
		if req {
			fmt.Fprintf(body, "\tif v.%s == nil {\n\t\terrs = append(errs, errors.New(%q))\n\t}\n", goName, jsonName+": required")
		}
		if valSchema, ok := mapValueSchema(prop); ok {
			switch {
			case valSchema.Ref != "":
				imps.add("fmt")
				imps.add("maps")
				imps.add("slices")
				fmt.Fprintf(body, "\tfor _, k := range slices.Sorted(maps.Keys(v.%s)) {\n", goName)
				fmt.Fprintf(body, "\t\telem := v.%s[k]\n", goName)
				fmt.Fprintf(body, "\t\tif err := elem.Validate(); err != nil {\n\t\t\terrs = append(errs, fmt.Errorf(%q, k, err))\n\t\t}\n\t}\n", jsonName+"[%q]: %w")
			case valSchema.Type.primary() == "array" && valSchema.Items != nil:
				hasMinItems := valSchema.MinItems != nil && *valSchema.MinItems > 0
				hasRefItem := valSchema.Items.Ref != ""
				strEnums := stringEnumValues(valSchema.Items.Enum)
				hasStrItemCheck := valSchema.Items.Type.primary() == "string" && (len(strEnums) > 0 || (valSchema.Items.MinLength != nil && *valSchema.Items.MinLength > 0))
				if hasMinItems || hasRefItem || hasStrItemCheck {
					imps.add("fmt")
					imps.add("maps")
					imps.add("slices")
					fmt.Fprintf(body, "\tfor _, k := range slices.Sorted(maps.Keys(v.%s)) {\n", goName)
					fmt.Fprintf(body, "\t\tlist := v.%s[k]\n", goName)
					if hasMinItems {
						fmt.Fprintf(body, "\t\tif len(list) < %d {\n\t\t\terrs = append(errs, fmt.Errorf(%q, k, %d))\n\t\t}\n", *valSchema.MinItems, jsonName+"[%q]: requires at least %d item(s)", *valSchema.MinItems)
					}
					if hasRefItem {
						fmt.Fprintf(body, "\t\tfor i := range list {\n\t\t\tif err := list[i].Validate(); err != nil {\n\t\t\t\terrs = append(errs, fmt.Errorf(%q, k, i, err))\n\t\t\t}\n\t\t}\n", jsonName+"[%q][%d]: %w")
					} else if hasStrItemCheck {
						fmt.Fprintf(body, "\t\tfor i, elem := range list {\n")
						if valSchema.Items.MinLength != nil && *valSchema.Items.MinLength > 0 {
							imps.add("unicode/utf8")
							fmt.Fprintf(body, "\t\t\tif utf8.RuneCountInString(elem) < %d {\n\t\t\t\terrs = append(errs, fmt.Errorf(%q, k, i, %d))\n\t\t\t}\n", *valSchema.Items.MinLength, jsonName+"[%q][%d]: minLength is %d", *valSchema.Items.MinLength)
						}
						if len(strEnums) > 0 {
							body.WriteString("\t\t\tswitch elem {\n\t\t\tcase ")
							for i, ev := range strEnums {
								if i > 0 {
									body.WriteString(", ")
								}
								fmt.Fprintf(body, "%q", ev)
							}
							body.WriteString(":\n\t\t\tdefault:\n")
							fmt.Fprintf(body, "\t\t\t\terrs = append(errs, fmt.Errorf(%q, k, i, elem))\n\t\t\t}\n", jsonName+"[%q][%d]: invalid enum value %q")
						}
						body.WriteString("\t\t}\n")
					}
					body.WriteString("\t}\n")
				}
			}
		}
	}
}

func stringEnumValues(raw []any) []string {
	var out []string
	for _, ev := range raw {
		if s, ok := ev.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func intEnumValues(raw []any) []int64 {
	var out []int64
	for _, ev := range raw {
		switch v := ev.(type) {
		case float64:
			if float64(int64(v)) == v {
				out = append(out, int64(v))
			}
		case json.Number:
			if n, err := strconv.ParseInt(v.String(), 10, 64); err == nil {
				out = append(out, n)
			}
		}
	}
	return out
}

func renderStringValidation(body, patterns *strings.Builder, imps *importTracker, structName, goName, jsonName string, prop *schemaNode, req, isPtr bool) {
	strEnums := stringEnumValues(prop.Enum)
	hasChecks := len(strEnums) > 0 || prop.Pattern != "" || prop.Format != "" || (prop.MinLength != nil && *prop.MinLength > 1) || (prop.MinLength != nil && *prop.MinLength == 1 && !req) || prop.MaxLength != nil

	if isPtr {
		if !hasChecks {
			return
		}
		fmt.Fprintf(body, "\tif v.%s != nil && *v.%s != \"\" {\n", goName, goName)
		valExpr := "*v." + goName
		writeStringConstraintBody(body, patterns, imps, structName, goName, jsonName, valExpr, strEnums, prop)
		body.WriteString("\t}\n")
		return
	}

	if req {
		fmt.Fprintf(body, "\tif v.%s == \"\" {\n\t\terrs = append(errs, errors.New(%q))\n\t}\n", goName, jsonName+": required")
	}
	if !hasChecks {
		return
	}
	fmt.Fprintf(body, "\tif v.%s != \"\" {\n", goName)
	valExpr := "v." + goName
	writeStringConstraintBody(body, patterns, imps, structName, goName, jsonName, valExpr, strEnums, prop)
	body.WriteString("\t}\n")
}

func writeStringConstraintBody(body, patterns *strings.Builder, imps *importTracker, structName, goName, jsonName, valExpr string, strEnums []string, prop *schemaNode) {
	if len(strEnums) > 0 {
		imps.add("fmt")
		fmt.Fprintf(body, "\t\tswitch %s {\n\t\tcase ", valExpr)
		for i, ev := range strEnums {
			if i > 0 {
				body.WriteString(", ")
			}
			fmt.Fprintf(body, "%q", ev)
		}
		body.WriteString(":\n\t\tdefault:\n")
		fmt.Fprintf(body, "\t\t\terrs = append(errs, fmt.Errorf(%q, %s))\n\t\t}\n", jsonName+": invalid enum value %q", valExpr)
	}
	if prop.MinLength != nil && *prop.MinLength > 0 {
		imps.add("fmt")
		imps.add("unicode/utf8")
		fmt.Fprintf(body, "\t\tif utf8.RuneCountInString(%s) < %d {\n\t\t\terrs = append(errs, fmt.Errorf(%q, %d))\n\t\t}\n", valExpr, *prop.MinLength, jsonName+": minLength is %d", *prop.MinLength)
	}
	if prop.MaxLength != nil {
		imps.add("fmt")
		imps.add("unicode/utf8")
		fmt.Fprintf(body, "\t\tif utf8.RuneCountInString(%s) > %d {\n\t\t\terrs = append(errs, fmt.Errorf(%q, %d))\n\t\t}\n", valExpr, *prop.MaxLength, jsonName+": maxLength is %d", *prop.MaxLength)
	}
	if prop.Pattern != "" {
		imps.add("fmt")
		imps.add("regexp")
		patName := "pattern" + structName + goName
		fmt.Fprintf(patterns, "var %s = regexp.MustCompile(%q)\n", patName, prop.Pattern)
		fmt.Fprintf(body, "\t\tif !%s.MatchString(%s) {\n\t\t\terrs = append(errs, fmt.Errorf(%q, %s))\n\t\t}\n", patName, valExpr, jsonName+": value %q does not match pattern", valExpr)
	}
	if prop.Format != "" {
		fmt.Fprintf(body, "\t\tif err := validateStringFormat(%q, %q, %s); err != nil {\n\t\t\terrs = append(errs, err)\n\t\t}\n", jsonName, prop.Format, valExpr)
	}
}

func renderIntValidation(body *strings.Builder, imps *importTracker, goName, jsonName string, prop *schemaNode, req, isPtr bool) {
	intEnums := intEnumValues(prop.Enum)
	if prop.Minimum == nil && prop.Maximum == nil && len(intEnums) == 0 {
		return
	}
	imps.add("fmt")
	if isPtr {
		fmt.Fprintf(body, "\tif v.%s != nil {\n", goName)
		if len(intEnums) > 0 {
			fmt.Fprintf(body, "\t\tswitch *v.%s {\n\t\tcase ", goName)
			for i, ev := range intEnums {
				if i > 0 {
					body.WriteString(", ")
				}
				fmt.Fprintf(body, "%d", ev)
			}
			body.WriteString(":\n\t\tdefault:\n")
			fmt.Fprintf(body, "\t\t\terrs = append(errs, fmt.Errorf(%q, *v.%s))\n\t\t}\n", jsonName+": invalid enum value %d", goName)
		}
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

	if len(intEnums) > 0 {
		if req {
			fmt.Fprintf(body, "\tswitch v.%s {\n\tcase ", goName)
		} else {
			fmt.Fprintf(body, "\tif v.%s != 0 {\n\t\tswitch v.%s {\n\t\tcase ", goName, goName)
		}
		for i, ev := range intEnums {
			if i > 0 {
				body.WriteString(", ")
			}
			fmt.Fprintf(body, "%d", ev)
		}
		body.WriteString(":\n\t\tdefault:\n")
		fmt.Fprintf(body, "\t\t\terrs = append(errs, fmt.Errorf(%q, v.%s))\n\t\t}\n", jsonName+": invalid enum value %d", goName)
		if !req {
			body.WriteString("\t}\n")
		}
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

func renderFloatValidation(body *strings.Builder, imps *importTracker, goName, jsonName string, prop *schemaNode, isPtr bool) {
	if prop.Minimum == nil && prop.Maximum == nil {
		return
	}
	imps.add("fmt")
	if isPtr {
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
	strEnums := stringEnumValues(item.Enum)
	if item.Type.primary() == "string" && (len(strEnums) > 0 || (item.MinLength != nil && *item.MinLength > 0)) {
		imps.add("fmt")
		fmt.Fprintf(body, "\tfor i, elem := range v.%s {\n", goName)
		if item.MinLength != nil && *item.MinLength > 0 {
			imps.add("unicode/utf8")
			fmt.Fprintf(body, "\t\tif utf8.RuneCountInString(elem) < %d {\n\t\t\terrs = append(errs, fmt.Errorf(%q, i, %d))\n\t\t}\n", *item.MinLength, jsonName+"[%d]: minLength is %d", *item.MinLength)
		}
		if len(strEnums) > 0 {
			body.WriteString("\t\tswitch elem {\n\t\tcase ")
			for i, ev := range strEnums {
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
	if item.Type.primary() == "integer" && (item.Minimum != nil || item.Maximum != nil) {
		imps.add("fmt")
		fmt.Fprintf(body, "\tfor i, elem := range v.%s {\n", goName)
		if item.Minimum != nil {
			minVal := int64(*item.Minimum)
			fmt.Fprintf(body, "\t\tif elem < %d {\n\t\t\terrs = append(errs, fmt.Errorf(%q, i, %d))\n\t\t}\n", minVal, jsonName+"[%d]: minimum is %d", minVal)
		}
		if item.Maximum != nil {
			maxVal := int64(*item.Maximum)
			fmt.Fprintf(body, "\t\tif elem > %d {\n\t\t\terrs = append(errs, fmt.Errorf(%q, i, %d))\n\t\t}\n", maxVal, jsonName+"[%d]: maximum is %d", maxVal)
		}
		body.WriteString("\t}\n")
	}
}

func resolveGoType(imps *importTracker, prop *schemaNode, req bool, enumTypes map[string]bool) string {
	if prop.GoType != "" {
		if strings.Contains(prop.GoType, "json.") {
			imps.add("encoding/json")
		}
		return prop.GoType
	}
	if inner, isNullUnion := unwrapNullableUnion(prop); isNullUnion {
		cp := cloneNode(inner)
		cp.GoPointer = true
		return resolveGoType(imps, cp, false, enumTypes)
	}
	if len(prop.OneOf) > 0 || len(prop.AnyOf) > 0 {
		imps.add("encoding/json")
		return "json.RawMessage"
	}
	if prop.Ref != "" {
		target := strings.TrimPrefix(prop.Ref, "#/$defs/")
		if enumTypes[target] {
			if prop.GoPointer || prop.Type.nullable() {
				return "*" + target
			}
			return target
		}
		if req && !prop.GoPointer {
			return target
		}
		return "*" + target
	}
	isPtr := prop.GoPointer || prop.Type.nullable()
	switch prop.Type.primary() {
	case "string":
		if isPtr {
			return "*string"
		}
		return "string"
	case "boolean":
		if isPtr {
			return "*bool"
		}
		return "bool"
	case "integer":
		if isPtr {
			return "*int64"
		}
		return "int64"
	case "number":
		if isPtr {
			return "*float64"
		}
		return "float64"
	case "array":
		if prop.Items == nil {
			return "[]any"
		}
		return "[]" + resolveArrayItemType(imps, prop.Items, enumTypes)
	case "object":
		if valSchema, ok := mapValueSchema(prop); ok {
			if valSchema.Ref != "" {
				return "map[string]" + strings.TrimPrefix(valSchema.Ref, "#/$defs/")
			}
			return "map[string]" + resolveGoType(imps, valSchema, true, enumTypes)
		}
		return "map[string]any"
	default:
		return "any"
	}
}

func resolveArrayItemType(imps *importTracker, item *schemaNode, enumTypes map[string]bool) string {
	if item.Ref != "" {
		return strings.TrimPrefix(item.Ref, "#/$defs/")
	}
	return resolveGoType(imps, item, true, enumTypes)
}

func mapValueSchema(prop *schemaNode) (*schemaNode, bool) {
	if len(prop.AdditionalProperties) == 0 {
		return nil, false
	}
	trimmed := bytes.TrimSpace(prop.AdditionalProperties)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, false
	}
	var sub schemaNode
	if err := json.Unmarshal(trimmed, &sub); err != nil {
		return nil, false
	}
	if sub.Ref != "" {
		return &sub, true
	}
	if sub.Type.primary() == "array" && sub.Items != nil {
		return &sub, true
	}
	if p := sub.Type.primary(); p != "" && p != "object" {
		return &sub, true
	}
	return nil, false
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
	"acs":  "ACS",
	"ds":   "DS",
	"eci":  "ECI",
	"cavv": "CAVV",
	"creq": "CReq",
	"cres": "CRes",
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
	return VerifyGeneratedMatchesDirWithOverlay(specDir, specRoot, "", targetDir)
}

// VerifyGeneratedMatchesDirWithOverlay checks whether running GenerateWithOverlay
// into a temporary directory produces byte-for-byte identical *_gen.go files as targetDir.
func VerifyGeneratedMatchesDirWithOverlay(specDir, specRoot, overlayPath, targetDir string) error {
	tmp, err := os.MkdirTemp("", "ucpgen-verify-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()

	if err := GenerateWithOverlay(specDir, specRoot, overlayPath, tmp); err != nil {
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
		got, err := readRootFile(tmpRoot, entry.Name())
		if err != nil {
			return err
		}
		want, err := readRootFile(targetRoot, entry.Name())
		if err != nil {
			return fmt.Errorf("missing generated file %s in %s: %w", entry.Name(), targetDir, err)
		}
		if !bytes.Equal(got, want) {
			return fmt.Errorf("generated file %s differs from committed file in %s", entry.Name(), targetDir)
		}
	}
	return nil
}

func readRootFile(root *os.Root, name string) ([]byte, error) {
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(f)
}
