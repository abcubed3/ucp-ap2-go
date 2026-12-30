package spec

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"ucp.abcubed3.dev/internal/schematest"
)

const defaultCompositionCacheCapacity = 512

type compositionCacheKey struct {
	version   string
	op        string
	direction schematest.Direction
	extsKey   string
}

type compositionCacheEntry struct {
	key     compositionCacheKey
	schema  *schematest.Schema
	visited atomic.Bool
}

// compositionCache is a concurrency-safe bounded cache for dynamically
// composed and directionally resolved Draft 2020-12 schemas. Reads are
// lock-free via sync.Map with an atomic Clock reference bit; mutations and
// bounded Clock (second-chance) eviction are serialized by mu.
type compositionCache struct {
	entries  sync.Map // map[compositionCacheKey]*compositionCacheEntry
	mu       sync.Mutex
	capacity int
	ring     []*compositionCacheEntry
	hand     int
	index    map[compositionCacheKey]int
	inflight map[compositionCacheKey]*compositionCall
}

type compositionCall struct {
	mu     sync.Mutex
	schema *schematest.Schema
	err    error
}

func newCompositionCache(capacity int) *compositionCache {
	if capacity <= 0 {
		capacity = defaultCompositionCacheCapacity
	}
	return &compositionCache{
		capacity: capacity,
		ring:     make([]*compositionCacheEntry, 0, min(capacity, 64)),
		index:    make(map[compositionCacheKey]int, min(capacity, 64)),
	}
}

func (c *compositionCache) get(key compositionCacheKey) (*schematest.Schema, bool) {
	v, ok := c.entries.Load(key)
	if !ok {
		return nil, false
	}
	entry := v.(*compositionCacheEntry)
	if !entry.visited.Load() {
		entry.visited.Store(true)
	}
	return entry.schema, true
}

func (c *compositionCache) put(key compositionCacheKey, s *schematest.Schema) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.putLocked(key, s)
}

func (c *compositionCache) putLocked(key compositionCacheKey, s *schematest.Schema) {
	entry := &compositionCacheEntry{key: key, schema: s}
	entry.visited.Store(true)

	if idx, ok := c.index[key]; ok {
		c.ring[idx] = entry
		c.entries.Store(key, entry)
		return
	}

	if len(c.ring) < c.capacity {
		c.index[key] = len(c.ring)
		c.ring = append(c.ring, entry)
		c.entries.Store(key, entry)
		return
	}

	n := len(c.ring)
	if c.hand >= n {
		c.hand = 0
	}
	for range n {
		victim := c.ring[c.hand]
		if !victim.visited.Swap(false) {
			break
		}
		c.hand++
		if c.hand == n {
			c.hand = 0
		}
	}
	victim := c.ring[c.hand]
	c.entries.Delete(victim.key)
	delete(c.index, victim.key)
	c.ring[c.hand] = entry
	c.index[key] = c.hand
	c.entries.Store(key, entry)
	c.hand++
	if c.hand == n {
		c.hand = 0
	}
}

func (c *compositionCache) purgeVersion(version string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	kept := c.ring[:0]
	for _, entry := range c.ring {
		if entry.key.version == version {
			c.entries.Delete(entry.key)
			delete(c.index, entry.key)
			continue
		}
		c.index[entry.key] = len(kept)
		kept = append(kept, entry)
	}
	clear(c.ring[len(kept):])
	c.ring = kept
	if len(c.ring) == 0 || c.hand >= len(c.ring) {
		c.hand = 0
	}
}

func (c *compositionCache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.ring)
}

// ValidateSessionOperationRequest validates a raw request payload for the named
// UCP operation against the base operation schema dynamically composed (via
// Draft 2020-12 allOf) with all matching activeExtensions and resolved for
// ucp_request directional annotations.
func (r *Registry) ValidateSessionOperationRequest(version, op string, activeExtensions []string, raw []byte) error {
	return r.validateSessionOperation(version, op, schematest.DirectionRequest, activeExtensions, raw)
}

// ValidateSessionOperationResponse validates a raw response payload for the
// named UCP operation against the base operation schema dynamically composed
// (via Draft 2020-12 allOf) with all matching activeExtensions and resolved for
// ucp_response directional annotations.
func (r *Registry) ValidateSessionOperationResponse(version, op string, activeExtensions []string, raw []byte) error {
	return r.validateSessionOperation(version, op, schematest.DirectionResponse, activeExtensions, raw)
}

func (r *Registry) validateSessionOperation(
	version string,
	op string,
	dir schematest.Direction,
	activeExtensions []string,
	raw []byte,
) error {
	b, err := r.lookupBundle(version)
	if err != nil {
		return err
	}
	binding, ok := b.operations[op]
	if !ok {
		return fmt.Errorf("spec: unknown operation %q", op)
	}

	payloadBinding := binding.Request
	if dir == schematest.DirectionResponse {
		payloadBinding = binding.Response
	}

	if len(bytes.TrimSpace(raw)) == 0 && payloadBinding.AllowEmpty {
		return nil
	}
	if payloadBinding.IDOnly {
		return idOnlySchema.ValidateJSON(raw)
	}
	if payloadBinding.Schema == "" {
		return errors.New("spec: operation binding missing schema reference")
	}

	compiled, err := r.getOrComposeSchema(b, op, payloadBinding.Schema, dir, activeExtensions)
	if err != nil {
		return err
	}

	primaryErr := compiled.ValidateJSON(raw)
	if primaryErr == nil {
		return r.validateDraftExtensionsOnPayload(b, op, activeExtensions, raw)
	}
	if payloadBinding.ErrorSchema != "" {
		errSchemaErr := validateBundlePayload(b, payloadBinding.ErrorSchema, raw)
		if errSchemaErr == nil {
			return nil
		}
		if looksLikeRecoverableError(raw) {
			return errSchemaErr
		}
	}
	return primaryErr
}

func (r *Registry) getOrComposeSchema(
	b *compiledBundle,
	op string,
	baseSchemaRef string,
	dir schematest.Direction,
	activeExtensions []string,
) (*schematest.Schema, error) {
	sortedExts, extsKey := filterAndNormalizeExtensions(b, op, activeExtensions)
	key := compositionCacheKey{
		version:   b.version,
		op:        op,
		direction: dir,
		extsKey:   extsKey,
	}

	cache := r.compositionCache()
	if cached, ok := cache.get(key); ok {
		return cached, nil
	}

	cache.mu.Lock()
	if cached, ok := cache.get(key); ok {
		cache.mu.Unlock()
		return cached, nil
	}
	if call, ok := cache.inflight[key]; ok {
		cache.mu.Unlock()
		call.mu.Lock()
		s, err := call.schema, call.err
		call.mu.Unlock()
		return s, err
	}
	if cache.inflight == nil {
		cache.inflight = make(map[compositionCacheKey]*compositionCall)
	}
	call := &compositionCall{}
	call.mu.Lock()
	cache.inflight[key] = call
	cache.mu.Unlock()

	composed, err := composeOperationSchema(b, op, baseSchemaRef, dir, sortedExts)
	if err != nil {
		err = fmt.Errorf("spec: composing %s schema for %s (%s): %w", b.version, op, dir, err)
	}
	call.schema = composed
	call.err = err

	cache.mu.Lock()
	delete(cache.inflight, key)
	if err == nil {
		cache.putLocked(key, composed)
	}
	cache.mu.Unlock()
	call.mu.Unlock()
	return composed, err
}

func composeOperationSchema(
	b *compiledBundle,
	op string,
	baseSchemaRef string,
	dir schematest.Direction,
	sortedExts []string,
) (*schematest.Schema, error) {
	branches := make([]any, 0, 1+len(sortedExts))
	branches = append(branches, map[string]any{"$ref": baseSchemaRef})

	for _, extID := range sortedExts {
		if ext, ok := b.extensions[extID]; ok {
			if len(ext.Operations) > 0 && !slices.Contains(ext.Operations, op) {
				continue
			}
			if ext.Schema == "" {
				continue
			}
			mountProps := collectExtensionMountProps(ext)
			if len(mountProps) > 0 {
				propMap := make(map[string]any, len(mountProps))
				for _, propName := range mountProps {
					propMap[propName] = map[string]any{"$ref": ext.Schema}
				}
				branches = append(branches, map[string]any{
					"type":       "object",
					"properties": propMap,
				})
			} else {
				branches = append(branches, map[string]any{"$ref": ext.Schema})
			}
			continue
		}

		if convRef, ok := resolveConventionExtensionRef(b.bundle, extID); ok {
			branches = append(branches, map[string]any{"$ref": convRef})
		}
	}

	if len(branches) == 1 {
		return schematest.ResolveDirectionalSchema(b.bundle, baseSchemaRef, dir, op)
	}
	return schematest.ResolveDirectionalRoot(b.bundle, map[string]any{"allOf": branches}, dir, op)
}

func collectExtensionMountProps(ext extensionBinding) []string {
	var props []string
	if p := strings.TrimSpace(ext.Property); p != "" {
		props = append(props, p)
	}
	for _, p := range ext.Properties {
		trimmed := strings.TrimSpace(p)
		if trimmed != "" && !slices.Contains(props, trimmed) {
			props = append(props, trimmed)
		}
	}
	return props
}

func resolveConventionExtensionRef(bundle *schematest.Bundle, extID string) (string, bool) {
	if bundle == nil || extID == "" {
		return "", false
	}
	candidates := make([]string, 0, 4)
	candidates = append(candidates, extID)

	parts := strings.Split(extID, ".")
	if len(parts) >= 3 {
		// Map reverse-domain IDs such as dev.ucp.shopping.discount -> shopping/discount.
		candidates = append(candidates, strings.Join(parts[2:], "/"))
	}
	if len(parts) >= 2 {
		candidates = append(candidates, parts[len(parts)-1])
	}

	for _, cand := range candidates {
		if _, ok := bundle.LookupSchema(cand); ok {
			return cand, true
		}
	}
	return "", false
}

func filterAndNormalizeExtensions(b *compiledBundle, op string, raw []string) ([]string, string) {
	if len(raw) == 0 {
		return nil, ""
	}
	var stack [8]string
	out := stack[:0]
	for _, item := range raw {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" {
			continue
		}
		if ext, ok := b.extensions[trimmed]; ok {
			if len(ext.Operations) > 0 && !slices.Contains(ext.Operations, op) {
				continue
			}
			if ext.Schema == "" {
				continue
			}
			out = append(out, trimmed)
			continue
		}
		if _, ok := resolveConventionExtensionRef(b.bundle, trimmed); ok {
			out = append(out, trimmed)
		}
	}
	if len(out) == 0 {
		return nil, ""
	}
	if len(out) == 1 {
		res := []string{out[0]}
		return res, res[0]
	}
	slices.Sort(out)
	out = slices.Compact(out)
	res := make([]string, len(out))
	copy(res, out)
	if len(res) == 1 {
		return res, res[0]
	}
	return res, strings.Join(res, ",")
}

func normalizeActiveExtensions(raw []string) ([]string, string) {
	switch len(raw) {
	case 0:
		return nil, ""
	case 1:
		trimmed := strings.TrimSpace(raw[0])
		if trimmed == "" {
			return nil, ""
		}
		return []string{trimmed}, trimmed
	}

	out := make([]string, 0, len(raw))
	for _, item := range raw {
		trimmed := strings.TrimSpace(item)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	if len(out) == 0 {
		return nil, ""
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) == 1 {
		return out, out[0]
	}
	return out, strings.Join(out, ",")
}

func (r *Registry) validateDraftExtensionsOnPayload(
	primary *compiledBundle,
	op string,
	activeExtensions []string,
	raw []byte,
) error {
	if primary == nil || primary.version == BuiltinVersionDraft || len(activeExtensions) == 0 || !r.hasDraft.Load() {
		return nil
	}
	draftBundle, err := r.lookupBundle(BuiltinVersionDraft)
	if err != nil || len(draftBundle.extensions) == 0 {
		return nil
	}

	sortedExts, _ := normalizeActiveExtensions(activeExtensions)
	var draftBindings []struct {
		id  string
		ext extensionBinding
	}
	for _, extID := range sortedExts {
		if _, inPrimary := primary.extensions[extID]; inPrimary {
			continue
		}
		ext, inDraft := draftBundle.extensions[extID]
		if !inDraft || ext.Schema == "" {
			continue
		}
		if len(ext.Operations) > 0 && !slices.Contains(ext.Operations, op) {
			continue
		}
		draftBindings = append(draftBindings, struct {
			id  string
			ext extensionBinding
		}{id: extID, ext: ext})
	}
	if len(draftBindings) == 0 {
		return nil
	}

	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil
	}
	for _, b := range draftBindings {
		props := collectExtensionMountProps(b.ext)
		if len(props) == 0 {
			props = []string{b.id}
		}
		for _, propName := range props {
			if propRaw, ok := top[propName]; ok && len(bytes.TrimSpace(propRaw)) > 0 && !bytes.Equal(bytes.TrimSpace(propRaw), []byte("null")) {
				if err := validateBundlePayload(draftBundle, b.ext.Schema, propRaw); err != nil {
					return fmt.Errorf("spec: draft extension %q (%s): %w", b.id, propName, err)
				}
			}
		}
		if rawItems, ok := top["line_items"]; ok && len(bytes.TrimSpace(rawItems)) > 0 {
			var items []map[string]json.RawMessage
			if err := json.Unmarshal(rawItems, &items); err == nil {
				for i, item := range items {
					for _, propName := range props {
						if propRaw, exists := item[propName]; exists && len(bytes.TrimSpace(propRaw)) > 0 && !bytes.Equal(bytes.TrimSpace(propRaw), []byte("null")) {
							if err := validateBundlePayload(draftBundle, b.ext.Schema, propRaw); err != nil {
								return fmt.Errorf("spec: draft extension %q (line_items[%d].%s): %w", b.id, i, propName, err)
							}
						}
					}
				}
			}
		}
	}
	return nil
}
