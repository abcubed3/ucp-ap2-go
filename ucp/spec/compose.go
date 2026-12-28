package spec

import (
	"bytes"
	"container/list"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/abcubed3/ucp-ap2-go/ucp/internal/schematest"
)

const defaultCompositionCacheCapacity = 512

type compositionCacheKey struct {
	version   string
	op        string
	direction schematest.Direction
	extsKey   string
}

type compositionCacheEntry struct {
	key    compositionCacheKey
	schema *schematest.Schema
}

// compositionCache is a concurrency-safe bounded LRU cache for dynamically
// composed and directionally resolved Draft 2020-12 schemas.
type compositionCache struct {
	mu       sync.RWMutex
	capacity int
	ll       *list.List
	entries  map[compositionCacheKey]*list.Element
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
		ll:       list.New(),
		entries:  make(map[compositionCacheKey]*list.Element, min(capacity, 64)),
	}
}

func (c *compositionCache) get(key compositionCacheKey) (*schematest.Schema, bool) {
	c.mu.RLock()
	elem, ok := c.entries[key]
	if !ok {
		c.mu.RUnlock()
		return nil, false
	}
	s := elem.Value.(*compositionCacheEntry).schema
	isFront := elem == c.ll.Front()
	c.mu.RUnlock()
	if isFront {
		return s, true
	}
	c.mu.Lock()
	if cur, ok := c.entries[key]; ok {
		c.ll.MoveToFront(cur)
	}
	c.mu.Unlock()
	return s, true
}

func (c *compositionCache) put(key compositionCacheKey, s *schematest.Schema) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if elem, ok := c.entries[key]; ok {
		elem.Value.(*compositionCacheEntry).schema = s
		c.ll.MoveToFront(elem)
		return
	}
	elem := c.ll.PushFront(&compositionCacheEntry{key: key, schema: s})
	c.entries[key] = elem
	for c.ll.Len() > c.capacity {
		oldest := c.ll.Back()
		if oldest == nil {
			break
		}
		c.ll.Remove(oldest)
		delete(c.entries, oldest.Value.(*compositionCacheEntry).key)
	}
}

func (c *compositionCache) purgeVersion(version string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, elem := range c.entries {
		if k.version == version {
			c.ll.Remove(elem)
			delete(c.entries, k)
		}
	}
}

func (c *compositionCache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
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
	if elem, ok := cache.entries[key]; ok {
		s := elem.Value.(*compositionCacheEntry).schema
		cache.mu.Unlock()
		return s, nil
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
		if elem, ok := cache.entries[key]; ok {
			elem.Value.(*compositionCacheEntry).schema = composed
			cache.ll.MoveToFront(elem)
		} else {
			elem := cache.ll.PushFront(&compositionCacheEntry{key: key, schema: composed})
			cache.entries[key] = elem
			for cache.ll.Len() > cache.capacity {
				oldest := cache.ll.Back()
				if oldest == nil {
					break
				}
				cache.ll.Remove(oldest)
				delete(cache.entries, oldest.Value.(*compositionCacheEntry).key)
			}
		}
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
