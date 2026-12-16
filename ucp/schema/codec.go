package schema

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
)

// VersionCodec translates between wire JSON payloads for a specific UCP
// specification version and canonical [ucp/schema] Go structs.
type VersionCodec interface {
	Version() string
	DecodeRequest(op string, raw []byte, dst any) error
	EncodeResponse(op string, src any) ([]byte, error)
}

// RawVersionCodec is an optional extension of [VersionCodec] that translates
// raw wire JSON payloads between a versioned wire format and canonical
// [SpecVersion] JSON without requiring Go struct decoding (used by reverse
// proxies and wire validation).
type RawVersionCodec interface {
	VersionCodec
	NormalizeRequestJSON(op string, raw []byte) ([]byte, error)
	DownconvertResponseJSON(op string, canonicalRaw []byte) ([]byte, error)
}

// CodecRegistry stores [VersionCodec] implementations keyed by UCP spec version.
type CodecRegistry struct {
	mu     sync.RWMutex
	codecs map[string]VersionCodec
}

var (
	defaultCodecRegOnce sync.Once
	defaultCodecReg     *CodecRegistry
)

// NewCodecRegistry creates an empty [CodecRegistry].
func NewCodecRegistry() *CodecRegistry {
	return &CodecRegistry{
		codecs: make(map[string]VersionCodec),
	}
}

// DefaultCodecRegistry returns the shared [CodecRegistry] pre-registered with
// the canonical "2026-08-25" identity JSON codec.
func DefaultCodecRegistry() *CodecRegistry {
	defaultCodecRegOnce.Do(func() {
		reg := NewCodecRegistry()
		reg.Register(identityCodec{version: SpecVersion})
		defaultCodecReg = reg
	})
	return defaultCodecReg
}

// Clone returns a shallow copy of r so callers can register additional codecs
// without mutating the source registry.
func (r *CodecRegistry) Clone() *CodecRegistry {
	out := NewCodecRegistry()
	if r == nil {
		return out
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for k, v := range r.codecs {
		out.codecs[k] = v
	}
	return out
}

// Register adds or replaces a [VersionCodec] in the registry.
// Calls with a nil registry, nil codec, or empty Version() are ignored.
func (r *CodecRegistry) Register(c VersionCodec) {
	if r == nil || c == nil {
		return
	}
	ver := strings.TrimSpace(c.Version())
	if ver == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.codecs == nil {
		r.codecs = make(map[string]VersionCodec)
	}
	r.codecs[ver] = c
}

// Codec looks up the [VersionCodec] registered for version.
func (r *CodecRegistry) Codec(version string) (VersionCodec, bool) {
	if r == nil {
		return nil, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, ok := r.codecs[version]
	return c, ok
}

// Versions returns a sorted slice of all registered UCP versions.
func (r *CodecRegistry) Versions() []string {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return slices.Sorted(maps.Keys(r.codecs))
}

type identityCodec struct {
	version string
}

var _ RawVersionCodec = identityCodec{}

func (c identityCodec) Version() string {
	return c.version
}

func (c identityCodec) DecodeRequest(_ string, raw []byte, dst any) error {
	if dst == nil {
		return errors.New("schema: nil decode target")
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	return json.Unmarshal(raw, dst)
}

func (c identityCodec) EncodeResponse(_ string, src any) ([]byte, error) {
	if src == nil {
		return nil, nil
	}
	return json.Marshal(src)
}

func (c identityCodec) NormalizeRequestJSON(_ string, raw []byte) ([]byte, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, nil
	}
	return slices.Clone(raw), nil
}

func (c identityCodec) DownconvertResponseJSON(_ string, canonicalRaw []byte) ([]byte, error) {
	if len(bytes.TrimSpace(canonicalRaw)) == 0 {
		return nil, nil
	}
	return slices.Clone(canonicalRaw), nil
}
