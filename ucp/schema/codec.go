package schema

import (
	"bytes"
	"encoding/json"
	"errors"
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

type identityCodec struct {
	version string
}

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
