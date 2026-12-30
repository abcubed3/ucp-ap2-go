package schema

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
)

// NewPlainDescription returns a [RichDescription] carrying plain text s.
func NewPlainDescription(s string) RichDescription {
	return RichDescription{Plain: s}
}

// String returns the preferred human-readable text from r (plain, then markdown, then html).
func (r RichDescription) String() string {
	switch {
	case r.Plain != "":
		return r.Plain
	case r.Markdown != "":
		return r.Markdown
	default:
		return r.Html
	}
}

// MarshalJSON encodes r as a canonical UCP 2026-08-25 description object.
func (r RichDescription) MarshalJSON() ([]byte, error) {
	type alias RichDescription
	return json.Marshal(alias(r))
}

// UnmarshalJSON decodes either a JSON string (mapped to Plain) or a UCP
// 2026-08-25 description object {"plain", "markdown", "html"} with strict
// duplicate-key rejection.
func (r *RichDescription) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	switch trimmed[0] {
	case '"':
		var s string
		if err := jsonv2.Unmarshal(trimmed, &s, unmarshalV2Options); err != nil {
			return err
		}
		*r = RichDescription{Plain: s}
		return nil
	case '{':
		type alias RichDescription
		var a alias
		if err := jsonv2.Unmarshal(trimmed, &a, unmarshalV2Options); err != nil {
			return err
		}
		*r = RichDescription(a)
		return nil
	default:
		return fmt.Errorf("schema: RichDescription must be a string or object, got %q", trimmed[0])
	}
}

// UnmarshalJSONFrom implements encoding/json/v2.UnmarshalerFrom for [RichDescription].
func (r *RichDescription) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	if dec.PeekKind() == 'n' {
		return dec.SkipValue()
	}
	raw, err := dec.ReadValue()
	if err != nil {
		return err
	}
	return r.UnmarshalJSON(raw)
}

// Validate checks that at least one description format is populated.
func (r *RichDescription) Validate() error {
	if r == nil {
		return errors.New("RichDescription: nil value")
	}
	if r.Plain == "" && r.Markdown == "" && r.Html == "" {
		return errors.New("RichDescription: at least one of plain, markdown, or html is required")
	}
	return nil
}
