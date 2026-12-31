package ap2bridge

import (
	"cmp"
	"crypto"
	"fmt"

	"ap2.abcubed3.dev/mandate"
	"ap2.abcubed3.dev/vdc"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/internal/jwkcache"
	"ucp.abcubed3.dev/schema"
)

// ToAP2Amount converts a UCP [schema.Money] value into a validated AP2 v0.2
// [mandate.Amount] value.
func ToAP2Amount(m schema.Money) (mandate.Amount, error) {
	out := mandate.Amount{
		Amount:   m.Amount,
		Currency: m.Currency,
	}
	if err := out.Validate(); err != nil {
		return mandate.Amount{}, err
	}
	return out, nil
}

// FromAP2Amount converts an AP2 v0.2 [mandate.Amount] value into a UCP
// [schema.Money] value.
func FromAP2Amount(a mandate.Amount) schema.Money {
	return schema.Money{
		Amount:   a.Amount,
		Currency: a.Currency,
	}
}

// ToAP2Money converts a UCP [schema.Money] value into a validated AP2 v0.2
// [mandate.Amount] value.
func ToAP2Money(m schema.Money) (mandate.Amount, error) {
	return ToAP2Amount(m)
}

// FromAP2Money converts an AP2 v0.2 [mandate.Amount] value into a UCP
// [schema.Money] value.
func FromAP2Money(a mandate.Amount) schema.Money {
	return FromAP2Amount(a)
}

// SigningKeyToJWK converts a UCP [discovery.SigningKey] into a validated AP2
// [*vdc.JWK] supporting EC P-256 (ES256), P-384 (ES384), P-521 (ES512), and
// OKP Ed25519 (EdDSA).
func SigningKeyToJWK(k discovery.SigningKey) (*vdc.JWK, error) {
	jwk, _, err := signingKeyToJWKAndPublicKey(k)
	return jwk, err
}

func signingKeyToJWKAndPublicKey(k discovery.SigningKey) (*vdc.JWK, crypto.PublicKey, error) {
	jwk := &vdc.JWK{
		Kty: k.Kty,
		Crv: k.Crv,
		X:   k.X,
		Y:   k.Y,
		Kid: k.Kid,
		Use: k.Use,
		Alg: k.Alg,
	}
	if k.Use != "" && k.Use != "sig" {
		return nil, nil, fmt.Errorf("%w: unsupported key use %q (must be \"sig\")", vdc.ErrInvalidJWK, k.Use)
	}
	alg, err := jwk.Algorithm()
	if err != nil {
		return nil, nil, err
	}
	if k.Alg != "" && k.Alg != alg {
		return nil, nil, fmt.Errorf("%w: alg %q incompatible with kty=%q crv=%q", vdc.ErrInvalidJWK, k.Alg, k.Kty, k.Crv)
	}
	cacheKey := jwkcache.Key{Kty: k.Kty, Crv: k.Crv, X: k.X, Y: k.Y}
	if cached, ok := jwkcache.Default().Get(cacheKey); ok {
		return jwk, cached, nil
	}
	pub, err := jwk.PublicKey()
	if err != nil {
		return nil, nil, err
	}
	jwkcache.Default().Put(cacheKey, pub)
	return jwk, pub, nil
}

// JWKToSigningKey converts a validated AP2 [*vdc.JWK] into a UCP
// [discovery.SigningKey].
func JWKToSigningKey(j *vdc.JWK) (discovery.SigningKey, error) {
	if j == nil {
		return discovery.SigningKey{}, fmt.Errorf("%w: nil JWK", vdc.ErrInvalidJWK)
	}
	alg, err := j.Algorithm()
	if err != nil {
		return discovery.SigningKey{}, err
	}
	if j.Alg != "" && j.Alg != alg {
		return discovery.SigningKey{}, fmt.Errorf("%w: alg %q incompatible with kty=%q crv=%q", vdc.ErrInvalidJWK, j.Alg, j.Kty, j.Crv)
	}
	if _, err := j.PublicKey(); err != nil {
		return discovery.SigningKey{}, err
	}
	return discovery.SigningKey{
		Kty: j.Kty,
		Crv: j.Crv,
		Kid: j.Kid,
		Use: j.Use,
		Alg: cmp.Or(j.Alg, alg),
		X:   j.X,
		Y:   j.Y,
	}, nil
}

// ToAP2PaymentInstrument converts a UCP [schema.PaymentInstrument] into a
// validated AP2 v0.2 [mandate.PaymentInstrument], falling back to HandlerID when
// ID is empty.
func ToAP2PaymentInstrument(pi schema.PaymentInstrument) (mandate.PaymentInstrument, error) {
	out := mandate.PaymentInstrument{
		ID:         cmp.Or(pi.ID, pi.HandlerID),
		Type:       pi.Type,
		Extensions: schema.CloneExtensions(pi.Extensions),
	}
	if err := out.Validate(); err != nil {
		return mandate.PaymentInstrument{}, err
	}
	return out, nil
}

// ToAP2Item converts a UCP [schema.LineItem] into a validated AP2 v0.2 [mandate.Item].
func ToAP2Item(li schema.LineItem) (mandate.Item, error) {
	out := mandate.Item{
		ID:    li.Item.ID,
		Title: cmp.Or(li.Item.Title, li.Item.ID),
		Price: li.Item.Price,
	}
	if err := out.Validate(); err != nil {
		return mandate.Item{}, err
	}
	return out, nil
}

// ToAP2LineItemRequirements converts UCP [schema.LineItem] entries into AP2 v0.2
// [mandate.LineItemRequirements] slots.
func ToAP2LineItemRequirements(items []schema.LineItem) ([]mandate.LineItemRequirements, error) {
	if len(items) == 0 {
		return nil, nil
	}
	out := make([]mandate.LineItemRequirements, 0, len(items))
	for i, li := range items {
		it, err := ToAP2Item(li)
		if err != nil {
			return nil, fmt.Errorf("line_items[%d]: %w", i, err)
		}
		req := mandate.LineItemRequirements{
			ID:              cmp.Or(li.ID, fmt.Sprintf("li_%d", i)),
			AcceptableItems: []mandate.Item{it},
			Quantity:        li.Quantity,
		}
		if err := req.Validate(); err != nil {
			return nil, fmt.Errorf("line_items[%d]: %w", i, err)
		}
		out = append(out, req)
	}
	return out, nil
}
