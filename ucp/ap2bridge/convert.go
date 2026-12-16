package ap2bridge

import (
	"cmp"
	"fmt"

	"github.com/abcubed3/ucp-ap2-go/ap2/mandate"
	"github.com/abcubed3/ucp-ap2-go/ap2/vdc"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

// ToAP2Money converts a UCP [schema.Money] value into a validated AP2
// [mandate.Money] value.
func ToAP2Money(m schema.Money) (mandate.Money, error) {
	out := mandate.Money{
		AmountMinor: m.Amount,
		Currency:    m.Currency,
	}
	if err := out.Validate(); err != nil {
		return mandate.Money{}, err
	}
	return out, nil
}

// FromAP2Money converts an AP2 [mandate.Money] value into a UCP [schema.Money]
// value.
func FromAP2Money(m mandate.Money) schema.Money {
	return schema.Money{
		Amount:   m.AmountMinor,
		Currency: m.Currency,
	}
}

// SigningKeyToJWK converts a UCP [discovery.SigningKey] into a validated AP2
// [*vdc.JWK] supporting EC P-256 (ES256) and OKP Ed25519 (EdDSA).
func SigningKeyToJWK(k discovery.SigningKey) (*vdc.JWK, error) {
	jwk := &vdc.JWK{
		Kty: k.Kty,
		Crv: k.Crv,
		X:   k.X,
		Y:   k.Y,
		Kid: k.Kid,
		Use: k.Use,
		Alg: k.Alg,
	}
	alg, err := jwk.Algorithm()
	if err != nil {
		return nil, err
	}
	if k.Alg != "" && k.Alg != alg {
		return nil, fmt.Errorf("%w: alg %q incompatible with kty=%q crv=%q", vdc.ErrInvalidJWK, k.Alg, k.Kty, k.Crv)
	}
	if _, err := jwk.PublicKey(); err != nil {
		return nil, err
	}
	return jwk, nil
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
// validated AP2 [mandate.PaymentInstrument], falling back to HandlerID when ID
// is empty.
func ToAP2PaymentInstrument(pi schema.PaymentInstrument) (mandate.PaymentInstrument, error) {
	out := mandate.PaymentInstrument{
		ID:    cmp.Or(pi.ID, pi.HandlerID),
		Type:  pi.Type,
		Token: pi.Token,
	}
	if err := out.Validate(); err != nil {
		return mandate.PaymentInstrument{}, err
	}
	return out, nil
}

// ToAP2LineItem converts a UCP [schema.LineItem] and ISO-4217 checkout currency
// into a validated AP2 [mandate.LineItem].
func ToAP2LineItem(li schema.LineItem, currency string) (mandate.LineItem, error) {
	out := mandate.LineItem{
		SKU:      li.Item.ID,
		Name:     li.Item.Title,
		Quantity: li.Quantity,
		UnitPrice: mandate.Money{
			AmountMinor: li.Item.Price,
			Currency:    currency,
		},
	}
	if err := out.Validate(); err != nil {
		return mandate.LineItem{}, err
	}
	return out, nil
}

// ToAP2LineItems converts UCP [schema.LineItem] entries and ISO-4217 checkout
// currency into validated AP2 [mandate.LineItem] entries.
func ToAP2LineItems(items []schema.LineItem, currency string) ([]mandate.LineItem, error) {
	if len(items) == 0 {
		return nil, nil
	}
	out := make([]mandate.LineItem, 0, len(items))
	for i, li := range items {
		converted, err := ToAP2LineItem(li, currency)
		if err != nil {
			return nil, fmt.Errorf("line_items[%d]: %w", i, err)
		}
		out = append(out, converted)
	}
	return out, nil
}
