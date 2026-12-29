package conformance

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/schema/legacy"
	"ucp.abcubed3.dev/signing"
	"ucp.abcubed3.dev/transport"
	"ucp.abcubed3.dev/transport/mcp"
	"ucp.abcubed3.dev/transport/proxy"
	"ucp.abcubed3.dev/transport/rest"
	"ucp.abcubed3.dev/ucpcheck"
)

func detectUpstreamBase(host string, port int) string {
	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // local ephemeral container TLS
		},
	}
	hostPort := net.JoinHostPort(host, strconv.Itoa(port))
	httpsURL := "https://" + hostPort
	if resp, err := client.Get(httpsURL + "/.well-known/ucp"); err == nil {
		_ = resp.Body.Close()
		return httpsURL
	}
	return "http://" + hostPort
}

func newEphemeralTLSReverseProxy(upstreamBase string, modifyResp func(*http.Response) error) (*httptest.Server, error) {
	upstreamURL, err := url.Parse(upstreamBase)
	if err != nil {
		return nil, fmt.Errorf("parse upstream URL %q: %w", upstreamBase, err)
	}
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(upstreamURL)
			pr.Out.Host = pr.In.Host
			pr.Out.Header.Set("X-Forwarded-Proto", "https")
			pr.Out.Header.Set("X-Forwarded-Host", pr.In.Host)
		},
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // local ephemeral container TLS
		},
		ModifyResponse: modifyResp,
	}
	return httptest.NewTLSServer(rp), nil
}

type requestIDRoundTripper struct {
	base http.RoundTripper
	seq  atomic.Int64
}

func (rt *requestIDRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	clone := r.Clone(r.Context())
	if clone.Header.Get("Request-Id") == "" {
		clone.Header.Set("Request-Id", fmt.Sprintf("req-go-conf-%d", rt.seq.Add(1)))
	}
	return rt.base.RoundTrip(clone)
}

func writeCertPEM(path string, cert *x509.Certificate) error {
	b := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	return os.WriteFile(path, b, 0o644) // #nosec G306 -- mounted into conformance container
}

func writeECPrivateKeyPEM(path string, priv *ecdsa.PrivateKey) error {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	b := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	return os.WriteFile(path, b, 0o644) // #nosec G306 -- ephemeral test key mounted into conformance container
}

func pickFreePort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer func() { _ = ln.Close() }()
	_, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(portStr)
}

func generateSelfSignedCert() (tls.Certificate, *x509.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	now := time.Now().Add(-time.Minute)
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "ucp-conformance-go"},
		NotBefore:             now,
		NotAfter:              now.Add(2 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              []string{testcontainers.HostInternal, "host.docker.internal", "localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.IPv6loopback},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        leaf,
	}, leaf, nil
}

func makeInMemoryAgentResolver(keyID string, pub *ecdsa.PublicKey) (transport.AgentProfileResolver, error) {
	jwk, err := signing.ECDSAPublicKeyToJWK(keyID, pub)
	if err != nil {
		return nil, err
	}
	prof := &discovery.Profile{
		UCP: discovery.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Capabilities: map[string][]discovery.CapabilityEntry{
				schema.CapabilityCatalogID:       {{Version: schema.SpecVersion, Spec: "https://ucp.dev/" + schema.SpecVersion + "/specification/catalog"}},
				schema.CapabilityCatalogSearchID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/" + schema.SpecVersion + "/specification/catalog"}},
				schema.CapabilityCatalogLookupID: {{Version: schema.SpecVersion, Spec: "https://ucp.dev/" + schema.SpecVersion + "/specification/catalog"}},
				schema.CapabilityCheckoutID:      {{Version: schema.SpecVersion, Spec: "https://ucp.dev/" + schema.SpecVersion + "/specification/checkout"}},
				schema.CapabilityCartID:          {{Version: schema.SpecVersion, Spec: "https://ucp.dev/" + schema.SpecVersion + "/specification/cart"}},
				schema.CapabilityLocationID:      {{Version: schema.SpecVersion, Spec: "https://ucp.dev/" + schema.SpecVersion + "/specification/location"}},
				schema.CapabilityOrderID:         {{Version: schema.SpecVersion, Spec: "https://ucp.dev/" + schema.SpecVersion + "/specification/order"}},
				schema.DiscountExtensionID:       {{Version: schema.SpecVersion, Spec: "https://ucp.dev/" + schema.SpecVersion + "/specification/discount", Extends: []string{schema.CapabilityCheckoutID}}},
			},
		},
		Keys: []discovery.SigningKey{jwk},
	}
	return func(context.Context, string) (*discovery.Profile, error) {
		return prof, nil
	}, nil
}

// captureGoServerResponses captures live wire JSON responses from ucpcheck.Server
// so Target 3 (ucp-schema validate) verifies real Go merchant output against the
// committed UCP 2026-08-25 JSON schemas.
func captureGoServerResponses(ctx context.Context, outDir string, logf func(string, ...any)) error {
	if err := os.MkdirAll(outDir, 0o750); err != nil {
		return err
	}
	var handler http.Handler
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r)
	}))
	defer ts.Close()

	agentKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	resolver, err := makeInMemoryAgentResolver("capture-k1", &agentKey.PublicKey)
	if err != nil {
		return err
	}
	srv, err := ucpcheck.NewServer(
		ucpcheck.WithBaseURL(ts.URL),
		ucpcheck.WithAllowInsecureLoopback(true),
		ucpcheck.WithRequireSignatures(false),
		ucpcheck.WithAgentProfileResolver(resolver),
	)
	if err != nil {
		return err
	}
	handler = srv

	client := ts.Client()
	doRaw := func(method, path string, body []byte, idem string) ([]byte, error) {
		var rdr io.Reader
		if body != nil {
			rdr = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, ts.URL+path, rdr)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("UCP-Agent", `profile="https://agent.example/profile.json"`)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if idem != "" {
			req.Header.Set("Idempotency-Key", idem)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer func() { _ = resp.Body.Close() }()
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, fmt.Errorf("%s %s returned HTTP %d: %s", method, path, resp.StatusCode, raw)
		}
		return raw, nil
	}

	profileRaw, err := doRaw(http.MethodGet, "/.well-known/ucp", nil, "")
	if err != nil {
		return fmt.Errorf("capture profile: %w", err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "profile.json"), profileRaw, 0o644); err != nil { // #nosec G306
		return err
	}

	catItemRaw, err := doRaw(http.MethodGet, "/ucp/catalog/items/sku_espresso", nil, "")
	if err != nil {
		return fmt.Errorf("capture catalog item: %w", err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "catalog_item.json"), catItemRaw, 0o644); err != nil { // #nosec G306
		return err
	}

	cartRaw, err := doRaw(http.MethodPost, "/ucp/carts", []byte(`{"currency":"USD","line_items":[{"item":{"id":"sku_espresso"},"quantity":1}]}`), "capture-cart-1")
	if err != nil {
		return fmt.Errorf("capture cart: %w", err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "cart.json"), cartRaw, 0o644); err != nil { // #nosec G306
		return err
	}

	chkRaw, err := doRaw(http.MethodPost, "/ucp/checkout-sessions", []byte(`{"currency":"USD","line_items":[{"item":{"id":"sku_espresso"},"quantity":1}],"discounts":{"codes":["SAVE10"]}}`), "capture-chk-1")
	if err != nil {
		return fmt.Errorf("capture checkout: %w", err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "checkout.json"), chkRaw, 0o644); err != nil { // #nosec G306
		return err
	}
	var chkObj struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(chkRaw, &chkObj); err != nil || chkObj.ID == "" {
		return fmt.Errorf("decode captured checkout id: %w", err)
	}

	compRaw, err := doRaw(http.MethodPost, "/ucp/checkout-sessions/"+chkObj.ID+"/complete", []byte(`{}`), "capture-comp-1")
	if err != nil {
		return fmt.Errorf("complete captured checkout: %w", err)
	}
	var compObj struct {
		OrderID string `json:"order_id"`
		Order   *struct {
			ID string `json:"id"`
		} `json:"order"`
	}
	if err := json.Unmarshal(compRaw, &compObj); err != nil {
		return fmt.Errorf("decode completed checkout: %w", err)
	}
	orderID := compObj.OrderID
	if orderID == "" && compObj.Order != nil {
		orderID = compObj.Order.ID
	}
	if orderID == "" {
		return errors.New("captured completed checkout missing order id")
	}

	orderRaw, err := doRaw(http.MethodGet, "/ucp/orders/"+orderID, nil, "")
	if err != nil {
		return fmt.Errorf("capture order: %w", err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "order.json"), orderRaw, 0o644); err != nil { // #nosec G306
		return err
	}

	if logf != nil {
		logf("PASS [Target 3 Prep]: captured 5 live ucpcheck.Server responses in %s", outDir)
	}
	return nil
}

// rewriteFlowerShopRequest translates canonical 2026-08-25 fulfillment payloads
// on PUT /checkout-sessions/* requests into Flower Shop's 2026-04-08 shape.
func rewriteFlowerShopRequest(pr *httputil.ProxyRequest) {
	if pr.In.Method != http.MethodPut || !strings.HasPrefix(pr.In.URL.Path, "/checkout-sessions/") || pr.In.Body == nil {
		return
	}
	raw, err := io.ReadAll(pr.In.Body)
	_ = pr.In.Body.Close()
	if err != nil {
		return
	}
	restore := func(b []byte) {
		pr.Out.Body = io.NopCloser(bytes.NewReader(b))
		pr.Out.ContentLength = int64(len(b))
		pr.Out.Header.Set("Content-Length", strconv.Itoa(len(b)))
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		restore(raw)
		return
	}
	ful, ok := doc["fulfillment"].(map[string]any)
	if !ok {
		restore(raw)
		return
	}
	rawMethods, hasMethods := ful["methods"].([]any)
	if !hasMethods || len(rawMethods) == 0 {
		restore(raw)
		return
	}
	methodType, isStr := rawMethods[0].(string)
	if !isStr || methodType == "" {
		restore(raw)
		return
	}
	var lineItemIDs []string
	if items, ok := doc["line_items"].([]any); ok {
		for _, item := range items {
			if m, ok := item.(map[string]any); ok {
				if id, ok := m["id"].(string); ok && id != "" {
					lineItemIDs = append(lineItemIDs, id)
				}
			}
		}
	}
	dest := map[string]any{
		"id":              "dest_1",
		"address_country": "US",
	}
	if d, ok := ful["destination"].(map[string]any); ok {
		if v, ok := d["street_address"].(string); ok && v != "" {
			dest["street_address"] = v
		}
		if v, ok := d["locality"].(string); ok && v != "" {
			dest["address_locality"] = v
		}
		if v, ok := d["region"].(string); ok && v != "" {
			dest["address_region"] = v
		}
		if v, ok := d["postal_code"].(string); ok && v != "" {
			dest["postal_code"] = v
		}
		if v, ok := d["country"].(string); ok && v != "" {
			dest["address_country"] = v
		}
	}
	selectedOpt := "std-ship"
	if v, ok := ful["selected_option_id"].(string); ok && v != "" {
		selectedOpt = v
	}
	doc["fulfillment"] = map[string]any{
		"methods": []map[string]any{
			{
				"id":                      "method_1",
				"line_item_ids":           lineItemIDs,
				"type":                    methodType,
				"destinations":            []map[string]any{dest},
				"selected_destination_id": "dest_1",
				"groups": []map[string]any{
					{
						"id":                 "group_1",
						"line_item_ids":      lineItemIDs,
						"selected_option_id": selectedOpt,
					},
				},
			},
		},
	}
	out, err := json.Marshal(doc)
	if err != nil {
		restore(raw)
		return
	}
	restore(out)
	pr.Out.Header.Del("Content-Digest")
}

// normalizeFlowerShopDiscovery bridges the upstream Flower Shop 2026-04-08
// discovery document and 2xx JSON responses (signing_keys, payment_handlers,
// http:// endpoint on TLS proxy, and fulfillment.methods objects) into the
// canonical 2026-08-25 schema without relaxing production discovery invariants.
func normalizeFlowerShopDiscovery(resp *http.Response) error {
	if resp.Request == nil {
		return nil
	}
	isDiscovery := resp.Request.URL.Path == "/.well-known/ucp" && resp.StatusCode == http.StatusOK
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	isJSON2xx := resp.StatusCode >= 200 && resp.StatusCode < 300 && strings.Contains(ct, "application/json")
	if !isDiscovery && !isJSON2xx {
		return nil
	}
	raw, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return err
	}
	if !isDiscovery {
		normalized, normErr := (legacy.Codec20260408{}).NormalizeRequestJSON("", raw)
		if normErr != nil {
			resp.Body = io.NopCloser(bytes.NewReader(raw))
			return nil
		}
		var doc map[string]any
		if err := json.Unmarshal(normalized, &doc); err == nil {
			if ucpMap, ok := doc["ucp"].(map[string]any); ok {
				ucpMap["version"] = schema.SpecVersion
				normalizeCapabilityVersions(ucpMap)
				if out, mErr := json.Marshal(doc); mErr == nil {
					normalized = out
				}
			}
		}
		if bytes.Equal(bytes.TrimSpace(normalized), bytes.TrimSpace(raw)) {
			resp.Body = io.NopCloser(bytes.NewReader(raw))
			return nil
		}
		replaceResponseBody(resp, normalized)
		return nil
	}
	normalized, err := (legacy.Codec20260408{}).NormalizeRequestJSON("profile", raw)
	if err != nil {
		resp.Body = io.NopCloser(bytes.NewReader(raw))
		return nil
	}
	var doc map[string]any
	if err := json.Unmarshal(normalized, &doc); err != nil {
		resp.Body = io.NopCloser(bytes.NewReader(raw))
		return nil
	}
	if ucpMap, ok := doc["ucp"].(map[string]any); ok {
		ucpMap["version"] = schema.SpecVersion
		if svcMap, ok := ucpMap["services"].(map[string]any); ok {
			for _, rawList := range svcMap {
				if list, ok := rawList.([]any); ok {
					for _, entry := range list {
						if m, ok := entry.(map[string]any); ok {
							m["version"] = schema.SpecVersion
							if ep, ok := m["endpoint"].(string); ok && strings.HasPrefix(ep, "http://") {
								m["endpoint"] = "https://" + strings.TrimPrefix(ep, "http://")
							}
						}
					}
				}
			}
		}
		normalizeCapabilityVersions(ucpMap)
		if phMap, ok := ucpMap["payment_handlers"].(map[string]any); ok {
			if mockList, ok := phMap["dev.mock.payment_handler"].([]any); ok {
				for _, entry := range mockList {
					if m, ok := entry.(map[string]any); ok {
						m["spec"] = "https://mock.dev/ucp/payment-handler/spec"
					}
				}
			}
		}
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	replaceResponseBody(resp, out)
	return nil
}

func normalizeCapabilityVersions(ucpMap map[string]any) {
	capMap, ok := ucpMap["capabilities"].(map[string]any)
	if !ok {
		return
	}
	for _, rawList := range capMap {
		if list, ok := rawList.([]any); ok {
			for _, entry := range list {
				if m, ok := entry.(map[string]any); ok {
					m["version"] = schema.SpecVersion
				}
			}
		}
	}
}

func replaceResponseBody(resp *http.Response, body []byte) {
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	resp.Header.Del("Content-Digest")
	resp.Header.Del("ETag")
}

// checkGoToFlowerShop exercises discovery.Fetcher, rest.Client, and
// proxy.NewRESTProxyHandler end-to-end against the real upstream
// Universal-Commerce-Protocol/samples Flower Shop FastAPI server.
func checkGoToFlowerShop(ctx context.Context, flowerBase string, logf func(string, ...any)) error {
	flowerURL, err := url.Parse(flowerBase)
	if err != nil {
		return fmt.Errorf("parse flower base URL %q: %w", flowerBase, err)
	}
	flowerRP := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(flowerURL)
			pr.Out.Host = pr.In.Host
			pr.Out.Header.Set("X-Forwarded-Proto", "https")
			pr.Out.Header.Set("X-Forwarded-Host", pr.In.Host)
			rewriteFlowerShopRequest(pr)
		},
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // local ephemeral container TLS
		},
		ModifyResponse: normalizeFlowerShopDiscovery,
	}
	flowerProxySrv := httptest.NewTLSServer(flowerRP)
	defer flowerProxySrv.Close()

	baseTLSClient := flowerProxySrv.Client()
	flowerHTTPClient := &http.Client{
		Transport: &requestIDRoundTripper{base: baseTLSClient.Transport},
		Timeout:   30 * time.Second,
	}

	fetcher := discovery.NewFetcher(
		discovery.WithHTTPClient(flowerHTTPClient),
		discovery.WithAllowInsecureLoopback(true),
	)
	prof, err := fetcher.FetchProfile(ctx, flowerProxySrv.URL)
	if err != nil {
		return fmt.Errorf("FetchProfile(Flower Shop): %w", err)
	}
	bindings, err := transport.DiscoverServiceBindingsWithOptions(
		prof,
		transport.DefaultShoppingService,
		discovery.URLValidationOptions{AllowInsecureLoopback: true},
	)
	if err != nil {
		return fmt.Errorf("DiscoverServiceBindings(Flower Shop): %w", err)
	}
	restBinding, ok := bindings[transport.TransportREST]
	if !ok || restBinding.Endpoint == "" {
		return errors.New("Flower Shop profile missing dev.ucp.shopping REST endpoint")
	}

	agentKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	agentResolver, err := makeInMemoryAgentResolver("flower-go-k1", &agentKey.PublicKey)
	if err != nil {
		return err
	}
	agentProfileURL := "https://agent.example/profile.json"

	runFlowerFlow := func(label string, client *rest.Client) error {
		// 1. Create Cart with bouquet_roses
		createCartReq := &schema.CreateCartRequest{
			Currency: "USD",
			LineItems: []schema.LineItemInput{
				{Item: schema.ItemRefInput{ID: "bouquet_roses"}, Quantity: 1},
			},
			Buyer: &schema.Buyer{
				FirstName: "John",
				LastName:  "Doe",
				Email:     "john.doe@example.com",
			},
		}
		cart, err := client.CreateCart(ctx, createCartReq)
		if err != nil {
			return fmt.Errorf("%s CreateCart: %w", label, err)
		}
		if cart.ID == "" || len(cart.LineItems) == 0 {
			return fmt.Errorf("%s CreateCart returned empty cart: %+v", label, cart)
		}

		// 2. Update Cart: add pot_ceramic + apply 10OFF discount
		li1 := schema.LineItemInput{Item: schema.ItemRefInput{ID: "bouquet_roses"}, Quantity: 1}
		if err := schema.EncodeExtension(&li1.Extensions, "id", cart.LineItems[0].ID); err != nil {
			return err
		}
		updCartReq := &schema.UpdateCartRequest{
			LineItems: []schema.LineItemInput{
				li1,
				{Item: schema.ItemRefInput{ID: "pot_ceramic"}, Quantity: 1},
			},
			Discounts: &schema.DiscountsExtension{Codes: []string{"10OFF"}},
		}
		if err := schema.EncodeExtension(&updCartReq.Extensions, "id", cart.ID); err != nil {
			return err
		}
		updCart, err := client.UpdateCart(ctx, cart.ID, updCartReq)
		if err != nil {
			return fmt.Errorf("%s UpdateCart: %w", label, err)
		}
		if len(updCart.LineItems) < 2 {
			return fmt.Errorf("%s UpdateCart expected >=2 line items, got %d", label, len(updCart.LineItems))
		}

		// 3. Create Checkout from Cart
		chk, err := client.CreateCheckout(ctx, &schema.CreateCheckoutRequest{
			CartID: cart.ID,
		})
		if err != nil {
			return fmt.Errorf("%s CreateCheckout(from cart): %w", label, err)
		}
		if chk.ID == "" || len(chk.LineItems) == 0 {
			return fmt.Errorf("%s CreateCheckout returned invalid checkout: %+v", label, chk)
		}

		// 4. Update Checkout (buyer + line items + fulfillment selection)
		liInputs := make([]schema.LineItemInput, 0, len(chk.LineItems))
		for _, li := range chk.LineItems {
			in := schema.LineItemInput{
				Item:     schema.ItemRefInput{ID: li.Item.ID},
				Quantity: li.Quantity,
			}
			if li.ID != "" {
				if err := schema.EncodeExtension(&in.Extensions, "id", li.ID); err != nil {
					return err
				}
			}
			liInputs = append(liInputs, in)
		}
		updChkReq := &schema.UpdateCheckoutRequest{
			LineItems: liInputs,
			Buyer: &schema.Buyer{
				FirstName: "John",
				LastName:  "Doe",
				Email:     "john.doe@example.com",
			},
			Fulfillment: &schema.Fulfillment{
				Methods:          []string{"shipping"},
				SelectedOptionID: "std-ship",
				Destination: &schema.PostalAddress{
					StreetAddress: "123 Main St",
					Locality:      "Springfield",
					Region:        "IL",
					PostalCode:    "62704",
					Country:       "US",
				},
			},
		}
		if err := schema.EncodeExtension(&updChkReq.Extensions, "id", chk.ID); err != nil {
			return err
		}
		if chk.Currency != "" {
			if err := schema.EncodeExtension(&updChkReq.Extensions, "currency", chk.Currency); err != nil {
				return err
			}
		}
		if _, err := client.UpdateCheckout(ctx, chk.ID, updChkReq); err != nil {
			return fmt.Errorf("%s UpdateCheckout: %w", label, err)
		}

		// 5. Complete Checkout with Flower Shop mock_payment_handler instrument
		inst := schema.PaymentInstrument{
			ID:         "instr_go_conf_card",
			HandlerID:  "mock_payment_handler",
			Type:       "card",
			Credential: json.RawMessage(`{"type":"token","token":"success_token"}`),
		}
		if err := schema.EncodeExtension(&inst.Extensions, "display", map[string]any{
			"brand":       "Visa",
			"last_digits": "4242",
		}); err != nil {
			return err
		}
		if err := schema.EncodeExtension(&inst.Extensions, "billing_address", map[string]any{
			"street_address":   "123 Main St",
			"address_locality": "Springfield",
			"address_region":   "IL",
			"address_country":  "US",
			"postal_code":      "62704",
		}); err != nil {
			return err
		}
		completeReq := &schema.CompleteCheckoutRequest{
			Payment: &schema.PaymentBlock{
				Instruments: []schema.PaymentInstrument{inst},
			},
			Signals: map[string]json.RawMessage{
				"com.example.client": json.RawMessage(`"ucp-ap2-go-conformance"`),
			},
		}
		completed, err := client.CompleteCheckout(ctx, chk.ID, completeReq)
		if err != nil {
			return fmt.Errorf("%s CompleteCheckout: %w", label, err)
		}
		orderID := completed.OrderID
		if orderID == "" && completed.Order != nil {
			orderID = completed.Order.ID
		}
		if orderID == "" {
			return fmt.Errorf("%s CompleteCheckout missing order id (status=%q)", label, completed.Status)
		}

		// 6. Get Order
		ord, err := client.GetOrder(ctx, orderID)
		if err != nil {
			return fmt.Errorf("%s GetOrder(%s): %w", label, orderID, err)
		}
		if ord.ID != orderID {
			return fmt.Errorf("%s GetOrder returned id=%q, want %q", label, ord.ID, orderID)
		}
		if logf != nil {
			logf("PASS [%s]: Flower Shop end-to-end cart (%s) -> checkout (%s) -> order (%s)", label, cart.ID, chk.ID, ord.ID)
		}
		return nil
	}

	// Direct Go rest.Client -> Flower Shop
	directClient, err := rest.NewClient(
		restBinding.Endpoint,
		rest.WithHTTPClient(flowerHTTPClient),
		rest.WithAllowInsecureLoopback(true),
		rest.WithAgentProfileURL(agentProfileURL),
	)
	if err != nil {
		return fmt.Errorf("direct rest.NewClient(Flower Shop): %w", err)
	}
	if err := runFlowerFlow("Direct Go -> Flower Shop", directClient); err != nil {
		return err
	}

	// Proxied Go rest.Client -> Go proxy.NewRESTProxyHandler (verifying RFC 9421) -> Flower Shop
	restProxy, err := proxy.NewRESTProxyHandler(
		restBinding.Endpoint,
		proxy.WithHTTPClient(flowerHTTPClient),
		proxy.WithAllowInsecureLoopback(true),
		proxy.WithRequireSignatures(true),
		proxy.WithWrapperOptions(
			transport.WithMerchantProfile(prof),
			transport.WithAgentProfileResolver(agentResolver),
			transport.WithAllowInsecureLoopback(true),
			transport.WithWireValidationMode(transport.WireValidationDisabled),
		),
	)
	if err != nil {
		return fmt.Errorf("NewRESTProxyHandler(Flower Shop): %w", err)
	}
	proxyTS := httptest.NewTLSServer(restProxy)
	defer proxyTS.Close()

	proxiedClient, err := rest.NewClient(
		proxyTS.URL,
		rest.WithHTTPClient(&http.Client{
			Transport: &requestIDRoundTripper{base: proxyTS.Client().Transport},
			Timeout:   30 * time.Second,
		}),
		rest.WithAllowInsecureLoopback(true),
		rest.WithAgentProfileURL(agentProfileURL),
		rest.WithSigningKey("flower-go-k1", agentKey),
	)
	if err != nil {
		return fmt.Errorf("proxied rest.NewClient(Flower Shop): %w", err)
	}
	return runFlowerFlow("Proxied Go -> Flower Shop", proxiedClient)
}

func checkGoToSignedVerifier(ctx context.Context, proxyBaseURL string, tlsClient *http.Client, certsDir string) error {
	fetcher := discovery.NewFetcher(
		discovery.WithHTTPClient(tlsClient),
		discovery.WithAllowInsecureLoopback(true),
	)
	if err := ucpcheck.RunLiveSmoke(ctx, proxyBaseURL, discovery.WithHTTPClient(tlsClient), discovery.WithAllowInsecureLoopback(true)); err != nil {
		return fmt.Errorf("RunLiveSmoke: %w", err)
	}
	prof, err := fetcher.FetchProfile(ctx, proxyBaseURL)
	if err != nil {
		return fmt.Errorf("FetchProfile: %w", err)
	}
	bindings, err := transport.DiscoverServiceBindingsWithOptions(
		prof,
		transport.DefaultShoppingService,
		discovery.URLValidationOptions{AllowInsecureLoopback: true},
	)
	if err != nil {
		return fmt.Errorf("DiscoverServiceBindings: %w", err)
	}

	agentKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	agentJWK, err := signing.ECDSAPublicKeyToJWK("conf-k1", &agentKey.PublicKey)
	if err != nil {
		return err
	}
	agentJWBytes, err := json.Marshal(agentJWK)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(certsDir, "go-agent-pub.jwk"), agentJWBytes, 0o644); err != nil { // #nosec G306
		return err
	}
	agentResolver, err := makeInMemoryAgentResolver("conf-k1", &agentKey.PublicKey)
	if err != nil {
		return err
	}
	agentProfURL := "https://127.0.0.1/agent-profile.json"

	if restB, ok := bindings[transport.TransportREST]; ok && restB.Endpoint != "" {
		directClient, err := rest.NewClient(
			restB.Endpoint,
			rest.WithHTTPClient(tlsClient),
			rest.WithAllowInsecureLoopback(true),
			rest.WithAgentProfileURL(agentProfURL),
			rest.WithSigningKey("conf-k1", agentKey),
		)
		if err != nil {
			return fmt.Errorf("direct rest.NewClient: %w", err)
		}
		if resp, err := directClient.SearchCatalogPage(ctx, &schema.CatalogSearchRequest{Limit: 1}); err != nil || len(resp.Items) == 0 {
			return fmt.Errorf("direct SearchCatalogPage: resp=%+v err=%w", resp, err)
		}

		rp, err := proxy.NewRESTProxyHandler(
			restB.Endpoint,
			proxy.WithHTTPClient(tlsClient),
			proxy.WithAllowInsecureLoopback(true),
			proxy.WithRequireSignatures(true),
			proxy.WithWrapperOptions(
				transport.WithMerchantProfile(prof),
				transport.WithAgentProfileResolver(agentResolver),
				transport.WithAllowInsecureLoopback(true),
			),
		)
		if err != nil {
			return fmt.Errorf("NewRESTProxyHandler: %w", err)
		}
		ps := httptest.NewTLSServer(rp)
		defer ps.Close()
		c, err := rest.NewClient(
			ps.URL,
			rest.WithHTTPClient(ps.Client()),
			rest.WithAllowInsecureLoopback(true),
			rest.WithAgentProfileURL(agentProfURL),
			rest.WithSigningKey("conf-k1", agentKey),
		)
		if err != nil {
			return fmt.Errorf("proxied rest.NewClient: %w", err)
		}
		if resp, err := c.SearchCatalogPage(ctx, &schema.CatalogSearchRequest{Limit: 1}); err != nil || len(resp.Items) == 0 {
			return fmt.Errorf("proxied SearchCatalogPage: resp=%+v err=%w", resp, err)
		}
	}

	if mcpB, ok := bindings[transport.TransportMCP]; ok && mcpB.Endpoint != "" {
		mp, err := proxy.NewMCPProxyHandler(
			mcpB.Endpoint,
			proxy.WithHTTPClient(tlsClient),
			proxy.WithAllowInsecureLoopback(true),
			proxy.WithRequireSignatures(true),
			proxy.WithWrapperOptions(
				transport.WithMerchantProfile(prof),
				transport.WithAgentProfileResolver(agentResolver),
				transport.WithAllowInsecureLoopback(true),
			),
		)
		if err != nil {
			return fmt.Errorf("NewMCPProxyHandler: %w", err)
		}
		ps := httptest.NewTLSServer(mp)
		defer ps.Close()
		mc, err := mcp.NewClient(
			ps.URL,
			mcp.WithHTTPClient(ps.Client()),
			mcp.WithAllowInsecureLoopback(true),
			mcp.WithAgentProfileURL(agentProfURL),
			mcp.WithSigningKey("conf-k1", agentKey),
		)
		if err != nil {
			return fmt.Errorf("mcp.NewClient: %w", err)
		}
		if tools, err := mc.ListTools(ctx); err != nil || len(tools) == 0 {
			return fmt.Errorf("proxied mcp.ListTools: tools=%d err=%w", len(tools), err)
		}
	}
	return nil
}

type conformanceAgentProfileRoundTripper struct {
	base http.RoundTripper
}

func (rt *conformanceAgentProfileRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	base := rt.base
	if base == nil {
		base = http.DefaultTransport
	}
	resp, err := base.RoundTrip(r)
	if err != nil || resp == nil || resp.StatusCode != http.StatusOK {
		return resp, err
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if !strings.Contains(ct, "application/json") || resp.Body == nil {
		return resp, nil
	}
	raw, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if readErr != nil {
		return nil, readErr
	}
	normalized, normErr := (legacy.Codec20260408{}).NormalizeRequestJSON("profile", raw)
	if normErr != nil {
		resp.Body = io.NopCloser(bytes.NewReader(raw))
		return resp, nil
	}
	resp.Body = io.NopCloser(bytes.NewReader(normalized))
	resp.ContentLength = int64(len(normalized))
	resp.Header.Set("Content-Length", strconv.Itoa(len(normalized)))
	return resp, nil
}

type goConformanceTargets struct {
	directSrv  *httptest.Server
	proxySrv   *httptest.Server
	directBase string
	proxyBase  string
	directPort int
	proxyPort  int
	leafCert   *x509.Certificate
}

func (g *goConformanceTargets) Close() {
	if g.proxySrv != nil {
		g.proxySrv.Close()
	}
	if g.directSrv != nil {
		g.directSrv.Close()
	}
}

// startGoConformanceTargets starts two TLS listeners on 0.0.0.0:
//  1. Direct Go ucpcheck.Server (WithRequireSignatures(false) + opt-in simulation secret)
//  2. Proxied Go Gateway (proxy.NewRESTProxyHandler + proxy.NewMCPProxyHandler fronting #1)
func startGoConformanceTargets(simSecret string) (*goConformanceTargets, error) {
	tlsCert, leafCert, err := generateSelfSignedCert()
	if err != nil {
		return nil, err
	}

	directLn, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		return nil, err
	}
	_, directPortStr, _ := net.SplitHostPort(directLn.Addr().String())
	directPort, _ := strconv.Atoi(directPortStr)
	directContainerBase := "https://" + net.JoinHostPort(testcontainers.HostInternal, directPortStr)
	directHostBase := "https://" + net.JoinHostPort("127.0.0.1", directPortStr)

	proxyLn, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		_ = directLn.Close()
		return nil, err
	}
	_, proxyPortStr, _ := net.SplitHostPort(proxyLn.Addr().String())
	proxyPort, _ := strconv.Atoi(proxyPortStr)
	proxyContainerBase := "https://" + net.JoinHostPort(testcontainers.HostInternal, proxyPortStr)

	// Allow fetching agent profile served by the conformance container over loopback
	// and normalize upstream conformance's string-typed extends fields while preserving ucp.version.
	agentFetcher := discovery.NewFetcher(
		discovery.WithHTTPClient(&http.Client{
			Transport: &conformanceAgentProfileRoundTripper{base: http.DefaultTransport},
			Timeout:   10 * time.Second,
		}),
		discovery.WithAllowInsecureLoopback(true),
		discovery.WithNegativeCache(0, 0),
	)

	directMerchant, err := ucpcheck.NewServer(
		ucpcheck.WithBaseURL(directContainerBase),
		ucpcheck.WithAllowInsecureLoopback(true),
		ucpcheck.WithRequireSignatures(false),
		ucpcheck.WithAP2(true),
		ucpcheck.WithProfileFetcher(agentFetcher),
		ucpcheck.WithConformanceSimulationSecret(simSecret),
	)
	if err != nil {
		_ = directLn.Close()
		_ = proxyLn.Close()
		return nil, err
	}

	directTS := httptest.NewUnstartedServer(directMerchant)
	directTS.Listener = directLn
	directTS.TLS = &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS12,
	}
	directTS.StartTLS()

	certPool := x509.NewCertPool()
	certPool.AddCert(leafCert)
	backendTLSClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    certPool,
				MinVersion: tls.VersionTLS12,
			},
		},
	}

	proxyProfile := rewriteProfileBaseURL(directMerchant.Profile(), directContainerBase, proxyContainerBase)

	restProxy, err := proxy.NewRESTProxyHandler(
		directHostBase+"/ucp",
		proxy.WithBasePath("/ucp"),
		proxy.WithHTTPClient(backendTLSClient),
		proxy.WithAllowInsecureLoopback(true),
		proxy.WithRequireSignatures(false),
		proxy.WithWrapperOptions(
			transport.WithMerchantProfile(proxyProfile),
			transport.WithProfileFetcher(agentFetcher),
			transport.WithAllowInsecureLoopback(true),
			transport.WithAllowExplicitCardCredentials(true),
		),
	)
	if err != nil {
		directTS.Close()
		_ = proxyLn.Close()
		return nil, err
	}
	mcpProxy, err := proxy.NewMCPProxyHandler(
		directHostBase+"/mcp",
		proxy.WithHTTPClient(backendTLSClient),
		proxy.WithAllowInsecureLoopback(true),
		proxy.WithRequireSignatures(false),
		proxy.WithWrapperOptions(
			transport.WithMerchantProfile(proxyProfile),
			transport.WithProfileFetcher(agentFetcher),
			transport.WithAllowInsecureLoopback(true),
			transport.WithAllowExplicitCardCredentials(true),
		),
	)
	if err != nil {
		directTS.Close()
		_ = proxyLn.Close()
		return nil, err
	}

	simBackendURL, _ := url.Parse(directHostBase)
	simForwarder := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(simBackendURL)
		},
		Transport: backendTLSClient.Transport,
	}

	proxyDiscoveryHandler, err := transport.NewDiscoveryHandler(discovery.HandlerConfig{
		Profile:               proxyProfile,
		CacheMaxAge:           time.Hour,
		AllowInsecureLoopback: true,
	})
	if err != nil {
		directTS.Close()
		_ = proxyLn.Close()
		return nil, err
	}

	proxyMux := http.NewServeMux()
	proxyMux.Handle(discovery.WellKnownPath, proxyDiscoveryHandler)
	proxyMux.Handle("/ucp/", restProxy)
	proxyMux.Handle("/mcp", mcpProxy)
	proxyMux.Handle("/testing/", simForwarder)

	proxyTS := httptest.NewUnstartedServer(proxyMux)
	proxyTS.Listener = proxyLn
	proxyTS.TLS = &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS12,
	}
	proxyTS.StartTLS()

	return &goConformanceTargets{
		directSrv:  directTS,
		proxySrv:   proxyTS,
		directBase: directContainerBase,
		proxyBase:  proxyContainerBase,
		directPort: directPort,
		proxyPort:  proxyPort,
		leafCert:   leafCert,
	}, nil
}

func rewriteProfileBaseURL(prof *discovery.Profile, oldBase, newBase string) *discovery.Profile {
	raw, err := json.Marshal(prof)
	if err != nil {
		return prof
	}
	replaced := strings.ReplaceAll(string(raw), oldBase, newBase)
	var out discovery.Profile
	if err := json.Unmarshal([]byte(replaced), &out); err != nil {
		return prof
	}
	return &out
}

func startGoSignedServerAndProxy(pyKeyID string, pyPub *ecdsa.PublicKey) (*httptest.Server, string, int, *x509.Certificate, error) {
	tlsCert, leafCert, err := generateSelfSignedCert()
	if err != nil {
		return nil, "", 0, nil, err
	}
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		return nil, "", 0, nil, err
	}
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	containerBaseURL := "https://" + net.JoinHostPort(testcontainers.HostInternal, portStr)
	hostBaseURL := "https://" + net.JoinHostPort("127.0.0.1", portStr)

	agentResolver, err := makeInMemoryAgentResolver(pyKeyID, pyPub)
	if err != nil {
		_ = ln.Close()
		return nil, "", 0, nil, err
	}

	// Direct server enforces RFC 9421 signatures; backend for proxy has RequireSignatures=false
	// because the proxy verifies inbound signatures before stripping and forwarding upstream.
	directSrv, err := ucpcheck.NewServer(
		ucpcheck.WithBaseURL(containerBaseURL),
		ucpcheck.WithAllowInsecureLoopback(true),
		ucpcheck.WithRequireSignatures(true),
		ucpcheck.WithAgentProfileResolver(agentResolver),
	)
	if err != nil {
		_ = ln.Close()
		return nil, "", 0, nil, err
	}
	proxyBackendSrv, err := ucpcheck.NewServer(
		ucpcheck.WithBaseURL(containerBaseURL),
		ucpcheck.WithAllowInsecureLoopback(true),
		ucpcheck.WithRequireSignatures(false),
		ucpcheck.WithAgentProfileResolver(agentResolver),
	)
	if err != nil {
		_ = ln.Close()
		return nil, "", 0, nil, err
	}

	ts := httptest.NewUnstartedServer(nil)
	ts.Listener = ln
	ts.TLS = &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS12,
	}
	ts.StartTLS()

	certPool := x509.NewCertPool()
	certPool.AddCert(leafCert)
	tlsClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    certPool,
				MinVersion: tls.VersionTLS12,
			},
		},
	}

	restProxy, err := proxy.NewRESTProxyHandler(
		hostBaseURL+"/backend/ucp",
		proxy.WithBasePath("/proxy/ucp"),
		proxy.WithHTTPClient(tlsClient),
		proxy.WithAllowInsecureLoopback(true),
		proxy.WithRequireSignatures(true),
		proxy.WithWrapperOptions(
			transport.WithMerchantProfile(directSrv.Profile()),
			transport.WithAgentProfileResolver(agentResolver),
			transport.WithAllowInsecureLoopback(true),
		),
	)
	if err != nil {
		ts.Close()
		return nil, "", 0, nil, err
	}
	mcpProxy, err := proxy.NewMCPProxyHandler(
		hostBaseURL+"/backend/mcp",
		proxy.WithBasePath("/proxy/mcp"),
		proxy.WithHTTPClient(tlsClient),
		proxy.WithAllowInsecureLoopback(true),
		proxy.WithRequireSignatures(true),
		proxy.WithWrapperOptions(
			transport.WithMerchantProfile(directSrv.Profile()),
			transport.WithAgentProfileResolver(agentResolver),
			transport.WithAllowInsecureLoopback(true),
		),
	)
	if err != nil {
		ts.Close()
		return nil, "", 0, nil, err
	}

	mux := http.NewServeMux()
	mux.Handle("/proxy/ucp/", restProxy)
	mux.Handle("/proxy/mcp", mcpProxy)
	mux.Handle("/backend/", http.StripPrefix("/backend", proxyBackendSrv))
	mux.Handle("/", directSrv)
	ts.Config.Handler = mux

	return ts, containerBaseURL, port, leafCert, nil
}
