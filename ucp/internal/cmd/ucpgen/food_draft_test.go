package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateDraftSchemasCollisionAndTamperRejection(t *testing.T) {
	setupWorkspace := func(t *testing.T, draftSchema []byte, tamperHash bool) (specDir, specRoot, draftDir string) {
		t.Helper()
		tmpRoot := t.TempDir()
		specDir = filepath.Join(tmpRoot, "2026-08-25")
		draftDir = filepath.Join(tmpRoot, "draft")
		if err := os.MkdirAll(filepath.Join(specDir, "schemas"), 0o750); err != nil {
			t.Fatalf("MkdirAll stable: %v", err)
		}
		if err := os.MkdirAll(filepath.Join(draftDir, "schemas"), 0o750); err != nil {
			t.Fatalf("MkdirAll draft: %v", err)
		}

		stableSchema := []byte(`{
			"$schema": "https://json-schema.org/draft/2020-12/schema",
			"$ref": "#/$defs/Checkout",
			"$defs": {
				"Checkout": {
					"type": "object",
					"required": ["id"],
					"properties": { "id": { "type": "string" } }
				}
			}
		}`)
		sSum := sha256.Sum256(stableSchema)
		if err := os.WriteFile(filepath.Join(specDir, "schemas", "checkout.schema.json"), stableSchema, 0o600); err != nil {
			t.Fatalf("WriteFile stable: %v", err)
		}
		stableLock := fmt.Sprintf(`{"spec":"UCP","version":"2026-08-25","files":{"schemas/checkout.schema.json":{"sha256":%q}}}`, hex.EncodeToString(sSum[:]))
		if err := os.WriteFile(filepath.Join(specDir, "lock.json"), []byte(stableLock), 0o600); err != nil {
			t.Fatalf("WriteFile stable lock: %v", err)
		}

		dSum := sha256.Sum256(draftSchema)
		hashStr := hex.EncodeToString(dSum[:])
		if tamperHash {
			hashStr = strings.Repeat("0", 64)
		}
		if err := os.WriteFile(filepath.Join(draftDir, "schemas", "food.tip.schema.json"), draftSchema, 0o600); err != nil {
			t.Fatalf("WriteFile draft: %v", err)
		}
		draftLock := fmt.Sprintf(`{"spec":"UCP","version":"draft","files":{"schemas/food.tip.schema.json":{"sha256":%q}}}`, hashStr)
		if err := os.WriteFile(filepath.Join(draftDir, "lock.json"), []byte(draftLock), 0o600); err != nil {
			t.Fatalf("WriteFile draft lock: %v", err)
		}
		return specDir, tmpRoot, draftDir
	}

	t.Run("valid draft emits food_gen.go without adding draft to version_gen.go", func(t *testing.T) {
		validDraft := []byte(`{
			"$schema": "https://json-schema.org/draft/2020-12/schema",
			"$ref": "#/$defs/FoodTipExtension",
			"$defs": {
				"FoodTipExtension": {
					"type": "object",
					"properties": {
						"amount": { "type": "integer", "minimum": 0 }
					}
				}
			}
		}`)
		specDir, specRoot, _ := setupWorkspace(t, validDraft, false)
		outDir := t.TempDir()
		if err := GenerateWithSpecRoot(specDir, specRoot, outDir); err != nil {
			t.Fatalf("GenerateWithSpecRoot: %v", err)
		}
		verBytes, err := os.ReadFile(filepath.Join(outDir, "version_gen.go"))
		if err != nil {
			t.Fatalf("ReadFile(version_gen.go): %v", err)
		}
		if strings.Contains(string(verBytes), `"draft"`) {
			t.Fatalf("version_gen.go must not list draft in SupportedSpecVersions:\n%s", verBytes)
		}
		foodBytes, err := os.ReadFile(filepath.Join(outDir, "food_gen.go"))
		if err != nil {
			t.Fatalf("ReadFile(food_gen.go): %v", err)
		}
		if !strings.Contains(string(foodBytes), "//go:build ucpdraft\n") {
			t.Fatalf("food_gen.go missing //go:build ucpdraft header:\n%s", foodBytes)
		}
		if !strings.Contains(string(foodBytes), "EXPERIMENTAL") || !strings.Contains(string(foodBytes), "draft-verticals-2026-11") {
			t.Fatalf("food_gen.go missing EXPERIMENTAL draft-verticals-2026-11 GoDoc notice:\n%s", foodBytes)
		}
		if !strings.Contains(string(foodBytes), "type FoodTipExtension struct") {
			t.Fatalf("food_gen.go missing FoodTipExtension:\n%s", foodBytes)
		}
	})

	t.Run("conflicting draft type name colliding with stable type is rejected", func(t *testing.T) {
		collidingDraft := []byte(`{
			"$schema": "https://json-schema.org/draft/2020-12/schema",
			"$ref": "#/$defs/Checkout",
			"$defs": {
				"Checkout": {
					"type": "object",
					"properties": {
						"id": { "type": "string" },
						"food_only": { "type": "boolean" }
					}
				}
			}
		}`)
		specDir, specRoot, _ := setupWorkspace(t, collidingDraft, false)
		err := GenerateWithSpecRoot(specDir, specRoot, t.TempDir())
		if err == nil {
			t.Fatal("expected collision error when draft redefines stable Checkout")
		}
		if !strings.Contains(err.Error(), "collides with stable") {
			t.Fatalf("unexpected collision error: %v", err)
		}
	})

	t.Run("tampered draft lockfile sha256 is rejected", func(t *testing.T) {
		validDraft := []byte(`{
			"$schema": "https://json-schema.org/draft/2020-12/schema",
			"$ref": "#/$defs/FoodTipExtension",
			"$defs": {
				"FoodTipExtension": { "type": "object", "properties": { "amount": { "type": "integer" } } }
			}
		}`)
		specDir, specRoot, _ := setupWorkspace(t, validDraft, true)
		err := GenerateWithSpecRoot(specDir, specRoot, t.TempDir())
		if err == nil {
			t.Fatal("expected sha256 mismatch error for tampered draft lock.json")
		}
		if !strings.Contains(err.Error(), "sha256 mismatch") {
			t.Fatalf("unexpected tamper error: %v", err)
		}
	})
}

func TestBundledDraftSchemasExcludeVendorExtensions(t *testing.T) {
	schemasDir := filepath.Join("..", "..", "..", "spec", "draft", "schemas")
	entries, err := os.ReadDir(schemasDir)
	if err != nil {
		t.Fatalf("ReadDir(draft/schemas): %v", err)
	}
	if len(entries) < 4 {
		t.Fatalf("expected >= 4 draft schema files, got %d", len(entries))
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".schema.json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(schemasDir, e.Name()))
		if err != nil {
			t.Fatalf("ReadFile(%s): %v", e.Name(), err)
		}
		for _, forbidden := range []string{"x-go-type", "x-go-pointer", "x-ucp-extensible", "x-ucp-raw-json"} {
			if strings.Contains(string(raw), forbidden) {
				t.Errorf("draft/%s contains proprietary vendor extension %q", e.Name(), forbidden)
			}
		}
	}
}
