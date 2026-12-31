package jwkcache

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"sync"
	"testing"
)

func TestCacheLRUEvictionAndCapacity(t *testing.T) {
	c := New(2)
	if c.Len() != 0 {
		t.Fatalf("Len() = %d, want 0", c.Len())
	}

	k1 := Key{Kty: "EC", Crv: "P-256", X: "x1", Y: "y1"}
	k2 := Key{Kty: "EC", Crv: "P-256", X: "x2", Y: "y2"}
	k3 := Key{Kty: "OKP", Crv: "Ed25519", X: "x3"}

	p1, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// Nil values must never be inserted.
	c.Put(k1, nil)
	if c.Len() != 0 {
		t.Fatalf("Len() after nil Put = %d, want 0", c.Len())
	}

	c.Put(k1, &p1.PublicKey)
	c.Put(k2, &p2.PublicKey)
	if c.Len() != 2 {
		t.Fatalf("Len() = %d, want 2", c.Len())
	}

	// Access k1 so k2 becomes least-recently-used.
	got1, ok := c.Get(k1)
	if !ok || got1 != &p1.PublicKey {
		t.Fatalf("Get(k1) = (%v, %v), want (%v, true)", got1, ok, &p1.PublicKey)
	}

	// Insert k3; k2 should be evicted while k1 remains.
	c.Put(k3, edPub)
	if c.Len() != 2 {
		t.Fatalf("Len() after eviction = %d, want 2", c.Len())
	}
	if _, ok := c.Get(k2); ok {
		t.Fatal("expected k2 to be evicted")
	}
	if got, ok := c.Get(k1); !ok || got != &p1.PublicKey {
		t.Fatalf("Get(k1) after eviction = (%v, %v), want hit", got, ok)
	}
	if got, ok := c.Get(k3); !ok {
		t.Fatal("expected k3 hit")
	} else if gotEd, ok := got.(ed25519.PublicKey); !ok || !gotEd.Equal(edPub) {
		t.Fatalf("Get(k3) returned %T, want matching ed25519.PublicKey", got)
	}

	// Updating an existing key should not grow length.
	c.Put(k1, &p2.PublicKey)
	if c.Len() != 2 {
		t.Fatalf("Len() after update = %d, want 2", c.Len())
	}
	if got, ok := c.Get(k1); !ok || got != &p2.PublicKey {
		t.Fatalf("Get(k1) after update = (%v, %v), want updated key", got, ok)
	}
}

func TestCacheNilReceiverAndDefaultCap(t *testing.T) {
	var nilCache *Cache
	nilCache.Put(Key{Kty: "EC"}, &ecdsa.PublicKey{})
	if _, ok := nilCache.Get(Key{Kty: "EC"}); ok {
		t.Fatal("nil cache Get should miss")
	}
	if nilCache.Len() != 0 {
		t.Fatalf("nil cache Len() = %d, want 0", nilCache.Len())
	}

	c := New(0)
	if c.maxEntries != DefaultMaxEntries {
		t.Fatalf("New(0).maxEntries = %d, want %d", c.maxEntries, DefaultMaxEntries)
	}
	if Default() == nil {
		t.Fatal("Default() returned nil")
	}
}

func TestCacheConcurrentAccess(t *testing.T) {
	c := New(16)
	keys := make([]Key, 64)
	pubs := make([]*ecdsa.PublicKey, 64)
	for i := range keys {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = Key{Kty: "EC", Crv: "P-256", X: fmt.Sprintf("x-%d", i), Y: fmt.Sprintf("y-%d", i)}
		pubs[i] = &priv.PublicKey
	}

	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := range 200 {
				idx := (worker*17 + i) % len(keys)
				c.Put(keys[idx], pubs[idx])
				if got, ok := c.Get(keys[idx]); ok && got == nil {
					t.Errorf("Get(%v) returned nil key on hit", keys[idx])
				}
				_ = c.Len()
			}
		}(g)
	}
	wg.Wait()

	if c.Len() > 16 {
		t.Fatalf("Len() = %d, exceeds maxEntries 16", c.Len())
	}
}
