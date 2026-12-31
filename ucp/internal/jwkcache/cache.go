// Package jwkcache provides a bounded, concurrency-safe LRU cache for parsed
// JWK public keys keyed by raw JWK key material (kty, crv, x, y).
package jwkcache

import (
	"container/list"
	"crypto"
	"sync"
)

// DefaultMaxEntries is the default strict upper bound on cached parsed keys.
const DefaultMaxEntries = 512

// Key uniquely identifies a JWK's cryptographic public key material independent
// of metadata fields such as kid, use, or alg.
type Key struct {
	Kty string
	Crv string
	X   string
	Y   string
}

type entry struct {
	key Key
	pub crypto.PublicKey
}

// Cache is a bounded, concurrency-safe LRU cache mapping raw JWK key material
// to validated crypto.PublicKey values (*ecdsa.PublicKey or ed25519.PublicKey).
type Cache struct {
	mu         sync.RWMutex
	maxEntries int
	items      map[Key]*list.Element
	lru        *list.List
}

var defaultCache = New(DefaultMaxEntries)

// Default returns the process-wide bounded JWK parse cache.
func Default() *Cache {
	return defaultCache
}

// New constructs a bounded LRU JWK parse cache holding at most maxEntries keys.
// If maxEntries <= 0, [DefaultMaxEntries] is used.
func New(maxEntries int) *Cache {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxEntries
	}
	return &Cache{
		maxEntries: maxEntries,
		items:      make(map[Key]*list.Element, maxEntries),
		lru:        list.New(),
	}
}

// Get returns the cached validated public key for k, if present.
func (c *Cache) Get(k Key) (crypto.PublicKey, bool) {
	if c == nil {
		return nil, false
	}
	c.mu.RLock()
	elem, ok := c.items[k]
	if !ok {
		c.mu.RUnlock()
		return nil, false
	}
	ent, ok := elem.Value.(*entry)
	if !ok {
		c.mu.RUnlock()
		return nil, false
	}
	pub := ent.pub
	isFront := elem == c.lru.Front()
	c.mu.RUnlock()

	if !isFront {
		c.mu.Lock()
		if cur, ok := c.items[k]; ok {
			c.lru.MoveToFront(cur)
		}
		c.mu.Unlock()
	}
	return pub, true
}

// Put stores a validated public key for k, evicting the least-recently-used
// entry when the cache is at capacity. Nil keys are ignored.
func (c *Cache) Put(k Key, pub crypto.PublicKey) {
	if c == nil || pub == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	if elem, ok := c.items[k]; ok {
		if ent, ok := elem.Value.(*entry); ok {
			ent.pub = pub
			c.lru.MoveToFront(elem)
			return
		}
	}

	if c.lru.Len() >= c.maxEntries {
		back := c.lru.Back()
		if back != nil {
			if evicted, ok := back.Value.(*entry); ok {
				delete(c.items, evicted.key)
			}
			c.lru.Remove(back)
		}
	}

	elem := c.lru.PushFront(&entry{key: k, pub: pub})
	c.items[k] = elem
}

// Len returns the current number of cached keys.
func (c *Cache) Len() int {
	if c == nil {
		return 0
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.lru.Len()
}
