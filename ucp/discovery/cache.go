package discovery

import (
	"container/list"
	"errors"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultCacheMaxEntries is the default bounded LRU cache size.
	DefaultCacheMaxEntries = 256
	// DefaultCacheTTL is the default fallback TTL when Cache-Control omits max-age.
	DefaultCacheTTL = 5 * time.Minute
	// DefaultCacheMaxTTL is the default upper bound on cached profile TTLs.
	DefaultCacheMaxTTL = 24 * time.Hour

	maxDurationSeconds = math.MaxInt64 / int64(time.Second)
)

type cacheEntry struct {
	key       string
	profile   *Profile
	etag      string
	expiresAt time.Time
}

type profileCache struct {
	mu         sync.RWMutex
	maxEntries int
	defaultTTL time.Duration
	clock      func() time.Time
	items      map[string]*list.Element
	lru        *list.List
}

func newProfileCache(maxEntries int, defaultTTL time.Duration, clock func() time.Time) *profileCache {
	if maxEntries <= 0 {
		maxEntries = DefaultCacheMaxEntries
	}
	if defaultTTL <= 0 {
		defaultTTL = DefaultCacheTTL
	}
	if clock == nil {
		clock = time.Now
	}
	return &profileCache{
		maxEntries: maxEntries,
		defaultTTL: defaultTTL,
		clock:      clock,
		items:      make(map[string]*list.Element, maxEntries),
		lru:        list.New(),
	}
}

func (c *profileCache) get(key string) (entry cacheEntry, fresh bool, found bool) {
	c.mu.RLock()
	elem, ok := c.items[key]
	if !ok {
		c.mu.RUnlock()
		return cacheEntry{}, false, false
	}
	ent, ok := elem.Value.(*cacheEntry)
	if !ok {
		c.mu.RUnlock()
		return cacheEntry{}, false, false
	}
	isFront := elem == c.lru.Front()
	now := c.clock()
	isFresh := now.Before(ent.expiresAt)
	snapshot := *ent
	c.mu.RUnlock()
	if !isFront {
		c.mu.Lock()
		if cur, ok := c.items[key]; ok {
			c.lru.MoveToFront(cur)
		}
		c.mu.Unlock()
	}

	// Clone outside the mutex so concurrent lookups never block on deep copies.
	snapshot.profile = cloneProfile(snapshot.profile)
	return snapshot, isFresh, true
}

func (c *profileCache) put(key string, profile *Profile, etag string, ttl time.Duration) {
	// Clone outside the mutex to minimize lock hold time.
	cloned := cloneProfile(profile)

	c.mu.Lock()
	defer c.mu.Unlock()

	expiresAt := c.clock().Add(ttl)
	if elem, ok := c.items[key]; ok {
		ent, ok := elem.Value.(*cacheEntry)
		if ok {
			ent.profile = cloned
			ent.etag = etag
			ent.expiresAt = expiresAt
			c.lru.MoveToFront(elem)
			return
		}
	}

	if c.lru.Len() >= c.maxEntries {
		back := c.lru.Back()
		if back != nil {
			if evicted, ok := back.Value.(*cacheEntry); ok {
				delete(c.items, evicted.key)
			}
			c.lru.Remove(back)
		}
	}

	ent := &cacheEntry{
		key:       key,
		profile:   cloned,
		etag:      etag,
		expiresAt: expiresAt,
	}
	elem := c.lru.PushFront(ent)
	c.items[key] = elem
}

func (c *profileCache) refresh(key, newETag string, ttl time.Duration) (*Profile, bool) {
	c.mu.Lock()
	elem, ok := c.items[key]
	if !ok {
		c.mu.Unlock()
		return nil, false
	}
	ent, ok := elem.Value.(*cacheEntry)
	if !ok {
		c.mu.Unlock()
		return nil, false
	}
	if newETag != "" {
		ent.etag = newETag
	}
	ent.expiresAt = c.clock().Add(ttl)
	c.lru.MoveToFront(elem)
	prof := ent.profile
	c.mu.Unlock()

	return cloneProfile(prof), true
}

func (c *profileCache) delete(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if elem, ok := c.items[key]; ok {
		delete(c.items, key)
		c.lru.Remove(elem)
	}
}

func (c *profileCache) len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.lru.Len()
}

type cacheDirectives struct {
	noStore   bool
	noCache   bool
	hasMaxAge bool
	maxAge    time.Duration
}

func parseCacheControl(header string) cacheDirectives {
	var d cacheDirectives
	if header == "" {
		return d
	}
	for part := range strings.SplitSeq(header, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		name, val, hasVal := strings.Cut(part, "=")
		name = strings.ToLower(strings.TrimSpace(name))
		switch name {
		case "no-store":
			d.noStore = true
		case "no-cache":
			d.noCache = true
		case "max-age":
			if !hasVal {
				continue
			}
			val = strings.Trim(strings.TrimSpace(val), `"`)
			if !isASCIIDigits(val) {
				continue
			}
			secs, err := strconv.ParseInt(val, 10, 64)
			if err != nil {
				if errors.Is(err, strconv.ErrRange) {
					d.hasMaxAge = true
					d.maxAge = time.Duration(math.MaxInt64)
				}
				continue
			}
			d.hasMaxAge = true
			if secs > maxDurationSeconds {
				d.maxAge = time.Duration(math.MaxInt64)
			} else {
				d.maxAge = time.Duration(secs) * time.Second
			}
		}
	}
	return d
}

func isASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
