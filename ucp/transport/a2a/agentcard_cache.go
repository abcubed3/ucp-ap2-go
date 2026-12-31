package a2a

import (
	"cmp"
	"container/list"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"ucp.abcubed3.dev/discovery"
)

const (
	// DefaultAgentCardCacheMaxEntries is the default bounded LRU size for [AgentCardCache].
	DefaultAgentCardCacheMaxEntries = 256
	// DefaultAgentCardCacheTTL is the default fallback TTL when Cache-Control omits max-age.
	DefaultAgentCardCacheTTL = 5 * time.Minute
	// DefaultAgentCardCacheMaxTTL is the default upper bound on cached AgentCard TTLs.
	DefaultAgentCardCacheMaxTTL = 24 * time.Hour

	maxCacheDurationSeconds = math.MaxInt64 / int64(time.Second)
)

// AgentCardCacheOption configures an [AgentCardCache].
type AgentCardCacheOption func(*AgentCardCache)

// WithAgentCardCacheMaxEntries sets the bounded LRU entry limit (default 256).
func WithAgentCardCacheMaxEntries(n int) AgentCardCacheOption {
	return func(c *AgentCardCache) {
		if n > 0 {
			c.maxEntries = n
		}
	}
}

// WithAgentCardCacheDefaultTTL sets the fallback TTL when Cache-Control omits max-age (default 5m).
func WithAgentCardCacheDefaultTTL(d time.Duration) AgentCardCacheOption {
	return func(c *AgentCardCache) {
		if d > 0 {
			c.defaultTTL = d
		}
	}
}

// WithAgentCardCacheMaxTTL sets the upper bound on cached AgentCard TTLs (default 24h).
func WithAgentCardCacheMaxTTL(d time.Duration) AgentCardCacheOption {
	return func(c *AgentCardCache) {
		if d > 0 {
			c.maxTTL = d
		}
	}
}

// WithAgentCardCacheClock overrides the clock used for cache TTL expiration.
func WithAgentCardCacheClock(clock func() time.Time) AgentCardCacheOption {
	return func(c *AgentCardCache) {
		if clock != nil {
			c.clock = clock
		}
	}
}

type agentCardCacheKey struct {
	url     string
	urlOpts discovery.URLValidationOptions
}

type agentCardCacheEntry struct {
	key       agentCardCacheKey
	card      *AgentCard
	etag      string
	expiresAt time.Time
}

type inflightAgentCardFetch struct {
	done chan struct{}
	card *AgentCard
	err  error
}

// AgentCardCache is a concurrency-safe, bounded LRU cache of validated
// [*AgentCard] documents supporting Cache-Control directives (max-age,
// no-cache, no-store), ETag/HTTP 304 conditional revalidation, detached
// singleflight coalescing, and URL validation policy partitioning.
//
// Callers always receive a cloned [*AgentCard] via [AgentCard.Clone] so
// mutations never affect cached state.
type AgentCardCache struct {
	maxEntries int
	defaultTTL time.Duration
	maxTTL     time.Duration
	clock      func() time.Time

	mu    sync.RWMutex
	items map[agentCardCacheKey]*list.Element
	lru   *list.List

	inflightMu sync.Mutex
	inflight   map[agentCardCacheKey]*inflightAgentCardFetch
}

// NewAgentCardCache constructs a bounded LRU [AgentCardCache].
func NewAgentCardCache(opts ...AgentCardCacheOption) *AgentCardCache {
	c := &AgentCardCache{
		maxEntries: DefaultAgentCardCacheMaxEntries,
		defaultTTL: DefaultAgentCardCacheTTL,
		maxTTL:     DefaultAgentCardCacheMaxTTL,
		clock:      time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	if c.maxTTL > 0 && c.defaultTTL > c.maxTTL {
		c.defaultTTL = c.maxTTL
	}
	c.items = make(map[agentCardCacheKey]*list.Element, c.maxEntries)
	c.lru = list.New()
	c.inflight = make(map[agentCardCacheKey]*inflightAgentCardFetch)
	return c
}

// Fetch returns a validated, cloned [*AgentCard] for cardURL, serving fresh
// entries from memory, revalidating expired entries with If-None-Match when an
// ETag is present, and coalescing concurrent misses via detached singleflight.
// When c is nil, Fetch delegates directly to [FetchAgentCard].
func (c *AgentCardCache) Fetch(ctx context.Context, fetcher *discovery.Fetcher, cardURL string) (*AgentCard, error) {
	if c == nil {
		return FetchAgentCard(ctx, fetcher, cardURL)
	}
	if fetcher == nil {
		fetcher = discovery.NewFetcher()
	}
	urlOpts := fetcher.URLValidationOptions()
	targetURL, err := discovery.ValidateProfileURLWithOptions(cardURL, urlOpts)
	if err != nil {
		return nil, err
	}
	key := agentCardCacheKey{
		url:     targetURL.String(),
		urlOpts: urlOpts,
	}

	var staleETag string
	var staleCard *AgentCard
	if ent, fresh, found := c.get(key); found {
		if fresh {
			return ent.card.Clone(), nil
		}
		staleETag = ent.etag
		staleCard = ent.card
	}

	c.inflightMu.Lock()
	if call, exists := c.inflight[key]; exists {
		c.inflightMu.Unlock()
		return waitAgentCardFetch(ctx, call)
	}
	call := &inflightAgentCardFetch{done: make(chan struct{})}
	c.inflight[key] = call
	c.inflightMu.Unlock()

	// Run network fetch detached from the leader's cancellation so a single
	// caller aborting/timing out never poisons coalesced waiters.
	fetchCtx := context.WithoutCancel(ctx)
	go func() {
		defer func() {
			c.inflightMu.Lock()
			delete(c.inflight, key)
			c.inflightMu.Unlock()
			close(call.done)
		}()
		card, fetchErr := c.fetchNetwork(fetchCtx, fetcher, key, staleETag, staleCard)
		call.card = card
		call.err = fetchErr
	}()

	return waitAgentCardFetch(ctx, call)
}

func waitAgentCardFetch(ctx context.Context, call *inflightAgentCardFetch) (*AgentCard, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-call.done:
		if call.err != nil {
			return nil, call.err
		}
		return call.card.Clone(), nil
	}
}

func (c *AgentCardCache) fetchNetwork(
	ctx context.Context,
	fetcher *discovery.Fetcher,
	key agentCardCacheKey,
	staleETag string,
	staleCard *AgentCard,
) (*AgentCard, error) {
	resp, err := fetcher.FetchDocumentConditional(ctx, key.url, staleETag)
	if err != nil {
		return nil, err
	}

	cc := parseAgentCardCacheControl(resp.CacheControl)

	if resp.StatusCode == http.StatusNotModified {
		if staleCard == nil {
			return nil, &discovery.UnexpectedStatusError{
				StatusCode: resp.StatusCode,
				Detail:     "HTTP 304 without cached entry",
			}
		}
		if cc.noStore {
			c.delete(key)
			return staleCard, nil
		}
		ttl := c.resolveTTL(cc)
		if card, ok := c.refresh(key, resp.ETag, ttl); ok {
			return card, nil
		}
		// Entry was evicted while revalidation was in flight; restore it cleanly.
		c.put(key, staleCard, cmp.Or(resp.ETag, staleETag), ttl)
		return staleCard, nil
	}

	var card AgentCard
	if err := json.Unmarshal(resp.Body, &card); err != nil {
		return nil, fmt.Errorf("%w: decoding JSON: %w", ErrInvalidAgentCard, err)
	}
	if err := card.ValidateWithOptions(key.urlOpts); err != nil {
		return nil, err
	}

	if cc.noStore {
		c.delete(key)
	} else {
		ttl := c.resolveTTL(cc)
		c.put(key, &card, resp.ETag, ttl)
	}
	return &card, nil
}

// Len returns the current number of cached AgentCard entries (0 if c is nil).
func (c *AgentCardCache) Len() int {
	if c == nil {
		return 0
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.lru.Len()
}

// Invalidate removes any cached entries for cardURL across URL validation policies.
func (c *AgentCardCache) Invalidate(cardURL string) {
	if c == nil || strings.TrimSpace(cardURL) == "" {
		return
	}
	policies := []discovery.URLValidationOptions{
		{AllowInsecureLoopback: false},
		{AllowInsecureLoopback: true},
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, opts := range policies {
		c.deleteLocked(agentCardCacheKey{url: cardURL, urlOpts: opts})
		if u, err := discovery.ValidateProfileURLWithOptions(cardURL, opts); err == nil {
			c.deleteLocked(agentCardCacheKey{url: u.String(), urlOpts: opts})
		}
	}
}

// Clear removes all cached AgentCard entries.
func (c *AgentCardCache) Clear() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.items)
	c.lru.Init()
}

func (c *AgentCardCache) get(key agentCardCacheKey) (entry agentCardCacheEntry, fresh bool, found bool) {
	c.mu.RLock()
	elem, ok := c.items[key]
	if !ok {
		c.mu.RUnlock()
		return agentCardCacheEntry{}, false, false
	}
	ent, ok := elem.Value.(*agentCardCacheEntry)
	if !ok {
		c.mu.RUnlock()
		return agentCardCacheEntry{}, false, false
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
	return snapshot, isFresh, true
}

func (c *AgentCardCache) put(key agentCardCacheKey, card *AgentCard, etag string, ttl time.Duration) {
	cloned := card.Clone()

	c.mu.Lock()
	defer c.mu.Unlock()

	expiresAt := c.clock().Add(ttl)
	if elem, ok := c.items[key]; ok {
		if ent, ok := elem.Value.(*agentCardCacheEntry); ok {
			ent.card = cloned
			ent.etag = etag
			ent.expiresAt = expiresAt
			c.lru.MoveToFront(elem)
			return
		}
	}

	if c.lru.Len() >= c.maxEntries {
		if back := c.lru.Back(); back != nil {
			if evicted, ok := back.Value.(*agentCardCacheEntry); ok {
				delete(c.items, evicted.key)
			}
			c.lru.Remove(back)
		}
	}

	ent := &agentCardCacheEntry{
		key:       key,
		card:      cloned,
		etag:      etag,
		expiresAt: expiresAt,
	}
	elem := c.lru.PushFront(ent)
	c.items[key] = elem
}

func (c *AgentCardCache) refresh(key agentCardCacheKey, newETag string, ttl time.Duration) (*AgentCard, bool) {
	c.mu.Lock()
	elem, ok := c.items[key]
	if !ok {
		c.mu.Unlock()
		return nil, false
	}
	ent, ok := elem.Value.(*agentCardCacheEntry)
	if !ok {
		c.mu.Unlock()
		return nil, false
	}
	if newETag != "" {
		ent.etag = newETag
	}
	ent.expiresAt = c.clock().Add(ttl)
	c.lru.MoveToFront(elem)
	card := ent.card
	c.mu.Unlock()
	return card, true
}

func (c *AgentCardCache) delete(key agentCardCacheKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deleteLocked(key)
}

func (c *AgentCardCache) deleteLocked(key agentCardCacheKey) {
	if elem, ok := c.items[key]; ok {
		delete(c.items, key)
		c.lru.Remove(elem)
	}
}

func (c *AgentCardCache) resolveTTL(cc agentCardCacheDirectives) time.Duration {
	if cc.noCache {
		return 0
	}
	ttl := c.defaultTTL
	if cc.hasMaxAge {
		ttl = cc.maxAge
	}
	if ttl < 0 {
		return 0
	}
	if c.maxTTL > 0 && ttl > c.maxTTL {
		return c.maxTTL
	}
	return ttl
}

type agentCardCacheDirectives struct {
	noStore   bool
	noCache   bool
	hasMaxAge bool
	maxAge    time.Duration
}

func parseAgentCardCacheControl(header string) agentCardCacheDirectives {
	var d agentCardCacheDirectives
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
			if secs > maxCacheDurationSeconds {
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
