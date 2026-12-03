// Package vaultwarden provides a production-ready client for retrieving secrets
// from Vaultwarden using native Go HTTP and crypto (no CLI dependency).
package vaultwarden

import (
	"context"
	"fmt"
	"maps"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Turbootzz/vaultwarden-secrets-api/pkg/logger"
)

// Client manages vault access, caching, and background sync.
type Client struct {
	api       *APIClient
	syncEvery time.Duration

	// strictMatch disables the substring fallback in GetSecret, so a name that
	// matches no vault item exactly is a 404 instead of a near miss.
	strictMatch bool

	// syncMu serializes whole sync cycles. Without it a POST /refresh and the
	// background tick race, and whichever fetch finishes last wins regardless of
	// which snapshot is newer — an older one can resurrect trashed or revoked
	// items. Lock order: syncMu before mu, never the reverse.
	syncMu sync.Mutex

	mu    sync.RWMutex
	items map[string]DecryptedItem // keyed by cipher id

	// nameMaps from the last successful sync (for resolving filter names to UUIDs).
	nameMaps SyncNameMaps

	// retained counts entries the last sync kept from the previous cache because
	// their cipher would not decrypt.
	retained int

	stopSync chan struct{}

	// ctx is cancelled by Stop so an in-flight vault request is abandoned at
	// shutdown instead of holding the process for the client timeout.
	ctx      context.Context
	cancel   context.CancelFunc
	stopOnce sync.Once
}

// ClientOption configures NewClient.
type ClientOption func(*Client)

// WithState preloads decrypted items and name maps (e.g. unit tests with api set to nil).
func WithState(items map[string]DecryptedItem, nameMaps SyncNameMaps) ClientOption {
	return func(c *Client) {
		if items != nil {
			c.items = items
		}
		c.nameMaps = nameMaps
	}
}

// WithStrictMatch requires an exact (case-insensitive) name match, disabling the
// substring fallback.
func WithStrictMatch(strict bool) ClientOption {
	return func(c *Client) {
		c.strictMatch = strict
	}
}

// NewClient creates a vault client. Pass WithState to preload cache data without calling Initialize.
func NewClient(api *APIClient, syncInterval time.Duration, opts ...ClientOption) *Client {
	ctx, cancel := context.WithCancel(context.Background())
	c := &Client{
		api:       api,
		syncEvery: syncInterval,
		items:     make(map[string]DecryptedItem),
		nameMaps:  emptySyncNameMaps(),
		stopSync:  make(chan struct{}),
		ctx:       ctx,
		cancel:    cancel,
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// Initialize authenticates and performs the initial vault sync.
func (c *Client) Initialize() error {
	if err := c.api.Authenticate(c.ctx); err != nil {
		return fmt.Errorf("authenticate: %w", err)
	}

	if err := c.syncVault(); err != nil {
		return fmt.Errorf("initial sync: %w", err)
	}

	// Start background sync.
	go c.backgroundSync()

	return nil
}

// SecretFilter limits lookup by vault placement. Empty fields are ignored (no constraint).
//
// The singular fields are client-supplied query filters (use at most one of id vs
// name per dimension, enforced at the HTTP layer). The plural fields are server-set
// from the authenticated key's scope and act as a hard boundary: a request must match
// both the client filter and the scope, so a client filter can only narrow within the
// scope, never widen beyond it. Empty plural slices impose no constraint.
type SecretFilter struct {
	ItemID         string
	OrganizationID string
	CollectionID   string
	FolderID       string

	OrganizationIDs []string
	CollectionIDs   []string
}

func containsFold(ids []string, target string) bool {
	for _, id := range ids {
		if strings.EqualFold(id, target) {
			return true
		}
	}
	return false
}

func intersectsFold(a, b []string) bool {
	for _, id := range a {
		if containsFold(b, id) {
			return true
		}
	}
	return false
}

func matchesSecretFilter(item DecryptedItem, f SecretFilter) bool {
	if f.ItemID != "" && !strings.EqualFold(item.ID, f.ItemID) {
		return false
	}
	if f.OrganizationID != "" && !strings.EqualFold(item.OrganizationID, f.OrganizationID) {
		return false
	}
	if f.CollectionID != "" && !containsFold(item.CollectionIDs, f.CollectionID) {
		return false
	}
	if f.FolderID != "" && !strings.EqualFold(item.FolderID, f.FolderID) {
		return false
	}
	if len(f.OrganizationIDs) > 0 && !containsFold(f.OrganizationIDs, item.OrganizationID) {
		return false
	}
	if len(f.CollectionIDs) > 0 && !intersectsFold(item.CollectionIDs, f.CollectionIDs) {
		return false
	}
	return true
}

// selectMatch returns the first item satisfying pred, scanning in the order
// given. It warns when several items match, since the loser is a secret the
// caller asked for and did not get.
func selectMatch(candidates []DecryptedItem, kind string, pred func(DecryptedItem) bool) (DecryptedItem, bool) {
	var chosen DecryptedItem
	found := 0
	for _, item := range candidates {
		if !pred(item) {
			continue
		}
		found++
		if found == 1 {
			chosen = item
		}
	}
	if found == 0 {
		return DecryptedItem{}, false
	}
	if found > 1 {
		logger.Warn.Printf(
			"Ambiguous secret lookup: %d items %s-match the request; returning cipher %s. Narrow it with an organization/collection/folder filter",
			found, kind, chosen.ID)
	}
	return chosen, true
}

// SecretLookupError reports a lookup that found nothing, together with why.
//
// The reason is deliberately kept out of Error(): a caller that returns the
// error text to an HTTP client must not thereby disclose whether a secret
// exists, since telling a scoped key "exists but not yours" apart from "does not
// exist" lets it enumerate the vault a name at a time. Error() is therefore safe
// to leak, and Diagnosis() carries the detail for the server's own log.
//
// The requested name is deliberately not a field, and the counts are unexported:
// exported fields are what encoding/json emits, so an error marshalled into a
// response — by a future handler, or a middleware that serialises errors —
// would ship "HiddenNameMatches" and hand back the very distinction Error()
// withholds. Unexported fields marshal to {}.
//
// This narrows the exposure rather than closing it: fmt's %#v prints unexported
// fields too. That is acceptable because %#v of an error is a server-side log
// concern, where the detail is permitted anyway; a JSON response is not.
type SecretLookupError struct {
	// byID records that the caller addressed a cipher UUID directly instead of
	// a name; id is that UUID (never a secret value).
	byID    bool
	id      string
	inCache bool
	// cached is how many items the vault cache holds.
	cached int
	// visible is how many of them the caller's scope and filters left.
	visible int
	// hiddenNameMatches counts items the scope or filters excluded that would
	// have matched under the rule the lookup used — the difference between
	// "does not exist" and "not yours".
	hiddenNameMatches int
	// partialInVisible counts visible items the name is a substring of without
	// matching exactly. Only reachable under strictMatch; without it such an
	// item is served and no lookup failure arises.
	partialInVisible int
	// strictMatch records whether strict matching was in force.
	strictMatch bool
}

// Error is intentionally identical for every cause. See the type comment.
func (e *SecretLookupError) Error() string { return "secret not found" }

// Diagnosis explains the lookup for the operator reading the server log. It is
// never sent to a client.
func (e *SecretLookupError) Diagnosis() string {
	switch {
	case e.byID && !e.inCache:
		return fmt.Sprintf(
			"no item with cipher UUID %s in the vault cache; %d of %d items were visible to this key (the cipher may be trashed, undecryptable, or belong to a different account)",
			e.id, e.visible, e.cached)
	case e.byID:
		return fmt.Sprintf(
			"item with cipher UUID %s is outside this key's scope or the request filters; %d of %d items were visible",
			e.id, e.visible, e.cached)
	case e.cached == 0:
		return "the vault cache is empty; the first sync may not have completed"
	case e.hiddenNameMatches > 0:
		return fmt.Sprintf(
			"%d item(s) by that name exist but are outside this key's scope or the request filters; %d of %d items were visible",
			e.hiddenNameMatches, e.visible, e.cached)
	case e.strictMatch && e.partialInVisible > 0:
		return fmt.Sprintf(
			"no exact match, and %d visible item(s) contain the name but STRICT_SECRET_MATCH rejects partial matches; %d of %d items were visible",
			e.partialInVisible, e.visible, e.cached)
	case e.visible == 0:
		return fmt.Sprintf(
			"this key's scope or the request filters left none of the %d cached items visible", e.cached)
	default:
		return fmt.Sprintf(
			"no item by that name anywhere in the vault; %d of %d items were visible to this key",
			e.visible, e.cached)
	}
}

// findItem resolves a name to a cached item, using the same exact-then-partial
// rule for every served field. The caller must not hold c.mu.
//
// Candidates are sorted by cipher id so that repeating a request returns the
// same item: ranging over the item map directly made the winner depend on Go's
// randomized map iteration order (#30).
//
// A miss returns *SecretLookupError, which carries why for the log without
// putting it anywhere a client can read.
func (c *Client) findItem(name string, filter SecretFilter) (DecryptedItem, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	key := strings.ToLower(name)

	candidates := make([]DecryptedItem, 0, len(c.items))
	for _, item := range c.items {
		if matchesSecretFilter(item, filter) {
			candidates = append(candidates, item)
		}
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].ID < candidates[j].ID })

	// Case 1: Exact match.
	if item, ok := selectMatch(candidates, "exactly", func(item DecryptedItem) bool {
		return strings.EqualFold(item.Name, name)
	}); ok {
		return item, nil
	}

	// Case 2: Partial match, opt-out via strict matching.
	if !c.strictMatch {
		if item, ok := selectMatch(candidates, "partially", func(item DecryptedItem) bool {
			return strings.Contains(strings.ToLower(item.Name), key)
		}); ok {
			logger.Debug.Printf("Partial match found for item lookup")
			return item, nil
		}
	}

	return DecryptedItem{}, c.lookupFailure(name, key, len(candidates), filter)
}

// GetSecret retrieves a decrypted secret by name.
func (c *Client) GetSecret(name string, filter SecretFilter) (string, error) {
	if name == "" {
		return "", fmt.Errorf("secret name cannot be empty")
	}

	item, err := c.findItem(name, filter)
	if err != nil {
		return "", err
	}
	return extractSecret(item), nil
}

// GetTOTP generates the current TOTP code for the named login item.
// The seed is only ever held decrypted in memory; the code is computed at
// request time and no seed is written to logs or responses.
func (c *Client) GetTOTP(name string, filter SecretFilter) (TOTPCode, error) {
	if name == "" {
		return TOTPCode{}, fmt.Errorf("secret name cannot be empty")
	}

	item, err := c.findItem(name, filter)
	if err != nil {
		return TOTPCode{}, err
	}
	return generateTOTPForItem(item)
}

// generateTOTPForItem generates a code and attaches the cipher id to any
// failure, so the operator can tell which item is missing a usable seed
// without the error text ever carrying the seed itself.
func generateTOTPForItem(item DecryptedItem) (TOTPCode, error) {
	code, err := GenerateTOTP(item.TOTP, time.Now())
	if err != nil {
		return TOTPCode{}, fmt.Errorf("cipher %s: %w", item.ID, err)
	}
	return code, nil
}

// visibleCount reports how many cached items survive a filter. Callers hold c.mu.
func (c *Client) visibleCount(filter SecretFilter) int {
	n := 0
	for _, item := range c.items {
		if matchesSecretFilter(item, filter) {
			n++
		}
	}
	return n
}

// findItemByID resolves a cipher by UUID, bypassing name matching entirely.
// Callers do not hold c.mu.
func (c *Client) findItemByID(id string, filter SecretFilter) (DecryptedItem, error) {
	if id == "" {
		return DecryptedItem{}, fmt.Errorf("cipher id cannot be empty")
	}

	c.mu.RLock()
	defer c.mu.RUnlock()

	item, ok := c.items[strings.ToLower(id)]
	if !ok {
		return DecryptedItem{}, &SecretLookupError{
			byID:    true,
			id:      id,
			cached:  len(c.items),
			visible: c.visibleCount(filter),
		}
	}
	if !matchesSecretFilter(item, filter) {
		return DecryptedItem{}, &SecretLookupError{
			byID:    true,
			id:      id,
			inCache: true,
			cached:  len(c.items),
			visible: c.visibleCount(filter),
		}
	}
	return item, nil
}

// GetSecretByID retrieves a decrypted secret by cipher UUID.
func (c *Client) GetSecretByID(id string, filter SecretFilter) (string, error) {
	item, err := c.findItemByID(id, filter)
	if err != nil {
		return "", err
	}
	return extractSecret(item), nil
}

// GetTOTPByID generates a TOTP code for a cipher addressed by its UUID.
func (c *Client) GetTOTPByID(id string, filter SecretFilter) (TOTPCode, error) {
	item, err := c.findItemByID(id, filter)
	if err != nil {
		return TOTPCode{}, err
	}
	return generateTOTPForItem(item)
}

// lookupFailure describes a miss for the log. Callers hold c.mu, and key is the
// requested name already lowercased.
//
// The scan runs to completion rather than stopping at the first hit, so the
// dominant work does not vary with the answer — the distinction the response
// body deliberately withholds. That is a deliberate property rather than a
// constant-time guarantee: the caller's log write is synchronous and its length
// varies by cause. The API key, not the opaque 404, is the boundary that
// matters; this only avoids handing out a cheap oracle.
func (c *Client) lookupFailure(name, key string, visible int, filter SecretFilter) *SecretLookupError {
	e := &SecretLookupError{
		cached:      len(c.items),
		visible:     visible,
		strictMatch: c.strictMatch,
	}

	for _, item := range c.items {
		// EqualFold, not lowercase equality: it is the predicate the lookup
		// itself used, and the two disagree on characters that case-fold to a
		// common form without sharing a lowercase one — "\u03c2" and "\u03a3", say.
		exact := strings.EqualFold(item.Name, name)
		partial := strings.Contains(strings.ToLower(item.Name), key)

		// Re-testing the filter beats carrying a set of visible ids: it is the
		// same predicate that built the candidate list, with no allocation.
		if matchesSecretFilter(item, filter) {
			// A visible substring match that is not exact is precisely what
			// strict matching refused; without strict it would have been served
			// and this function would never have run.
			if partial && !exact {
				e.partialInVisible++
			}
			continue
		}

		// Hidden: count it only if it would have matched had the caller been
		// able to see it, under whichever rule the lookup actually used. Testing
		// exact-only here would report an out-of-scope substring match — one an
		// unscoped key is served — as "no item by that name anywhere".
		servable := exact
		if !c.strictMatch {
			servable = partial
		}
		if servable {
			e.hiddenNameMatches++
		}
	}

	// With DEBUG=true, show the operator a few names that share a token with
	// the request. Names are already logged on failed lookups at default level;
	// values never are. This makes a plain name mismatch (e.g. asking for a
	// domain instead of the item name) diagnosable without a vault dump.
	if e.hiddenNameMatches == 0 {
		c.logNearNameMatchesLocked(name)
	}

	return e
}

// logNearNameMatchesLocked logs up to five item names sharing an alphanumeric
// token with the requested name. Callers hold c.mu.
func (c *Client) logNearNameMatchesLocked(name string) {
	tokens := nameTokens(name)
	if len(tokens) == 0 {
		return
	}

	type hint struct {
		id   string
		name string
	}
	var hints []hint
	for _, item := range c.items {
		lower := strings.ToLower(item.Name)
		for token := range tokens {
			if strings.Contains(lower, token) {
				hints = append(hints, hint{id: item.ID, name: item.Name})
				break
			}
		}
	}
	sort.Slice(hints, func(i, j int) bool { return hints[i].id < hints[j].id })

	const maxHints = 5
	if len(hints) > maxHints {
		hints = hints[:maxHints]
	}
	if len(hints) == 0 {
		return
	}

	parts := make([]string, 0, len(hints))
	for _, h := range hints {
		parts = append(parts, fmt.Sprintf("%s (%s)", h.name, h.id))
	}
	logger.Debug.Printf("Possible name mismatch for failed lookup %q; closest visible item names: %s",
		name, strings.Join(parts, "; "))
}

// nameTokens splits a name into lowercased alphanumeric words for near-match
// diagnostics. Unicode names are kept whole: matching itself is literal, and
// this hint only needs to catch common ASCII punctuation differences.
func nameTokens(name string) map[string]struct{} {
	words := strings.FieldsFunc(strings.ToLower(name), func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9')
	})
	out := make(map[string]struct{}, len(words))
	for _, word := range words {
		out[word] = struct{}{}
	}
	return out
}

// ClearCache triggers a fresh vault sync.
func (c *Client) ClearCache() {
	if err := c.syncVault(); err != nil {
		logger.Error.Printf("Cache refresh sync failed: %v", err)
	}
}

// Stop stops the background sync goroutine and cancels any in-flight request.
// Safe to call more than once.
func (c *Client) Stop() {
	c.stopOnce.Do(func() {
		close(c.stopSync)
		c.cancel()
	})
}

// NameMaps returns a copy of decrypted organization, folder, and collection names
// from the last successful vault sync.
func (c *Client) NameMaps() SyncNameMaps {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return SyncNameMaps{
		Organizations: maps.Clone(c.nameMaps.Organizations),
		Folders:       maps.Clone(c.nameMaps.Folders),
		Collections:   maps.Clone(c.nameMaps.Collections),
	}
}

// retainFailedCiphers carries cached entries for ciphers that failed to decrypt into newItems and
// returns how many were retained. Callers must hold c.mu; old is the cache being replaced.
func retainFailedCiphers(newItems, old map[string]DecryptedItem, failed []FailedCipher) int {
	retained := 0
	for _, f := range failed {
		if _, ok := newItems[f.ID]; ok {
			continue
		}
		if item, ok := old[f.ID]; ok {
			// Placement is plaintext in the payload, so scope checks use current values, not the cached ones.
			item.OrganizationID = f.OrganizationID
			item.CollectionIDs = f.CollectionIDs
			item.FolderID = f.FolderID
			newItems[f.ID] = item
			retained++
		}
	}
	return retained
}

// syncVault fetches and decrypts all items from the vault. The whole cycle is
// serialized so a slower concurrent sync cannot publish a staler snapshot last.
func (c *Client) syncVault() error {
	c.syncMu.Lock()
	defer c.syncMu.Unlock()

	items, nameMaps, failed, err := c.api.Sync(c.ctx)
	if err != nil {
		// A non-empty failure list means the payload was authentic but nothing decrypted (#25):
		// reconcile placement and drop removed items, instead of serving stale scopes for the whole
		// outage. Transport and auth errors report no failures and must leave the cache alone.
		if len(failed) == 0 {
			return err
		}
		newItems := make(map[string]DecryptedItem, len(failed))
		c.mu.Lock()
		retained := retainFailedCiphers(newItems, c.items, failed)
		c.items = newItems
		c.retained = retained
		c.mu.Unlock()

		logger.Warn.Printf(
			"Sync decrypted no ciphers; %d of %d cached entries kept with refreshed placement, name maps unchanged",
			retained, len(failed))
		return err
	}

	newItems := make(map[string]DecryptedItem, len(items))
	for _, item := range items {
		if item.ID == "" {
			continue
		}
		newItems[item.ID] = item
	}

	// Only ciphers the sync reported as decrypt failures are carried over (#25): a stale entry
	// beats a 404, while genuinely deleted and trashed items leave the payload and are dropped.
	c.mu.Lock()
	retained := retainFailedCiphers(newItems, c.items, failed)
	c.items = newItems
	c.nameMaps = nameMaps
	c.retained = retained
	c.mu.Unlock()

	if len(failed) > 0 {
		logger.Warn.Printf(
			"Sync completed with %d cipher(s) that failed to decrypt; %d served stale from the previous cache",
			len(failed), retained)
	}

	withTOTP, loginWithoutTOTP := 0, 0
	var totpIDs []string
	for _, item := range newItems {
		if item.TOTP != "" {
			withTOTP++
			totpIDs = append(totpIDs, item.ID)
		} else if item.Type == CipherTypeLogin {
			loginWithoutTOTP++
		}
	}
	sort.Strings(totpIDs)
	logger.Debug.Printf("TOTP summary: %d item(s) with a seed, %d login item(s) without one",
		withTOTP, loginWithoutTOTP)
	if withTOTP > 0 {
		logger.Debug.Printf("Ciphers with a TOTP seed: %s", strings.Join(totpIDs, ", "))
	}

	return nil
}

// retainedCount reports how many entries the last sync served from the previous
// cache because their cipher would not decrypt.
func (c *Client) retainedCount() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.retained
}

// syncFailureEscalationThreshold is the consecutive background-sync failure count at which the log escalates to error.
const syncFailureEscalationThreshold = 3

// shouldEscalateSyncFailure reports whether consecutive sync failures have reached the escalation threshold.
func shouldEscalateSyncFailure(consecutiveFailures int) bool {
	return consecutiveFailures >= syncFailureEscalationThreshold
}

// backgroundSync periodically syncs the vault to pick up changes.
func (c *Client) backgroundSync() {
	ticker := time.NewTicker(c.syncEvery)
	defer ticker.Stop()

	consecutiveFailures := 0
	consecutivePartial := 0
	for {
		select {
		case <-ticker.C:
			if err := c.syncVault(); err != nil {
				consecutiveFailures++
				if shouldEscalateSyncFailure(consecutiveFailures) {
					logger.Error.Printf("Background sync failed %d times in a row, cache is stale: %v", consecutiveFailures, err)
				} else {
					logger.Warn.Printf("Background sync failed: %v", err)
				}
			} else {
				consecutiveFailures = 0
				// A sync that decrypted something still succeeds even when some
				// ciphers failed, so the counter above never sees a vault that is
				// permanently half-readable — say after this account lost access to
				// a collection. Those are tracked separately so the condition still
				// escalates out of Warn instead of repeating forever (#28).
				if n := c.retainedCount(); n > 0 {
					consecutivePartial++
					if shouldEscalateSyncFailure(consecutivePartial) {
						logger.Error.Printf(
							"Background sync has served %d cipher(s) from a stale cache for %d syncs in a row; they may no longer be readable by this account",
							n, consecutivePartial)
					}
				} else {
					consecutivePartial = 0
				}
				logger.Debug.Println("Background vault sync completed")
			}
		case <-c.stopSync:
			logger.Info.Println("Background sync stopped")
			return
		}
	}
}

// extractSecret extracts the most relevant secret value from a decrypted item.
// Priority: password > SSH private key > field named "value"/"secret"/"api_key" > notes > first field.
func extractSecret(item DecryptedItem) string {
	if item.Password != "" {
		return item.Password
	}

	if item.SSHPrivateKey != "" {
		return item.SSHPrivateKey
	}

	// Check custom fields by priority.
	for _, name := range []string{"value", "secret", "api_key", "apikey", "token"} {
		if v, ok := item.Fields[name]; ok && v != "" {
			return v
		}
	}

	if item.Notes != "" {
		return item.Notes
	}

	// Return first non-empty field value, by field name, so that an item with
	// several custom fields resolves to the same one on every request.
	names := make([]string, 0, len(item.Fields))
	for name := range item.Fields {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if v := item.Fields[name]; v != "" {
			return v
		}
	}

	return ""
}
