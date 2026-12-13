package polar

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// --- Monotonic Out-of-Order Subscription Event Ranking ---

var subscriptionEventPrecedence = map[string]int{
	"subscription.created":    10,
	"subscription.updated":    20,
	"subscription.uncanceled": 30,
	"subscription.active":     40,
	"subscription.past_due":   50,
	"subscription.canceled":   60,
	"subscription.revoked":    70,
}

var subscriptionStatusPrecedence = map[string]int{
	"incomplete":         10,
	"active":             40,
	"trialing":           40,
	"past_due":           50,
	"canceled":           60,
	"incomplete_expired": 60,
	"unpaid":             60,
	"revoked":            70,
}

var terminalSubscriptionStatuses = map[string]struct{}{
	"canceled":           {},
	"incomplete_expired": {},
	"revoked":            {},
	"unpaid":             {},
}

// IsTerminalSubscriptionStatus reports whether a Polar subscription status is terminal.
func IsTerminalSubscriptionStatus(status string) bool {
	_, ok := terminalSubscriptionStatuses[strings.ToLower(strings.TrimSpace(status))]
	return ok
}

// SubscriptionStateRank returns the monotonic precedence rank for a Polar
// subscription webhook event type and status (taking the max of event and status rank).
func SubscriptionStateRank(eventType, status string) int {
	er := subscriptionEventPrecedence[strings.ToLower(strings.TrimSpace(eventType))]
	sr := subscriptionStatusPrecedence[strings.ToLower(strings.TrimSpace(status))]
	if sr > er {
		return sr
	}
	return er
}

// SubscriptionRestrictionRank returns 2 for restrictive revocation/unpaid states,
// and 0 otherwise. Used to ensure restrictive provider states win over legacy baselines.
func SubscriptionRestrictionRank(eventType, status string) int {
	et := strings.ToLower(strings.TrimSpace(eventType))
	st := strings.ToLower(strings.TrimSpace(status))
	if et == "subscription.revoked" || st == "unpaid" || st == "incomplete_expired" || st == "revoked" {
		return 2
	}
	return 0
}

// SubscriptionStateCursor represents a comparable ordering cursor for out-of-order
// Polar subscription webhook deliveries.
type SubscriptionStateCursor struct {
	EventAt        time.Time
	EventID        string
	EventType      string
	Status         string
	ModifiedAt     *time.Time
	Rank           int
	Restriction    int
	LegacyBaseline bool
}

// NewSubscriptionStateCursor builds a SubscriptionStateCursor from a parsed WebhookEvent.
// Ordering priority: subscription ModifiedAt > provider envelope Timestamp > webhook delivery timestamp.
func NewSubscriptionStateCursor(ev *WebhookEvent) SubscriptionStateCursor {
	if ev == nil {
		return SubscriptionStateCursor{}
	}
	status := ""
	var modifiedAt *time.Time
	if ev.Subscription != nil {
		status = ev.Subscription.Status
		if ev.Subscription.ModifiedAt != nil && !ev.Subscription.ModifiedAt.IsZero() {
			t := ev.Subscription.ModifiedAt.UTC()
			modifiedAt = &t
		}
	}
	var eventAt time.Time
	if ev.Timestamp != nil && !ev.Timestamp.IsZero() {
		eventAt = ev.Timestamp.UTC()
	} else if ev.WebhookTimestamp != 0 {
		eventAt = time.Unix(ev.WebhookTimestamp, 0).UTC()
	}
	return SubscriptionStateCursor{
		EventAt:     eventAt,
		EventID:     ev.WebhookID,
		EventType:   ev.Type,
		Status:      status,
		ModifiedAt:  modifiedAt,
		Rank:        SubscriptionStateRank(ev.Type, status),
		Restriction: SubscriptionRestrictionRank(ev.Type, status),
	}
}

// CompareSubscriptionStateCursors returns >0 when left is newer than right,
// <0 when left is older than right, and 0 when both cursors are equivalent.
func CompareSubscriptionStateCursors(left, right SubscriptionStateCursor) int {
	leftAt := left.EventAt
	if left.ModifiedAt != nil && !left.ModifiedAt.IsZero() {
		leftAt = left.ModifiedAt.UTC()
	}
	rightAt := right.EventAt
	if right.ModifiedAt != nil && !right.ModifiedAt.IsZero() {
		rightAt = right.ModifiedAt.UTC()
	}

	if !leftAt.Equal(rightAt) {
		if leftAt.After(rightAt) {
			return 1
		}
		return -1
	}
	if left.Rank != right.Rank {
		if left.Rank > right.Rank {
			return 1
		}
		return -1
	}
	if !left.EventAt.Equal(right.EventAt) {
		if left.EventAt.After(right.EventAt) {
			return 1
		}
		return -1
	}
	return strings.Compare(left.EventID, right.EventID)
}

// ShouldApplySubscriptionEvent reports whether incoming strictly supersedes current.
// Legacy/migrated baselines use local timestamps rather than Polar's provider clock,
// so a more restrictive non-legacy provider state (e.g. revoked/unpaid) always overrides them.
func ShouldApplySubscriptionEvent(incoming, current SubscriptionStateCursor) bool {
	if current.LegacyBaseline && !incoming.LegacyBaseline && incoming.Restriction > current.Restriction {
		return true
	}
	return CompareSubscriptionStateCursors(incoming, current) > 0
}

// --- Shared-Org Unmapped Product 202 Ignore Helper ---

// ProductFilter checks whether a Polar webhook event belongs to a set of product IDs
// owned by this application (for shared Polar organizations serving multiple apps).
type ProductFilter struct {
	allowed map[string]struct{}
}

// NewProductFilter constructs a ProductFilter from one or more owned Polar product IDs.
func NewProductFilter(productIDs ...string) *ProductFilter {
	allowed := make(map[string]struct{}, len(productIDs))
	for _, id := range productIDs {
		if trimmed := strings.TrimSpace(id); trimmed != "" {
			allowed[trimmed] = struct{}{}
		}
	}
	return &ProductFilter{allowed: allowed}
}

// OwnsProduct reports whether productID is in the filter's allowlist.
func (f *ProductFilter) OwnsProduct(productID string) bool {
	if f == nil || len(f.allowed) == 0 {
		return false
	}
	_, ok := f.allowed[strings.TrimSpace(productID)]
	return ok
}

// EventProductID extracts the product_id associated with ev across order,
// subscription, and raw JSON payloads.
func EventProductID(ev *WebhookEvent) string {
	if ev == nil {
		return ""
	}
	if ev.OrderPaid != nil && ev.OrderPaid.ProductID != "" {
		return ev.OrderPaid.ProductID
	}
	if ev.OrderRefunded != nil && ev.OrderRefunded.ProductID != "" {
		return ev.OrderRefunded.ProductID
	}
	if ev.Subscription != nil && ev.Subscription.ProductID != "" {
		return ev.Subscription.ProductID
	}
	if len(ev.Data) > 0 {
		var raw struct {
			ProductID string `json:"product_id"`
			Product   *struct {
				ID string `json:"id"`
			} `json:"product"`
		}
		if json.Unmarshal(ev.Data, &raw) == nil {
			if s := strings.TrimSpace(raw.ProductID); s != "" {
				return s
			}
			if raw.Product != nil && strings.TrimSpace(raw.Product.ID) != "" {
				return strings.TrimSpace(raw.Product.ID)
			}
		}
	}
	return ""
}

// IsUnmappedEvent reports whether ev carries a product ID that does not belong to this filter.
func (f *ProductFilter) IsUnmappedEvent(ev *WebhookEvent) bool {
	pid := EventProductID(ev)
	if pid == "" {
		return false
	}
	return !f.OwnsProduct(pid)
}

// WithProductFilter wraps next so webhook events for unmapped shared-organization
// products are acknowledged with HTTP 202 Accepted (via IgnoreWebhookEvent) instead
// of failing or mutating state.
func WithProductFilter(allowedProductIDs []string, next WebhookCallback) WebhookCallback {
	filter := NewProductFilter(allowedProductIDs...)
	return func(ctx context.Context, ev *WebhookEvent) error {
		if filter.IsUnmappedEvent(ev) {
			return IgnoreWebhookEvent("unmapped_product")
		}
		if next == nil {
			return nil
		}
		return next(ctx, ev)
	}
}

// --- One-Time order.paid & Checkout Metadata Helpers ---

// Official Polar checkout hosts allowed by IsPolarCheckoutURL.
var polarCheckoutHosts = map[string]struct{}{
	"polar.sh":         {},
	"buy.polar.sh":     {},
	"sandbox.polar.sh": {},
}

// IsPolarCheckoutURL validates that rawURL is HTTPS and hosted on an official Polar domain.
func IsPolarCheckoutURL(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || !strings.EqualFold(u.Scheme, "https") {
		return false
	}
	_, ok := polarCheckoutHosts[strings.ToLower(u.Hostname())]
	return ok
}

// ValidateCheckoutSession checks that session has an official Polar HTTPS URL
// and (when expectedPriceID is non-empty) matches the pinned product price ID.
func ValidateCheckoutSession(session *CheckoutSession, expectedPriceID string) error {
	if session == nil || !IsPolarCheckoutURL(session.URL) {
		return errors.New("polar: unexpected checkout URL host")
	}
	if expectedPriceID != "" && session.ProductPriceID != "" && session.ProductPriceID != expectedPriceID {
		return errors.New("polar: checkout product_price_id does not match expected price ID")
	}
	return nil
}

// IsOneTimeOrderPaid reports whether ev is an `order.paid` webhook for a one-time
// purchase (not tied to a recurring subscription).
func IsOneTimeOrderPaid(ev *WebhookEvent) bool {
	if ev == nil || ev.OrderPaid == nil {
		return false
	}
	if ev.OrderPaid.SubscriptionID != "" {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(ev.OrderPaid.BillingReason)) {
	case "subscription_create", "subscription_cycle", "subscription_update":
		return false
	}
	return true
}

// OrderPaidEffectiveAmount returns the minor-unit amount for an order.paid event,
// using the same priority as Order.EffectiveAmount(): NetAmount > Amount > TotalAmount.
func OrderPaidEffectiveAmount(ev *OrderPaidEvent) int64 {
	if ev == nil {
		return 0
	}
	return selectEffectiveOrderAmount(ev.NetAmount, ev.Amount, ev.TotalAmount, ev.hasNetAmount, ev.hasAmount, ev.hasTotalAmount)
}

// MetadataString returns the first non-empty trimmed string found across keys in meta.
func MetadataString(meta map[string]any, keys ...string) string {
	if meta == nil {
		return ""
	}
	for _, k := range keys {
		if raw, ok := meta[k]; ok {
			if s, ok := raw.(string); ok {
				if trimmed := strings.TrimSpace(s); trimmed != "" {
					return trimmed
				}
			}
		}
	}
	return ""
}

// MetadataInt returns the first valid integer found across keys in meta.
// Fractional floats, non-finite floats, and values overflowing platform int are rejected.
func MetadataInt(meta map[string]any, keys ...string) (int, bool) {
	if meta == nil {
		return 0, false
	}
	minFloat := float64(math.MinInt)
	maxFloatExcl := -minFloat // exact power of 2 (2^63 on 64-bit, 2^31 on 32-bit)
	for _, k := range keys {
		raw, ok := meta[k]
		if !ok || raw == nil {
			continue
		}
		switch v := raw.(type) {
		case int:
			return v, true
		case int64:
			if v >= int64(math.MinInt) && v <= int64(math.MaxInt) {
				return int(v), true
			}
		case float64:
			if !math.IsNaN(v) && !math.IsInf(v, 0) && math.Trunc(v) == v && v >= minFloat && v < maxFloatExcl {
				return int(v), true
			}
		case json.Number:
			if n, err := strconv.ParseInt(strings.TrimSpace(v.String()), 10, strconv.IntSize); err == nil {
				return int(n), true
			}
		case string:
			if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, strconv.IntSize); err == nil {
				return int(n), true
			}
		}
	}
	return 0, false
}

// MetadataBool returns the first valid boolean found across keys in meta.
func MetadataBool(meta map[string]any, keys ...string) (bool, bool) {
	if meta == nil {
		return false, false
	}
	for _, k := range keys {
		raw, ok := meta[k]
		if !ok || raw == nil {
			continue
		}
		switch v := raw.(type) {
		case bool:
			return v, true
		case string:
			switch strings.ToLower(strings.TrimSpace(v)) {
			case "true", "1", "yes":
				return true, true
			case "false", "0", "no":
				return false, true
			}
		}
	}
	return false, false
}

// CheckoutMetadataOptions configures SanitizeCheckoutMetadata.
type CheckoutMetadataOptions struct {
	StartupSlug      string
	OwnDomains       []string
	MarketingConsent bool
	CookieHeader     string
}

var (
	checkoutEntryPattern = regexp.MustCompile(`^[a-zA-Z0-9._:/-]{1,120}$`)
	clickIDPattern       = regexp.MustCompile(`^[a-zA-Z0-9._:/=-]{1,256}$`)
	utmMetaKeys          = []string{"utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content"}
	adClickIDMetaKeys    = []string{"gclid", "fbclid", "ttclid", "msclkid", "rdt_cid"}
	adCookieMetaKeys     = []string{"_fbp", "_fbc"}
	reservedAttrKeys     = map[string]bool{
		"startup_slug": true, "checkout_entry": true, "referrer_host": true,
		"utm_source": true, "utm_medium": true, "utm_campaign": true, "utm_term": true, "utm_content": true,
		"initial_utm_source": true, "initial_utm_medium": true, "initial_utm_campaign": true, "initial_utm_term": true, "initial_utm_content": true,
		"gclid": true, "fbclid": true, "ttclid": true, "msclkid": true, "rdt_cid": true,
		"_fbp": true, "_fbc": true, "affonso_referral": true,
	}
)

// SanitizeCheckoutMetadata normalizes checkout attribution metadata, enforcing
// control-char stripping, own-domain referrer exclusion, and consent gating on
// ad click IDs and tracking cookies.
func SanitizeCheckoutMetadata(incoming map[string]any, opts CheckoutMetadataOptions) map[string]any {
	out := make(map[string]any)
	for k, v := range incoming {
		if reservedAttrKeys[k] {
			continue
		}
		switch val := v.(type) {
		case string:
			if clean := cleanMetaText(val, 256); clean != "" {
				out[k] = clean
			}
		case int, int64, float64, bool:
			out[k] = val
		}
	}
	if slug := strings.TrimSpace(opts.StartupSlug); slug != "" {
		out["startup_slug"] = slug
	}
	if entry := MetadataString(incoming, "checkout_entry"); checkoutEntryPattern.MatchString(entry) {
		out["checkout_entry"] = entry
	}
	for _, k := range utmMetaKeys {
		if val := cleanMetaText(MetadataString(incoming, k), 200); val != "" {
			out[k] = val
		}
		initK := "initial_" + k
		if val := cleanMetaText(MetadataString(incoming, initK), 200); val != "" {
			out[initK] = val
		}
	}
	if ref := sanitizeExternalReferrerHost(MetadataString(incoming, "referrer_host"), opts.OwnDomains); ref != "" {
		out["referrer_host"] = ref
	}

	if opts.MarketingConsent {
		for _, k := range adClickIDMetaKeys {
			if id := MetadataString(incoming, k); clickIDPattern.MatchString(id) {
				out[k] = id
			}
		}
		for _, k := range adCookieMetaKeys {
			if id := readCookieRaw(opts.CookieHeader, k); clickIDPattern.MatchString(id) {
				out[k] = id
			} else if id := MetadataString(incoming, k); clickIDPattern.MatchString(id) {
				out[k] = id
			}
		}
		if ref := readCookieRaw(opts.CookieHeader, "affonso_referral"); clickIDPattern.MatchString(ref) {
			out["affonso_referral"] = ref
		} else if ref := MetadataString(incoming, "affonso_referral"); clickIDPattern.MatchString(ref) {
			out["affonso_referral"] = ref
		}
	}
	return out
}

func cleanMetaText(raw string, maxLen int) string {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > maxLen {
		return ""
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return ""
		}
	}
	return s
}

func sanitizeExternalReferrerHost(raw string, ownDomains []string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	host := s
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			host = u.Hostname()
		} else {
			return ""
		}
	}
	host = strings.ToLower(strings.TrimPrefix(host, "www."))
	if host == "" || !strings.Contains(host, ".") || host == "localhost" || host == "127.0.0.1" || len(host) > 128 {
		return ""
	}
	for _, own := range ownDomains {
		d := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(own), "www."))
		if d != "" && (host == d || strings.HasSuffix(host, "."+d)) {
			return ""
		}
	}
	return host
}

func readCookieRaw(cookieHeader, name string) string {
	if cookieHeader == "" || name == "" {
		return ""
	}
	prefix := name + "="
	for _, part := range strings.Split(cookieHeader, ";") {
		trimmed := strings.TrimSpace(part)
		if strings.HasPrefix(trimmed, prefix) {
			return strings.TrimSpace(trimmed[len(prefix):])
		}
	}
	return ""
}
