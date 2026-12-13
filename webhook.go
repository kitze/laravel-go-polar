package polar

import (
	"container/heap"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.laravel.com/web"
)

// WebhookError represents a Polar Standard Webhooks verification or parsing failure.
type WebhookError struct {
	Code    int
	Message string
}

func (e WebhookError) Error() string   { return e.Message }
func (e WebhookError) StatusCode() int { return e.Code }

var (
	ErrWebhookDisabled         = WebhookError{Code: http.StatusNotFound, Message: "Polar billing is disabled."}
	ErrWebhookUnconfigured     = WebhookError{Code: http.StatusServiceUnavailable, Message: "Polar webhook secret or environment is invalid or not configured."}
	ErrWebhookMissingHeaders   = WebhookError{Code: http.StatusBadRequest, Message: "Missing required Standard Webhooks headers."}
	ErrWebhookInvalidTimestamp = WebhookError{Code: http.StatusBadRequest, Message: "Webhook timestamp is invalid or outside the allowed replay window."}
	ErrWebhookInvalidSignature = WebhookError{Code: http.StatusUnauthorized, Message: "Webhook signature verification failed."}
	ErrWebhookInvalidPayload   = WebhookError{Code: http.StatusBadRequest, Message: "Webhook body is not valid JSON."}
	ErrWebhookInvalidEventData = WebhookError{Code: http.StatusUnprocessableEntity, Message: "Webhook payload is missing required fields for this event type."}
	ErrWebhookInProgress       = WebhookError{Code: http.StatusServiceUnavailable, Message: "Webhook delivery is currently in progress."}
	// ErrWebhookIgnored can be returned (directly or via IgnoreWebhookEvent) by a
	// WebhookCallback to acknowledge a verified event with HTTP 202 Accepted without
	// triggering provider retries (e.g. unmapped products in a shared Polar org).
	ErrWebhookIgnored = errors.New("polar: webhook event ignored")
)

// IgnoredWebhookError wraps ErrWebhookIgnored with an optional machine-readable reason.
type IgnoredWebhookError struct {
	Reason string
}

func (e IgnoredWebhookError) Error() string {
	if e.Reason != "" {
		return "polar: webhook event ignored: " + e.Reason
	}
	return ErrWebhookIgnored.Error()
}

func (e IgnoredWebhookError) Unwrap() error { return ErrWebhookIgnored }

// IgnoreWebhookEvent returns an error signaling ProcessWebhookRequest to reply
// HTTP 202 Accepted (`{"received":true,"ignored":true,"reason":...}`).
func IgnoreWebhookEvent(reason string) error {
	return IgnoredWebhookError{Reason: strings.TrimSpace(reason)}
}

// WebhookEvent is a verified, parsed Polar webhook delivery.
type WebhookEvent struct {
	WebhookID        string          `json:"webhook_id"`
	WebhookTimestamp int64           `json:"webhook_timestamp"`
	Timestamp        *time.Time      `json:"timestamp,omitempty"`
	Type             string          `json:"type"`
	Data             json.RawMessage `json:"data"`

	OrderPaid            *OrderPaidEvent            `json:"-"`
	OrderRefunded        *OrderRefundedEvent        `json:"-"`
	CustomerStateChanged *CustomerStateChangedEvent `json:"-"`
	Subscription         *SubscriptionEvent         `json:"-"`
}

// OrderPaidEvent holds typed fields extracted from `order.paid` webhooks.
type OrderPaidEvent struct {
	OrderID            string         `json:"order_id"`
	CustomerID         string         `json:"customer_id,omitempty"`
	ExternalCustomerID string         `json:"external_customer_id,omitempty"`
	CustomerEmail      string         `json:"customer_email,omitempty"`
	ProductID          string         `json:"product_id,omitempty"`
	CheckoutID         string         `json:"checkout_id,omitempty"`
	SubscriptionID     string         `json:"subscription_id,omitempty"`
	BillingReason      string         `json:"billing_reason,omitempty"`
	Amount             int64          `json:"amount"`
	NetAmount          int64          `json:"net_amount,omitempty"`
	TotalAmount        int64          `json:"total_amount,omitempty"`
	Currency           string         `json:"currency"`
	Seats              *int           `json:"seats,omitempty"`
	Metadata           map[string]any `json:"metadata,omitempty"`

	hasAmount      bool
	hasNetAmount   bool
	hasTotalAmount bool
}

// OrderRefundedEvent holds typed fields extracted from `order.refunded` webhooks.
type OrderRefundedEvent struct {
	OrderID             string         `json:"order_id"`
	CustomerID          string         `json:"customer_id,omitempty"`
	ProductID           string         `json:"product_id,omitempty"`
	TotalRefundedAmount int64          `json:"total_refunded_amount"`
	Currency            string         `json:"currency"`
	Metadata            map[string]any `json:"metadata,omitempty"`
}

// CustomerStateChangedEvent holds a verified `customer.state_changed` snapshot.
type CustomerStateChangedEvent struct {
	State CustomerState `json:"state"`
}

// SubscriptionEvent holds typed fields for `subscription.*` webhooks
// (including subscription.created, updated, active, past_due, uncanceled,
// canceled, and revoked).
type SubscriptionEvent struct {
	SubscriptionID     string         `json:"subscription_id"`
	Status             string         `json:"status,omitempty"`
	CustomerID         string         `json:"customer_id,omitempty"`
	ExternalCustomerID string         `json:"external_customer_id,omitempty"`
	ProductID          string         `json:"product_id,omitempty"`
	CheckoutID         string         `json:"checkout_id,omitempty"`
	CancelAtPeriodEnd  bool           `json:"cancel_at_period_end,omitempty"`
	CurrentPeriodEnd   *time.Time     `json:"current_period_end,omitempty"`
	ModifiedAt         *time.Time     `json:"modified_at,omitempty"`
	TrialStart         *time.Time     `json:"trial_start,omitempty"`
	TrialEnd           *time.Time     `json:"trial_end,omitempty"`
	Seats              *int           `json:"seats,omitempty"`
	Metadata           map[string]any `json:"metadata,omitempty"`
}

// WebhookCallback handles a verified, deduplicated Polar webhook event.
type WebhookCallback func(ctx context.Context, event *WebhookEvent) error

// DedupStore atomically claims webhook IDs to suppress duplicate deliveries.
type DedupStore interface {
	// Claim returns true if key was newly claimed, or false if already claimed.
	Claim(ctx context.Context, key string, ttl time.Duration) (bool, error)
	// Release deletes key so a failed handler delivery can be retried.
	Release(ctx context.Context, key string) error
}

// CompletionDedupStore is an optional extension of DedupStore that allows checking
// whether a completion key already exists without creating a claim prior to callback
// execution. Stores implementing this interface avoid probing via Claim+Release.
type CompletionDedupStore interface {
	DedupStore
	// IsClaimed reports whether key is currently active (unexpired) in the store.
	IsClaimed(ctx context.Context, key string) (bool, error)
}

type dedupEntry struct {
	key       string
	expiresAt time.Time
	index     int
}

type dedupExpiryHeap []*dedupEntry

func (h dedupExpiryHeap) Len() int           { return len(h) }
func (h dedupExpiryHeap) Less(i, j int) bool { return h[i].expiresAt.Before(h[j].expiresAt) }
func (h dedupExpiryHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index = i
	h[j].index = j
}
func (h *dedupExpiryHeap) Push(x any) {
	e := x.(*dedupEntry)
	e.index = len(*h)
	*h = append(*h, e)
}
func (h *dedupExpiryHeap) Pop() any {
	old := *h
	n := len(old)
	e := old[n-1]
	old[n-1] = nil
	e.index = -1
	*h = old[:n-1]
	return e
}

const maxIncrementalEvictions = 64

// MemoryDedupStore is a thread-safe in-memory DedupStore (and CompletionDedupStore)
// with incremental min-heap TTL eviction that avoids full-map lock stalls.
type MemoryDedupStore struct {
	mu      sync.Mutex
	entries map[string]*dedupEntry
	expiry  dedupExpiryHeap
	nowFn   func() time.Time
}

// NewMemoryDedupStore creates an in-memory webhook deduplication store.
func NewMemoryDedupStore() *MemoryDedupStore {
	return &MemoryDedupStore{entries: make(map[string]*dedupEntry)}
}

// NewMemoryDedupStoreWithClock creates an in-memory webhook deduplication store
// using a custom clock function (useful for deterministic testing).
func NewMemoryDedupStoreWithClock(now func() time.Time) *MemoryDedupStore {
	return &MemoryDedupStore{
		entries: make(map[string]*dedupEntry),
		nowFn:   now,
	}
}

func (s *MemoryDedupStore) now() time.Time {
	if s.nowFn != nil {
		return s.nowFn().UTC()
	}
	return time.Now().UTC()
}

func (s *MemoryDedupStore) evictExpiredLocked(now time.Time, limit int) {
	for i := 0; i < limit && len(s.expiry) > 0; i++ {
		if now.Before(s.expiry[0].expiresAt) {
			break
		}
		e := heap.Pop(&s.expiry).(*dedupEntry)
		delete(s.entries, e.key)
	}
}

func (s *MemoryDedupStore) Claim(_ context.Context, key string, ttl time.Duration) (bool, error) {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.entries == nil {
		s.entries = make(map[string]*dedupEntry)
	}
	s.evictExpiredLocked(now, maxIncrementalEvictions)
	if e, exists := s.entries[key]; exists {
		if now.Before(e.expiresAt) {
			return false, nil
		}
		e.expiresAt = now.Add(ttl)
		heap.Fix(&s.expiry, e.index)
		return true, nil
	}
	e := &dedupEntry{
		key:       key,
		expiresAt: now.Add(ttl),
	}
	s.entries[key] = e
	heap.Push(&s.expiry, e)
	return true, nil
}

// IsClaimed reports whether key is currently active (unexpired) in the store.
func (s *MemoryDedupStore) IsClaimed(_ context.Context, key string) (bool, error) {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.entries == nil {
		return false, nil
	}
	e, exists := s.entries[key]
	if !exists {
		return false, nil
	}
	if !now.Before(e.expiresAt) {
		heap.Remove(&s.expiry, e.index)
		delete(s.entries, key)
		return false, nil
	}
	return true, nil
}

func (s *MemoryDedupStore) Release(_ context.Context, key string) error {
	s.mu.Lock()
	if e, exists := s.entries[key]; exists {
		heap.Remove(&s.expiry, e.index)
		delete(s.entries, key)
	}
	s.mu.Unlock()
	return nil
}

// WebhookSecretState classifies a Polar webhook secret without revealing it.
type WebhookSecretState string

const (
	WebhookSecretConfigured   WebhookSecretState = "configured"
	WebhookSecretMalformed    WebhookSecretState = "malformed"
	WebhookSecretUnconfigured WebhookSecretState = "unconfigured"
)

// ClassifyWebhookSecret inspects secret format without exposing secret material.
func ClassifyWebhookSecret(secret string) WebhookSecretState {
	trimmed := strings.TrimSpace(secret)
	if trimmed == "" {
		return WebhookSecretUnconfigured
	}
	if strings.ContainsAny(trimmed, " \t\r\n") {
		return WebhookSecretMalformed
	}
	if strings.HasPrefix(trimmed, "whsec_") {
		encoded := strings.TrimPrefix(trimmed, "whsec_")
		if encoded == "" {
			return WebhookSecretMalformed
		}
		if _, err := decodeBase64Flexible(encoded); err != nil {
			return WebhookSecretMalformed
		}
	}
	return WebhookSecretConfigured
}

func decodeBase64Flexible(encoded string) ([]byte, error) {
	if decoded, err := base64.StdEncoding.DecodeString(encoded); err == nil && len(decoded) > 0 {
		return decoded, nil
	}
	if decoded, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(encoded, "=")); err == nil && len(decoded) > 0 {
		return decoded, nil
	}
	return nil, ErrWebhookUnconfigured
}

// DecodeWebhookSecret strictly decodes a Standard Webhooks (`whsec_<base64>`)
// or Polar raw (`polar_whs_...`) secret. Rejects empty secrets and invalid base64.
func DecodeWebhookSecret(secret string) ([]byte, error) {
	trimmed := strings.TrimSpace(secret)
	if trimmed == "" {
		return nil, ErrWebhookUnconfigured
	}
	var key []byte
	if strings.HasPrefix(trimmed, "whsec_") {
		encoded := strings.TrimSpace(strings.TrimPrefix(trimmed, "whsec_"))
		if encoded == "" {
			return nil, ErrWebhookUnconfigured
		}
		decoded, err := decodeBase64Flexible(encoded)
		if err != nil || len(decoded) == 0 {
			return nil, ErrWebhookUnconfigured
		}
		key = decoded
	} else {
		key = []byte(trimmed)
	}
	if len(key) == 0 {
		return nil, ErrWebhookUnconfigured
	}
	return key, nil
}

const (
	// MaxWebhookSignatureParts caps the number of space-separated signature entries
	// parsed from a single webhook-signature header to prevent CPU DoS.
	MaxWebhookSignatureParts = 8
	maxWebhookSignatureBytes = 4096
)

// CandidateWebhookKeys returns all valid HMAC key derivations for a single secret.
//
// For Standard Webhooks `whsec_<base64>` secrets, the base64 suffix MUST be valid
// and non-empty (malformed `whsec_` secrets fail closed instead of falling back to
// raw bytes). For valid `whsec_` secrets, both the base64-decoded bytes and the
// legacy Polar SDK raw UTF-8 secret bytes are returned for backwards compatibility
// across Polar SDK versions. When strict Standard Webhooks verification without
// legacy raw-key fallback is desired, use DecodeWebhookSecret or set
// Config.DisableLegacyRawKeyFallback.
func CandidateWebhookKeys(secret string) ([][]byte, error) {
	trimmed := strings.TrimSpace(secret)
	if trimmed == "" || strings.ContainsAny(trimmed, " \t\r\n") {
		return nil, ErrWebhookUnconfigured
	}
	keys := make([][]byte, 0, 2)
	if strings.HasPrefix(trimmed, "whsec_") {
		encoded := strings.TrimPrefix(trimmed, "whsec_")
		if encoded == "" {
			return nil, ErrWebhookUnconfigured
		}
		decoded, err := decodeBase64Flexible(encoded)
		if err != nil || len(decoded) == 0 {
			return nil, ErrWebhookUnconfigured
		}
		keys = append(keys, decoded)
		// Legacy Polar SDK compatibility fallback: raw UTF-8 bytes of the valid whsec_... string.
		keys = append(keys, []byte(trimmed))
		return keys, nil
	}
	// Raw UTF-8 secret (e.g. polar_whs_...). Only append base64 decode fallback when
	// the secret is strictly canonical base64 and differs from raw bytes.
	keys = append(keys, []byte(trimmed))
	if !strings.HasPrefix(trimmed, "polar_whs_") {
		if decoded, err := base64.StdEncoding.DecodeString(trimmed); err == nil && len(decoded) > 0 {
			keys = append(keys, decoded)
		}
	}
	return keys, nil
}

func signRawTimestamp(key []byte, webhookID, timestampRaw string, body []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(webhookID))
	mac.Write([]byte("."))
	mac.Write([]byte(timestampRaw))
	mac.Write([]byte("."))
	mac.Write(body)
	return "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// SignStandardWebhook signs a webhook payload using Standard Webhooks
// (`v1,<base64-hmac-sha256>`).
func SignStandardWebhook(secret, webhookID string, timestamp int64, body []byte) (string, error) {
	key, err := DecodeWebhookSecret(secret)
	if err != nil {
		return "", err
	}
	return signRawTimestamp(key, webhookID, strconv.FormatInt(timestamp, 10), body), nil
}

// SignStandardWebhookRaw signs a webhook payload using the raw UTF-8 bytes of
// secret (matching legacy Polar SDK signing behavior).
func SignStandardWebhookRaw(secret, webhookID string, timestamp int64, body []byte) (string, error) {
	trimmed := strings.TrimSpace(secret)
	if trimmed == "" {
		return "", ErrWebhookUnconfigured
	}
	return signRawTimestamp([]byte(trimmed), webhookID, strconv.FormatInt(timestamp, 10), body), nil
}

// VerifyStandardWebhook verifies a Standard Webhooks signature header against
// the exact raw body, checking replay tolerance and constant-time equality across
// space-separated `v1,<sig>` entries. Supports both `whsec_` base64-decoded keys
// AND legacy raw UTF-8 secret fallback. Returns the verified Unix timestamp.
func VerifyStandardWebhook(
	secret, webhookID, timestampHeader, signatureHeader string,
	body []byte,
	nowUnix, toleranceSecs int64,
) (int64, error) {
	return VerifyStandardWebhookWithSecrets([]string{secret}, webhookID, timestampHeader, signatureHeader, body, nowUnix, toleranceSecs)
}

// VerifyStandardWebhookWithSecrets verifies a Standard Webhooks signature against
// one or more configured secrets (e.g. primary + secondary rotation secret), trying
// both `whsec_` base64-decoded and legacy raw UTF-8 key derivations for each secret.
func VerifyStandardWebhookWithSecrets(
	secrets []string,
	webhookID, timestampHeader, signatureHeader string,
	body []byte,
	nowUnix, toleranceSecs int64,
) (int64, error) {
	return verifyStandardWebhookWithSecrets(secrets, webhookID, timestampHeader, signatureHeader, body, nowUnix, toleranceSecs, false)
}

func verifyStandardWebhookWithSecrets(
	secrets []string,
	webhookID, timestampHeader, signatureHeader string,
	body []byte,
	nowUnix, toleranceSecs int64,
	disableLegacyRawFallback bool,
) (int64, error) {
	if strings.TrimSpace(webhookID) == "" || strings.TrimSpace(timestampHeader) == "" || strings.TrimSpace(signatureHeader) == "" {
		return 0, ErrWebhookMissingHeaders
	}
	if len(signatureHeader) > maxWebhookSignatureBytes {
		return 0, ErrWebhookInvalidSignature
	}
	if toleranceSecs < MinWebhookToleranceSeconds || toleranceSecs > MaxWebhookToleranceSeconds {
		return 0, ErrWebhookUnconfigured
	}

	tsRaw := strings.TrimSpace(timestampHeader)
	ts, err := strconv.ParseInt(tsRaw, 10, 64)
	if err != nil {
		return 0, ErrWebhookInvalidTimestamp
	}

	diff := absDiffInt64(nowUnix, ts)
	if diff > uint64(toleranceSecs) {
		return 0, ErrWebhookInvalidTimestamp
	}

	sigParts := strings.Fields(signatureHeader)
	if len(sigParts) == 0 {
		return 0, ErrWebhookMissingHeaders
	}
	if len(sigParts) > MaxWebhookSignatureParts {
		return 0, ErrWebhookInvalidSignature
	}

	var allKeys [][]byte
	for _, s := range secrets {
		if strings.TrimSpace(s) == "" {
			continue
		}
		if disableLegacyRawFallback {
			if key, err := DecodeWebhookSecret(s); err == nil {
				allKeys = append(allKeys, key)
			}
			continue
		}
		if cand, err := CandidateWebhookKeys(s); err == nil {
			allKeys = append(allKeys, cand...)
		}
	}
	if len(allKeys) == 0 {
		return 0, ErrWebhookUnconfigured
	}

	for _, key := range allKeys {
		expected := signRawTimestamp(key, webhookID, tsRaw, body)
		expectedSig := []byte(strings.TrimPrefix(expected, "v1,"))
		for _, part := range sigParts {
			if !strings.HasPrefix(part, "v1,") {
				continue
			}
			candidate := []byte(strings.TrimPrefix(part, "v1,"))
			if hmac.Equal(candidate, expectedSig) {
				return ts, nil
			}
		}
	}
	return 0, ErrWebhookInvalidSignature
}

// ParseWebhookEvent parses a verified Polar JSON envelope into a WebhookEvent.
func ParseWebhookEvent(webhookID string, webhookTimestamp int64, body []byte) (*WebhookEvent, error) {
	var envelope struct {
		Type      string          `json:"type"`
		Timestamp json.RawMessage `json:"timestamp"`
		Data      json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil || strings.TrimSpace(envelope.Type) == "" {
		return nil, ErrWebhookInvalidPayload
	}

	ev := &WebhookEvent{
		WebhookID:        webhookID,
		WebhookTimestamp: webhookTimestamp,
		Timestamp:        parseEnvelopeTimestamp(envelope.Timestamp),
		Type:             envelope.Type,
		Data:             envelope.Data,
	}

	switch envelope.Type {
	case "order.paid":
		var raw struct {
			ID             string         `json:"id"`
			Amount         *int64         `json:"amount"`
			TotalAmount    *int64         `json:"total_amount"`
			NetAmount      *int64         `json:"net_amount"`
			Currency       string         `json:"currency"`
			CustomerID     string         `json:"customer_id"`
			ProductID      string         `json:"product_id"`
			CheckoutID     string         `json:"checkout_id"`
			SubscriptionID string         `json:"subscription_id"`
			BillingReason  string         `json:"billing_reason"`
			Seats          *int           `json:"seats"`
			Metadata       map[string]any `json:"metadata"`
			Customer       *OrderCustomer `json:"customer"`
		}
		if err := json.Unmarshal(envelope.Data, &raw); err != nil || strings.TrimSpace(raw.ID) == "" || strings.TrimSpace(raw.Currency) == "" {
			return nil, ErrWebhookInvalidEventData
		}
		if raw.NetAmount == nil && raw.Amount == nil && raw.TotalAmount == nil {
			return nil, ErrWebhookInvalidEventData
		}
		paid := &OrderPaidEvent{
			OrderID:        strings.TrimSpace(raw.ID),
			CustomerID:     strings.TrimSpace(raw.CustomerID),
			ProductID:      strings.TrimSpace(raw.ProductID),
			CheckoutID:     strings.TrimSpace(raw.CheckoutID),
			SubscriptionID: strings.TrimSpace(raw.SubscriptionID),
			BillingReason:  strings.TrimSpace(raw.BillingReason),
			Currency:       strings.TrimSpace(raw.Currency),
			Seats:          raw.Seats,
			Metadata:       raw.Metadata,
		}
		if raw.Amount != nil {
			paid.Amount = *raw.Amount
			paid.hasAmount = true
		}
		if raw.NetAmount != nil {
			paid.NetAmount = *raw.NetAmount
			paid.hasNetAmount = true
		}
		if raw.TotalAmount != nil {
			paid.TotalAmount = *raw.TotalAmount
			paid.hasTotalAmount = true
		}
		if raw.Customer != nil {
			paid.ExternalCustomerID = strings.TrimSpace(raw.Customer.ExternalID)
			paid.CustomerEmail = strings.TrimSpace(raw.Customer.Email)
		}
		ev.OrderPaid = paid

	case "order.refunded":
		var raw struct {
			ID             string         `json:"id"`
			RefundedAmount *int64         `json:"refunded_amount"`
			Currency       string         `json:"currency"`
			CustomerID     string         `json:"customer_id"`
			ProductID      string         `json:"product_id"`
			Metadata       map[string]any `json:"metadata"`
		}
		if err := json.Unmarshal(envelope.Data, &raw); err != nil || strings.TrimSpace(raw.ID) == "" || strings.TrimSpace(raw.Currency) == "" {
			return nil, ErrWebhookInvalidEventData
		}
		if raw.RefundedAmount == nil {
			return nil, ErrWebhookInvalidEventData
		}
		ev.OrderRefunded = &OrderRefundedEvent{
			OrderID:             strings.TrimSpace(raw.ID),
			CustomerID:          strings.TrimSpace(raw.CustomerID),
			ProductID:           strings.TrimSpace(raw.ProductID),
			TotalRefundedAmount: *raw.RefundedAmount,
			Currency:            strings.TrimSpace(raw.Currency),
			Metadata:            raw.Metadata,
		}

	case "customer.state_changed":
		var state CustomerState
		if err := json.Unmarshal(envelope.Data, &state); err != nil || strings.TrimSpace(state.ID) == "" {
			return nil, ErrWebhookInvalidEventData
		}
		ev.CustomerStateChanged = &CustomerStateChangedEvent{State: state}

	case "subscription.created", "subscription.updated", "subscription.active", "subscription.past_due", "subscription.uncanceled", "subscription.canceled", "subscription.revoked":
		var raw struct {
			ID                string         `json:"id"`
			Status            string         `json:"status"`
			CustomerID        string         `json:"customer_id"`
			ProductID         string         `json:"product_id"`
			CheckoutID        string         `json:"checkout_id"`
			CancelAtPeriodEnd bool           `json:"cancel_at_period_end"`
			CurrentPeriodEnd  *time.Time     `json:"current_period_end"`
			ModifiedAt        *time.Time     `json:"modified_at"`
			TrialStart        *time.Time     `json:"trial_start"`
			TrialEnd          *time.Time     `json:"trial_end"`
			Seats             *int           `json:"seats"`
			Metadata          map[string]any `json:"metadata"`
			Customer          *OrderCustomer `json:"customer"`
		}
		if err := json.Unmarshal(envelope.Data, &raw); err != nil || strings.TrimSpace(raw.ID) == "" {
			return nil, ErrWebhookInvalidEventData
		}
		sub := &SubscriptionEvent{
			SubscriptionID:    strings.TrimSpace(raw.ID),
			Status:            strings.TrimSpace(raw.Status),
			CustomerID:        strings.TrimSpace(raw.CustomerID),
			ProductID:         strings.TrimSpace(raw.ProductID),
			CheckoutID:        strings.TrimSpace(raw.CheckoutID),
			CancelAtPeriodEnd: raw.CancelAtPeriodEnd,
			CurrentPeriodEnd:  raw.CurrentPeriodEnd,
			ModifiedAt:        raw.ModifiedAt,
			TrialStart:        raw.TrialStart,
			TrialEnd:          raw.TrialEnd,
			Seats:             raw.Seats,
			Metadata:          raw.Metadata,
		}
		if raw.Customer != nil {
			sub.ExternalCustomerID = strings.TrimSpace(raw.Customer.ExternalID)
		}
		ev.Subscription = sub
	}

	return ev, nil
}

// NewWebhookHandler returns a Laravel web.Handler verifying Polar Standard
// Webhooks signatures, suppressing duplicates atomically, and invoking onEvent.
func NewWebhookHandler(cfg Config, dedup DedupStore, onEvent WebhookCallback) web.Handler {
	if dedup == nil {
		dedup = NewMemoryDedupStore()
	}
	return func(r *web.Request) *web.Response {
		status, payload, err := ProcessWebhookRequest(r.Context(), cfg, dedup, r.Request, time.Now().UTC(), onEvent)
		if err != nil {
			if we, ok := err.(WebhookError); ok {
				return web.JSON(map[string]any{"error": we.Message}).WithStatus(we.Code)
			}
			return web.Fail(err)
		}
		return web.JSON(payload).WithStatus(status)
	}
}

// ProcessWebhookRequest verifies headers, timestamp, signature, payload, and
// deduplication for a standard *http.Request, invoking onEvent on new deliveries.
func ProcessWebhookRequest(
	ctx context.Context,
	cfg Config,
	dedup DedupStore,
	r *http.Request,
	now time.Time,
	onEvent WebhookCallback,
) (int, map[string]any, error) {
	if !cfg.Enabled {
		return 0, nil, ErrWebhookDisabled
	}
	env, err := cfg.Environment()
	if err != nil {
		return 0, nil, ErrWebhookUnconfigured
	}
	tolerance, err := cfg.ToleranceSeconds()
	if err != nil {
		return 0, nil, ErrWebhookUnconfigured
	}
	secrets := cfg.WebhookSecrets()
	if len(secrets) == 0 {
		return 0, nil, ErrWebhookUnconfigured
	}

	webhookID := strings.TrimSpace(r.Header.Get("webhook-id"))
	tsHeader := r.Header.Get("webhook-timestamp")
	sigHeader := r.Header.Get("webhook-signature")
	if webhookID == "" || strings.TrimSpace(tsHeader) == "" || strings.TrimSpace(sigHeader) == "" {
		return 0, nil, ErrWebhookMissingHeaders
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		return 0, nil, ErrWebhookInvalidPayload
	}

	verifiedTS, err := verifyStandardWebhookWithSecrets(secrets, webhookID, tsHeader, sigHeader, body, now.Unix(), tolerance, cfg.DisableLegacyRawKeyFallback)
	if err != nil {
		return 0, nil, err
	}

	event, err := ParseWebhookEvent(webhookID, verifiedTS, body)
	if err != nil {
		return 0, nil, err
	}

	dedupKey := fmt.Sprintf("polar:webhook:%s:%s", env, webhookID)
	inflightKey := dedupKey + ":inflight"
	dedupTTL := cfg.DedupTTL()
	minTTL := time.Duration(2*tolerance+1) * time.Second
	if dedupTTL < minTTL {
		dedupTTL = minTTL
	}

	baseCtx := ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}

	inflightReleased := true
	releaseInflight := func() error {
		if inflightReleased || dedup == nil {
			return nil
		}
		inflightReleased = true
		return releaseKeyWithRetry(baseCtx, dedup, inflightKey)
	}
	defer func() {
		if !inflightReleased {
			_ = releaseInflight()
		}
	}()

	if dedup != nil {
		inflightTTL := min(dedupTTL, 5*time.Minute)
		if inflightTTL < time.Second {
			inflightTTL = time.Second
		}
		inflightClaimed, err := dedup.Claim(ctx, inflightKey, inflightTTL)
		if err != nil {
			return 0, nil, err
		}
		if !inflightClaimed {
			return 0, nil, ErrWebhookInProgress
		}
		inflightReleased = false

		alreadyCompleted, err := checkWebhookCompleted(ctx, baseCtx, dedup, dedupKey, min(inflightTTL, 30*time.Second))
		if err != nil {
			relErr := releaseInflight()
			return 0, nil, errors.Join(err, relErr)
		}
		if alreadyCompleted {
			_ = releaseInflight()
			return http.StatusOK, map[string]any{"received": true, "duplicate": true}, nil
		}
	}

	ackStatus := http.StatusOK
	ackResp := map[string]any{"received": true}
	if onEvent != nil {
		if err := onEvent(ctx, event); err != nil {
			if errors.Is(err, ErrWebhookIgnored) {
				ackStatus = http.StatusAccepted
				ackResp = map[string]any{"received": true, "ignored": true}
				if reason := ignoredWebhookReason(err); reason != "" {
					ackResp["reason"] = reason
				}
			} else {
				relErr := releaseInflight()
				return 0, nil, errors.Join(err, relErr)
			}
		}
	}

	if dedup != nil {
		compCtx, cancel := context.WithTimeout(context.WithoutCancel(baseCtx), 5*time.Second)
		_, claimErr := dedup.Claim(compCtx, dedupKey, dedupTTL)
		cancel()
		relErr := releaseInflight()
		if claimErr != nil {
			return 0, nil, errors.Join(claimErr, relErr)
		}
	}

	return ackStatus, ackResp, nil
}

func checkWebhookCompleted(ctx, baseCtx context.Context, dedup DedupStore, dedupKey string, probeTTL time.Duration) (bool, error) {
	if cs, ok := dedup.(CompletionDedupStore); ok {
		return cs.IsClaimed(ctx, dedupKey)
	}
	if probeTTL < time.Second {
		probeTTL = time.Second
	}
	claimed, err := dedup.Claim(ctx, dedupKey, probeTTL)
	if err != nil {
		return false, err
	}
	if !claimed {
		return true, nil
	}
	if err := releaseKeyWithRetry(baseCtx, dedup, dedupKey); err != nil {
		return false, err
	}
	return false, nil
}

func releaseKeyWithRetry(baseCtx context.Context, dedup DedupStore, key string) error {
	relCtx, cancel := context.WithTimeout(context.WithoutCancel(baseCtx), 5*time.Second)
	defer cancel()
	var lastErr error
	backoffs := [...]time.Duration{5 * time.Millisecond, 15 * time.Millisecond}
	for attempt := 0; attempt <= len(backoffs); attempt++ {
		lastErr = dedup.Release(relCtx, key)
		if lastErr == nil {
			return nil
		}
		if attempt < len(backoffs) {
			timer := time.NewTimer(backoffs[attempt])
			select {
			case <-relCtx.Done():
				timer.Stop()
				return lastErr
			case <-timer.C:
			}
		}
	}
	return lastErr
}

func ignoredWebhookReason(err error) string {
	var ignVal IgnoredWebhookError
	if errors.As(err, &ignVal) {
		if r := strings.TrimSpace(ignVal.Reason); r != "" {
			return r
		}
	}
	var ignPtr *IgnoredWebhookError
	if errors.As(err, &ignPtr) && ignPtr != nil {
		if r := strings.TrimSpace(ignPtr.Reason); r != "" {
			return r
		}
	}
	return ""
}

func parseEnvelopeTimestamp(raw json.RawMessage) *time.Time {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	var str string
	if err := json.Unmarshal(raw, &str); err == nil {
		str = strings.TrimSpace(str)
		if str == "" {
			return nil
		}
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
			if t, err := time.Parse(layout, str); err == nil {
				u := t.UTC()
				return &u
			}
		}
		if secs, err := strconv.ParseInt(str, 10, 64); err == nil && secs > 0 {
			u := time.Unix(secs, 0).UTC()
			return &u
		}
		return nil
	}
	var unixSecs int64
	if err := json.Unmarshal(raw, &unixSecs); err == nil && unixSecs > 0 {
		u := time.Unix(unixSecs, 0).UTC()
		return &u
	}
	return nil
}

func absDiffInt64(a, b int64) uint64 {
	if a >= b {
		return uint64(a - b)
	}
	return uint64(b - a)
}
