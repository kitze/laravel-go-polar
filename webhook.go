package polar

import (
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
	Currency           string         `json:"currency"`
	Seats              *int           `json:"seats,omitempty"`
	Metadata           map[string]any `json:"metadata,omitempty"`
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

// MemoryDedupStore is a thread-safe in-memory DedupStore with TTL eviction.
type MemoryDedupStore struct {
	mu        sync.Mutex
	entries   map[string]time.Time
	lastSweep time.Time
}

// NewMemoryDedupStore creates an in-memory webhook deduplication store.
func NewMemoryDedupStore() *MemoryDedupStore {
	return &MemoryDedupStore{entries: make(map[string]time.Time)}
}

func (s *MemoryDedupStore) Claim(_ context.Context, key string, ttl time.Duration) (bool, error) {
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.entries == nil {
		s.entries = make(map[string]time.Time)
	}
	if len(s.entries) > 0 && (s.lastSweep.IsZero() || now.Sub(s.lastSweep) >= time.Minute) {
		for k, exp := range s.entries {
			if !now.Before(exp) {
				delete(s.entries, k)
			}
		}
		s.lastSweep = now
	}
	if exp, exists := s.entries[key]; exists && now.Before(exp) {
		return false, nil
	}
	s.entries[key] = now.Add(ttl)
	return true, nil
}

func (s *MemoryDedupStore) Release(_ context.Context, key string) error {
	s.mu.Lock()
	delete(s.entries, key)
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
		Type string          `json:"type"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil || strings.TrimSpace(envelope.Type) == "" {
		return nil, ErrWebhookInvalidPayload
	}

	ev := &WebhookEvent{
		WebhookID:        webhookID,
		WebhookTimestamp: webhookTimestamp,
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
		amount, ok := firstInt64(raw.TotalAmount, raw.Amount, raw.NetAmount)
		if !ok {
			return nil, ErrWebhookInvalidEventData
		}
		var netAmt int64
		if raw.NetAmount != nil {
			netAmt = *raw.NetAmount
		}
		paid := &OrderPaidEvent{
			OrderID:        strings.TrimSpace(raw.ID),
			CustomerID:     strings.TrimSpace(raw.CustomerID),
			ProductID:      strings.TrimSpace(raw.ProductID),
			CheckoutID:     strings.TrimSpace(raw.CheckoutID),
			SubscriptionID: strings.TrimSpace(raw.SubscriptionID),
			BillingReason:  strings.TrimSpace(raw.BillingReason),
			Amount:         amount,
			NetAmount:      netAmt,
			Currency:       strings.TrimSpace(raw.Currency),
			Seats:          raw.Seats,
			Metadata:       raw.Metadata,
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
	releaseKey := func(key string) {
		baseCtx := ctx
		if baseCtx == nil {
			baseCtx = context.Background()
		}
		relCtx, cancel := context.WithTimeout(context.WithoutCancel(baseCtx), 5*time.Second)
		defer cancel()
		_ = dedup.Release(relCtx, key)
	}

	completed := false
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
		defer releaseKey(inflightKey)

		claimed, err := dedup.Claim(ctx, dedupKey, dedupTTL)
		if err != nil {
			return 0, nil, err
		}
		if !claimed {
			return http.StatusOK, map[string]any{"received": true, "duplicate": true}, nil
		}
		defer func() {
			if !completed {
				releaseKey(dedupKey)
			}
		}()
	}

	if onEvent != nil {
		if err := onEvent(ctx, event); err != nil {
			if errors.Is(err, ErrWebhookIgnored) {
				completed = true
				resp := map[string]any{"received": true, "ignored": true}
				var ignErr IgnoredWebhookError
				if errors.As(err, &ignErr) && ignErr.Reason != "" {
					resp["reason"] = ignErr.Reason
				}
				return http.StatusAccepted, resp, nil
			}
			return 0, nil, err
		}
	}
	completed = true

	return http.StatusOK, map[string]any{"received": true}, nil
}

func absDiffInt64(a, b int64) uint64 {
	if a >= b {
		return uint64(a - b)
	}
	return uint64(b - a)
}

func firstInt64(ptrs ...*int64) (int64, bool) {
	for _, p := range ptrs {
		if p != nil {
			return *p, true
		}
	}
	return 0, false
}
