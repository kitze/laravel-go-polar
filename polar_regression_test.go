package polar_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kitze/laravel-go-polar"
)

type crashSimStore struct {
	mu      sync.Mutex
	now     time.Time
	entries map[string]time.Time
}

func newCrashSimStore(start time.Time) *crashSimStore {
	return &crashSimStore{
		now:     start,
		entries: make(map[string]time.Time),
	}
}

func (s *crashSimStore) advance(d time.Duration) {
	s.mu.Lock()
	s.now = s.now.Add(d)
	s.mu.Unlock()
}

func (s *crashSimStore) Claim(_ context.Context, key string, ttl time.Duration) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if exp, ok := s.entries[key]; ok && s.now.Before(exp) {
		return false, nil
	}
	s.entries[key] = s.now.Add(ttl)
	return true, nil
}

func (s *crashSimStore) Release(_ context.Context, key string) error {
	s.mu.Lock()
	delete(s.entries, key)
	s.mu.Unlock()
	return nil
}

type crashSimCompletionStore struct {
	*crashSimStore
}

func (s *crashSimCompletionStore) IsClaimed(_ context.Context, key string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.entries[key]
	return ok && s.now.Before(exp), nil
}

// failingReleaseStore fails Release calls for inflight keys after a configurable point.
type failingReleaseStore struct {
	*crashSimCompletionStore
	releaseErr error
	failAll    bool
}

func (s *failingReleaseStore) Release(ctx context.Context, key string) error {
	if s.failAll {
		return s.releaseErr
	}
	return s.crashSimCompletionStore.Release(ctx, key)
}

func makeSignedWebhookReq(t *testing.T, secret, webhookID string, ts int64, body []byte) *http.Request {
	t.Helper()
	sig, err := polar.SignStandardWebhook(secret, webhookID, ts, body)
	if err != nil {
		t.Fatalf("SignStandardWebhook: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/webhooks/polar", bytes.NewReader(body))
	req.Header.Set("webhook-id", webhookID)
	req.Header.Set("webhook-timestamp", strconv.FormatInt(ts, 10))
	req.Header.Set("webhook-signature", sig)
	return req
}

func TestWebhookCrashRecoveryAfterInflightLeaseExpires(t *testing.T) {
	t.Parallel()

	secret := "polar_whs_crash_recovery_secret"
	start := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	cfg := polar.Config{
		Enabled:              true,
		Env:                  "sandbox",
		WebhookSecretSandbox: secret,
	}
	body := []byte(`{"type":"order.paid","data":{"id":"ord_crash","net_amount":2500,"currency":"usd"}}`)

	for _, tc := range []struct {
		name     string
		newStore func() (*crashSimStore, polar.DedupStore)
	}{
		{
			name: "CompletionDedupStore",
			newStore: func() (*crashSimStore, polar.DedupStore) {
				base := newCrashSimStore(start)
				return base, &crashSimCompletionStore{crashSimStore: base}
			},
		},
		{
			name: "LegacyDedupStore",
			newStore: func() (*crashSimStore, polar.DedupStore) {
				base := newCrashSimStore(start)
				return base, base
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			base, store := tc.newStore()

			// Simulate a worker starting processing and crashing (SIGKILL) mid-callback:
			// capture store snapshot inside callback before deferred cleanup can run.
			var crashedSnapshot map[string]time.Time
			_, _, _ = polar.ProcessWebhookRequest(context.Background(), cfg, store, makeSignedWebhookReq(t, secret, "wh_crash_1", start.Unix(), body), start, func(context.Context, *polar.WebhookEvent) error {
				base.mu.Lock()
				crashedSnapshot = make(map[string]time.Time, len(base.entries))
				for k, v := range base.entries {
					crashedSnapshot[k] = v
				}
				base.mu.Unlock()
				return errors.New("abort")
			})

			// Restore exact crashed store state (no deferred Release ever ran).
			base.mu.Lock()
			base.entries = crashedSnapshot
			base.mu.Unlock()

			// Immediately after crash, concurrent delivery sees ErrWebhookInProgress (503).
			_, _, err := polar.ProcessWebhookRequest(context.Background(), cfg, store, makeSignedWebhookReq(t, secret, "wh_crash_1", start.Unix(), body), start, func(context.Context, *polar.WebhookEvent) error {
				t.Error("callback must not run while inflight lease is still active")
				return nil
			})
			if !errors.Is(err, polar.ErrWebhookInProgress) {
				t.Fatalf("expected ErrWebhookInProgress during active lease, got %v", err)
			}

			// Advance store clock past the 5-minute inflight lease; completion claim must NOT exist.
			base.advance(6 * time.Minute)

			ran := false
			retryNow := start.Add(6 * time.Minute)
			status, payload, err := polar.ProcessWebhookRequest(context.Background(), cfg, store, makeSignedWebhookReq(t, secret, "wh_crash_1", retryNow.Unix(), body), retryNow, func(context.Context, *polar.WebhookEvent) error {
				ran = true
				return nil
			})
			if err != nil || status != http.StatusOK || !ran || payload["duplicate"] == true {
				t.Fatalf("post-crash retry = (%d, %+v, %v, ran=%v), want 200 ran=true non-duplicate", status, payload, err, ran)
			}

			// Subsequent delivery after real completion IS deduplicated.
			ranAgain := false
			status2, payload2, err2 := polar.ProcessWebhookRequest(context.Background(), cfg, store, makeSignedWebhookReq(t, secret, "wh_crash_1", retryNow.Unix(), body), retryNow, func(context.Context, *polar.WebhookEvent) error {
				ranAgain = true
				return nil
			})
			if err2 != nil || status2 != http.StatusOK || ranAgain || payload2["duplicate"] != true {
				t.Fatalf("post-completion duplicate = (%d, %+v, %v, ran=%v), want 200 duplicate=true", status2, payload2, err2, ranAgain)
			}
		})
	}
}

func TestWebhookReleaseFailureIsObservableAndRecoverable(t *testing.T) {
	t.Parallel()

	secret := "polar_whs_release_fail_secret"
	start := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	cfg := polar.Config{
		Enabled:              true,
		Env:                  "sandbox",
		WebhookSecretSandbox: secret,
	}
	body := []byte(`{"type":"order.paid","data":{"id":"ord_rel","net_amount":1500,"currency":"usd"}}`)

	base := newCrashSimStore(start)
	cbErr := errors.New("callback db outage")
	relErr := errors.New("redis release unavailable")
	store := &failingReleaseStore{
		crashSimCompletionStore: &crashSimCompletionStore{crashSimStore: base},
		releaseErr:              relErr,
		failAll:                 true,
	}

	_, _, err := polar.ProcessWebhookRequest(context.Background(), cfg, store, makeSignedWebhookReq(t, secret, "wh_rel_1", start.Unix(), body), start, func(context.Context, *polar.WebhookEvent) error {
		return cbErr
	})
	if !errors.Is(err, cbErr) || !errors.Is(err, relErr) {
		t.Fatalf("expected joined callback + release error, got: %v", err)
	}

	// Once inflight lease expires and store recovers, retry MUST execute the callback (not duplicate).
	store.failAll = false
	base.advance(6 * time.Minute)
	retryNow := start.Add(6 * time.Minute)
	ran := false
	status, payload, err := polar.ProcessWebhookRequest(context.Background(), cfg, store, makeSignedWebhookReq(t, secret, "wh_rel_1", retryNow.Unix(), body), retryNow, func(context.Context, *polar.WebhookEvent) error {
		ran = true
		return nil
	})
	if err != nil || status != http.StatusOK || !ran || payload["duplicate"] == true {
		t.Fatalf("retry after release failure = (%d, %+v, %v, ran=%v), want 200 ran=true", status, payload, err, ran)
	}
}

func TestSubscriptionCursorUsesEnvelopeTimestampWhenModifiedAtAbsent(t *testing.T) {
	t.Parallel()

	earlierBiz := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	laterBiz := time.Date(2026, 12, 10, 10, 5, 0, 0, time.UTC)

	// Later business event delivered first at 10:05:05.
	laterBody := []byte(`{
		"type": "subscription.canceled",
		"timestamp": "2026-12-10T10:05:00Z",
		"data": {"id": "sub_1", "status": "canceled"}
	}`)
	evLater, err := polar.ParseWebhookEvent("wh_later", laterBiz.Add(5*time.Second).Unix(), laterBody)
	if err != nil {
		t.Fatalf("ParseWebhookEvent later: %v", err)
	}
	if evLater.Timestamp == nil || !evLater.Timestamp.Equal(laterBiz) {
		t.Fatalf("evLater.Timestamp = %v, want %v", evLater.Timestamp, laterBiz)
	}

	// Earlier business event delivered LATE at 10:15:00 (delivery time > laterBiz).
	earlierBody := []byte(`{
		"type": "subscription.active",
		"timestamp": "2026-12-10T10:00:00Z",
		"data": {"id": "sub_1", "status": "active"}
	}`)
	evEarlierLate, err := polar.ParseWebhookEvent("wh_earlier_late", laterBiz.Add(10*time.Minute).Unix(), earlierBody)
	if err != nil {
		t.Fatalf("ParseWebhookEvent earlier: %v", err)
	}
	if evEarlierLate.Timestamp == nil || !evEarlierLate.Timestamp.Equal(earlierBiz) {
		t.Fatalf("evEarlierLate.Timestamp = %v, want %v", evEarlierLate.Timestamp, earlierBiz)
	}

	curLater := polar.NewSubscriptionStateCursor(evLater)
	curEarlierLate := polar.NewSubscriptionStateCursor(evEarlierLate)
	if polar.ShouldApplySubscriptionEvent(curEarlierLate, curLater) {
		t.Fatalf("earlier business event delivered later must NOT regress newer subscription state: earlier=%+v later=%+v", curEarlierLate, curLater)
	}
}

func TestOrderEffectiveAmountParityBetweenRESTAndWebhook(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		dataJSON string
		want     int64
	}{
		{
			name:     "legacy amount before total_amount",
			dataJSON: `{"id":"ord_1","currency":"usd","amount":2500,"total_amount":2900}`,
			want:     2500,
		},
		{
			name:     "current net_amount before total_amount",
			dataJSON: `{"id":"ord_2","currency":"usd","net_amount":3500,"total_amount":4200}`,
			want:     3500,
		},
		{
			name:     "fallback total_amount only",
			dataJSON: `{"id":"ord_3","currency":"usd","total_amount":1900}`,
			want:     1900,
		},
		{
			name:     "explicit zero net_amount wins over non-zero fallback",
			dataJSON: `{"id":"ord_4","currency":"usd","net_amount":0,"amount":2500,"total_amount":2900}`,
			want:     0,
		},
		{
			name:     "explicit zero amount wins over non-zero total_amount",
			dataJSON: `{"id":"ord_5","currency":"usd","amount":0,"total_amount":2900}`,
			want:     0,
		},
		{
			name:     "all fields present selects net_amount",
			dataJSON: `{"id":"ord_6","currency":"usd","net_amount":2100,"amount":2500,"total_amount":2900}`,
			want:     2100,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var restOrder polar.Order
			if err := json.Unmarshal([]byte(tc.dataJSON), &restOrder); err != nil {
				t.Fatalf("json.Unmarshal Order: %v", err)
			}
			envelope := []byte(`{"type":"order.paid","data":` + tc.dataJSON + `}`)
			ev, err := polar.ParseWebhookEvent("wh_amt", 1760000000, envelope)
			if err != nil {
				t.Fatalf("ParseWebhookEvent: %v", err)
			}
			restAmt := restOrder.EffectiveAmount()
			whAmt := polar.OrderPaidEffectiveAmount(ev.OrderPaid)
			if restAmt != tc.want || whAmt != tc.want {
				t.Fatalf("REST=%d, Webhook=%d, want %d", restAmt, whAmt, tc.want)
			}
		})
	}
}

func TestCompareSubscriptionStateCursorsOrderingLaws(t *testing.T) {
	t.Parallel()

	t1 := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(5 * time.Minute)
	t3 := t1.Add(10 * time.Minute)

	cursors := []polar.SubscriptionStateCursor{
		{EventAt: t1, EventID: "e1", Rank: 70, Restriction: 2, LegacyBaseline: false},
		{EventAt: t2, EventID: "e2", Rank: 40, Restriction: 0, LegacyBaseline: true},
		{EventAt: t2, EventID: "e3", Rank: 60, Restriction: 0, LegacyBaseline: false},
		{EventAt: t3, EventID: "e4", Rank: 20, Restriction: 0, LegacyBaseline: true},
	}

	// Reflexivity
	for i, a := range cursors {
		if got := polar.CompareSubscriptionStateCursors(a, a); got != 0 {
			t.Fatalf("reflexivity failed for cursor[%d]: got %d", i, got)
		}
	}

	// Antisymmetry
	for i, a := range cursors {
		for j, b := range cursors {
			ab := polar.CompareSubscriptionStateCursors(a, b)
			ba := polar.CompareSubscriptionStateCursors(b, a)
			if ab != -ba {
				t.Fatalf("antisymmetry failed for (%d,%d): cmp(a,b)=%d cmp(b,a)=%d", i, j, ab, ba)
			}
		}
	}

	// Transitivity
	for i, a := range cursors {
		for j, b := range cursors {
			for k, c := range cursors {
				if polar.CompareSubscriptionStateCursors(a, b) > 0 && polar.CompareSubscriptionStateCursors(b, c) > 0 {
					if polar.CompareSubscriptionStateCursors(a, c) <= 0 {
						t.Fatalf("transitivity failed for (%d,%d,%d)", i, j, k)
					}
				}
			}
		}
	}

	// Migration behavior preserved in ShouldApplySubscriptionEvent:
	// older restrictive non-legacy cursor overrides newer non-restrictive legacy baseline.
	if !polar.ShouldApplySubscriptionEvent(cursors[0], cursors[1]) {
		t.Fatal("ShouldApplySubscriptionEvent must still allow restrictive non-legacy event to supersede legacy baseline")
	}
}

func TestClientRejectsEmptyNullMalformedAndOversizedResponses(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/subscriptions/empty200":
			w.WriteHeader(http.StatusOK)
		case "/subscriptions/no_content":
			w.WriteHeader(http.StatusNoContent)
		case "/subscriptions/null_body":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("null"))
		case "/subscriptions/bad_json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("{not-json"))
		case "/subscriptions/exact_limit":
			w.Header().Set("Content-Type", "application/json")
			prefix := `{"id":"sub_exact","status":"active","currency":"`
			suffix := `"}`
			pad := (4 << 20) - len(prefix) - len(suffix)
			_, _ = w.Write([]byte(prefix + strings.Repeat("a", pad) + suffix))
		case "/subscriptions/over_limit":
			w.Header().Set("Content-Type", "application/json")
			prefix := `{"id":"sub_over","status":"active","currency":"`
			suffix := `"}`
			pad := (4 << 20) - len(prefix) - len(suffix) + 1
			_, _ = w.Write([]byte(prefix + strings.Repeat("a", pad) + suffix))
		case "/subscriptions/over_limit_500":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(strings.Repeat("x", (4<<20)+10)))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := polar.NewClient(polar.Config{
		Enabled:            true,
		Env:                "sandbox",
		AccessTokenSandbox: "polar_oat_test",
		APIBaseURLOverride: srv.URL,
	})
	ctx := context.Background()

	for _, id := range []string{"empty200", "no_content", "null_body", "bad_json"} {
		sub, err := client.GetSubscription(ctx, id)
		var apiErr *polar.APIError
		if err == nil || sub != nil || !errors.As(err, &apiErr) || apiErr.Status != http.StatusBadGateway {
			t.Fatalf("GetSubscription(%q) = (%+v, %v), want 502 APIError", id, sub, err)
		}
	}

	// Exact 4 MiB boundary succeeds.
	subExact, err := client.GetSubscription(ctx, "exact_limit")
	if err != nil || subExact == nil || subExact.ID != "sub_exact" {
		t.Fatalf("GetSubscription(exact_limit) = (%+v, %v), want success", subExact, err)
	}

	// 4 MiB + 1 byte returns size limit APIError.
	_, err = client.GetSubscription(ctx, "over_limit")
	var overErr *polar.APIError
	if !errors.As(err, &overErr) || !strings.Contains(overErr.Message, "size limit") {
		t.Fatalf("GetSubscription(over_limit) err = %v, want size limit APIError", err)
	}

	// Non-2xx oversized response preserves upstream 500 status.
	_, err = client.GetSubscription(ctx, "over_limit_500")
	var err500 *polar.APIError
	if !errors.As(err, &err500) || err500.Status != http.StatusInternalServerError {
		t.Fatalf("GetSubscription(over_limit_500) err = %v, want status 500 APIError", err)
	}
}

func TestMetadataIntRejectsFractionsNonFiniteAndOverflow(t *testing.T) {
	t.Parallel()

	meta := map[string]any{
		"frac_pos":    2.75,
		"frac_neg":    -1.5,
		"nan":         math.NaN(),
		"inf":         math.Inf(1),
		"huge_float":  float64(1 << 63), // 2^63 overflows signed int64
		"huge_num":    json.Number("99999999999999999999999999"),
		"huge_str":    "99999999999999999999999999",
		"valid_float": 42.0,
		"valid_num":   json.Number("17"),
	}

	for _, badKey := range []string{"frac_pos", "frac_neg", "nan", "inf", "huge_float", "huge_num", "huge_str"} {
		if n, ok := polar.MetadataInt(meta, badKey); ok {
			t.Fatalf("MetadataInt(%q) = (%d, true), want rejection", badKey, n)
		}
	}

	// Invalid first key must fall through to valid fallback key.
	if n, ok := polar.MetadataInt(meta, "frac_pos", "valid_float"); !ok || n != 42 {
		t.Fatalf("MetadataInt fallback to float = (%d, %v), want (42, true)", n, ok)
	}
	if n, ok := polar.MetadataInt(meta, "huge_num", "valid_num"); !ok || n != 17 {
		t.Fatalf("MetadataInt fallback to json.Number = (%d, %v), want (17, true)", n, ok)
	}
}

func TestClientRetryAfterSupportsHTTPDatesOverflowAnd503(t *testing.T) {
	t.Parallel()

	futureDate := time.Now().UTC().Add(2 * time.Minute).Format(http.TimeFormat)
	pastDate := time.Now().UTC().Add(-2 * time.Minute).Format(http.TimeFormat)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/products/delta_429":
			w.Header().Set("Retry-After", "45")
			w.WriteHeader(http.StatusTooManyRequests)
		case "/products/date_503":
			w.Header().Set("Retry-After", futureDate)
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/products/past_429":
			w.Header().Set("Retry-After", pastDate)
			w.WriteHeader(http.StatusTooManyRequests)
		case "/products/overflow_429":
			w.Header().Set("Retry-After", "9223372036854775807")
			w.WriteHeader(http.StatusTooManyRequests)
		case "/products/malformed_429":
			w.Header().Set("Retry-After", "not-a-date")
			w.WriteHeader(http.StatusTooManyRequests)
		}
	}))
	defer srv.Close()

	client := polar.NewClient(polar.Config{
		Enabled:            true,
		Env:                "sandbox",
		AccessTokenSandbox: "polar_oat_test",
		APIBaseURLOverride: srv.URL,
	})
	ctx := context.Background()

	var apiErr *polar.APIError
	_, err := client.GetProduct(ctx, "delta_429")
	if !errors.As(err, &apiErr) || apiErr.RetryAfter != 45*time.Second {
		t.Fatalf("delta_429 RetryAfter = %v, want 45s", apiErr)
	}

	_, err = client.GetProduct(ctx, "date_503")
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusServiceUnavailable || apiErr.RetryAfter < time.Minute || apiErr.RetryAfter > 3*time.Minute {
		t.Fatalf("date_503 err = %+v, want 503 with ~2m RetryAfter", apiErr)
	}

	_, err = client.GetProduct(ctx, "past_429")
	if !errors.As(err, &apiErr) || apiErr.RetryAfter != 0 {
		t.Fatalf("past_429 RetryAfter = %v, want 0", apiErr)
	}

	_, err = client.GetProduct(ctx, "overflow_429")
	if !errors.As(err, &apiErr) || apiErr.RetryAfter <= 0 {
		t.Fatalf("overflow_429 RetryAfter = %v, want positive clamped duration", apiErr)
	}

	_, err = client.GetProduct(ctx, "malformed_429")
	if !errors.As(err, &apiErr) || apiErr.RetryAfter != 0 {
		t.Fatalf("malformed_429 RetryAfter = %v, want 0", apiErr)
	}
}

func TestCreateCheckoutNormalizesIdentifiersWithoutMutatingInput(t *testing.T) {
	t.Parallel()

	var captured map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&captured)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "chk_norm", "url": "https://buy.polar.sh/chk_norm"})
	}))
	defer srv.Close()

	client := polar.NewClient(polar.Config{
		Enabled:            true,
		Env:                "sandbox",
		AccessTokenSandbox: "polar_oat_test",
		APIBaseURLOverride: srv.URL,
	})

	inputProducts := []string{" prod_1 ", "\tprod_2\n"}
	_, err := client.CreateCheckout(context.Background(), polar.CreateCheckoutRequest{
		Products:           inputProducts,
		ExternalCustomerID: "  usr_99  ",
	})
	if err != nil {
		t.Fatalf("CreateCheckout: %v", err)
	}
	if inputProducts[0] != " prod_1 " || inputProducts[1] != "\tprod_2\n" {
		t.Fatalf("caller slice was mutated: %#v", inputProducts)
	}
	gotProds, _ := captured["products"].([]any)
	if len(gotProds) != 2 || gotProds[0] != "prod_1" || gotProds[1] != "prod_2" {
		t.Fatalf("transmitted products = %#v, want [prod_1 prod_2]", gotProds)
	}
	if captured["external_customer_id"] != "usr_99" {
		t.Fatalf("transmitted external_customer_id = %#v, want usr_99", captured["external_customer_id"])
	}
}

func TestEvaluateResumeStatusClassifiesAllStatuses(t *testing.T) {
	t.Parallel()

	cases := []struct {
		status string
		cancel bool
		want   polar.ResumeTokenStatus
	}{
		{"active", false, polar.ResumeStatusAlreadyActive},
		{"active", true, polar.ResumeStatusResumable},
		{"trialing", false, polar.ResumeStatusAlreadyActive},
		{"trialing", true, polar.ResumeStatusResumable},
		{"canceled", false, polar.ResumeStatusEnded},
		{"incomplete_expired", false, polar.ResumeStatusEnded},
		{"revoked", false, polar.ResumeStatusEnded},
		{"unpaid", false, polar.ResumeStatusEnded},
		{"incomplete", false, polar.ResumeStatusInvalid},
		{"incomplete", true, polar.ResumeStatusInvalid},
		{"past_due", false, polar.ResumeStatusInvalid},
		{"past_due", true, polar.ResumeStatusInvalid},
		{"", false, polar.ResumeStatusInvalid},
		{"unknown_future_status", false, polar.ResumeStatusInvalid},
	}
	for _, tc := range cases {
		got := polar.EvaluateResumeStatus(&polar.Subscription{
			ID:                "sub_1",
			Status:            tc.status,
			CancelAtPeriodEnd: tc.cancel,
		})
		if got != tc.want {
			t.Fatalf("EvaluateResumeStatus(status=%q, cancel=%v) = %q, want %q", tc.status, tc.cancel, got, tc.want)
		}
	}
}

func TestIgnoredWebhookErrorValuePointerAndWrappedPreserveReason(t *testing.T) {
	t.Parallel()

	secret := "polar_whs_ignored_reason_secret"
	now := time.Now().UTC()
	cfg := polar.Config{
		Enabled:              true,
		Env:                  "sandbox",
		WebhookSecretSandbox: secret,
	}
	body := []byte(`{"type":"order.paid","data":{"id":"ord_1","net_amount":1000,"currency":"usd"}}`)

	var wrappedPtrErr error = &polar.IgnoredWebhookError{Reason: "unmapped_product"}
	errs := []struct {
		name string
		err  error
	}{
		{"value", polar.IgnoredWebhookError{Reason: "unmapped_product"}},
		{"pointer", &polar.IgnoredWebhookError{Reason: "unmapped_product"}},
		{"wrapped_pointer", fmt.Errorf("filter: %w", wrappedPtrErr)},
	}

	for i, tc := range errs {
		t.Run(tc.name, func(t *testing.T) {
			req := makeSignedWebhookReq(t, secret, fmt.Sprintf("wh_ign_%d", i), now.Unix(), body)
			status, payload, err := polar.ProcessWebhookRequest(context.Background(), cfg, polar.NewMemoryDedupStore(), req, now, func(context.Context, *polar.WebhookEvent) error {
				return tc.err
			})
			if err != nil || status != http.StatusAccepted || payload["ignored"] != true || payload["reason"] != "unmapped_product" {
				t.Fatalf("%s: got (%d, %+v, %v), want 202 reason=unmapped_product", tc.name, status, payload, err)
			}
		})
	}
}

func TestOrderRawPreservesUnknownFields(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"items": [{"id":"ord_raw_1","paid":true,"net_amount":1200,"currency":"usd","custom_upstream_field":"keep_me"}],
			"pagination": {"total_count":1,"max_page":1}
		}`))
	}))
	defer srv.Close()

	client := polar.NewClient(polar.Config{
		Enabled:            true,
		Env:                "sandbox",
		AccessTokenSandbox: "polar_oat_test",
		APIBaseURLOverride: srv.URL,
	})
	orders, err := client.ListOrders(context.Background(), polar.ListOrdersOptions{})
	if err != nil || len(orders.Items) != 1 {
		t.Fatalf("ListOrders = (%+v, %v)", orders, err)
	}
	if len(orders.Items[0].Raw) == 0 {
		t.Fatal("expected Order.Raw to be populated")
	}
	var rawMap map[string]any
	if err := json.Unmarshal(orders.Items[0].Raw, &rawMap); err != nil {
		t.Fatalf("unmarshal Order.Raw: %v", err)
	}
	if rawMap["custom_upstream_field"] != "keep_me" {
		t.Fatalf("Order.Raw missing unknown field: %+v", rawMap)
	}
}

func TestMemoryDedupStoreIncrementalHeapEviction(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	store := polar.NewMemoryDedupStoreWithClock(func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	})

	ctx := context.Background()
	for i := 0; i < 200; i++ {
		ok, err := store.Claim(ctx, fmt.Sprintf("k_%d", i), time.Minute)
		if err != nil || !ok {
			t.Fatalf("Claim(%d) = (%v, %v)", i, ok, err)
		}
	}
	// Duplicate rejected while unexpired.
	if ok, err := store.Claim(ctx, "k_0", time.Minute); err != nil || ok {
		t.Fatalf("duplicate Claim = (%v, %v), want (false, nil)", ok, err)
	}
	if claimed, err := store.IsClaimed(ctx, "k_0"); err != nil || !claimed {
		t.Fatalf("IsClaimed = (%v, %v), want (true, nil)", claimed, err)
	}

	// Advance clock past TTL; keys become re-claimable without full-map stall.
	mu.Lock()
	now = now.Add(2 * time.Minute)
	mu.Unlock()

	if claimed, err := store.IsClaimed(ctx, "k_199"); err != nil || claimed {
		t.Fatalf("expired IsClaimed = (%v, %v), want (false, nil)", claimed, err)
	}
	if ok, err := store.Claim(ctx, "k_0", time.Minute); err != nil || !ok {
		t.Fatalf("reclaim after expiry = (%v, %v), want (true, nil)", ok, err)
	}
}
