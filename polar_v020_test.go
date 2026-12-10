package polar_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/kitze/laravel-go-polar"
)

func TestDualSecretStandardWebhookVerification(t *testing.T) {
	t.Parallel()

	whsecSecret := "whsec_" + base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	secondarySecret := "polar_whs_secondary_rotation_key"
	body := []byte(`{"type":"subscription.uncanceled","data":{"id":"sub_42","status":"active","product_id":"prod_1"}}`)
	now := int64(1760000000)

	// 1. Standard Webhooks base64-decoded signature against whsec_ secret.
	sigB64, err := polar.SignStandardWebhook(whsecSecret, "msg_b64", now, body)
	if err != nil {
		t.Fatalf("SignStandardWebhook: %v", err)
	}
	if _, err := polar.VerifyStandardWebhook(whsecSecret, "msg_b64", strconv.FormatInt(now, 10), sigB64, body, now+5, 300); err != nil {
		t.Fatalf("VerifyStandardWebhook base64 failed: %v", err)
	}

	// 2. Legacy Polar SDK raw UTF-8 signature against the SAME whsec_ secret MUST also verify!
	sigRaw, err := polar.SignStandardWebhookRaw(whsecSecret, "msg_raw", now, body)
	if err != nil {
		t.Fatalf("SignStandardWebhookRaw: %v", err)
	}
	if sigRaw == sigB64 {
		t.Fatal("expected raw UTF-8 signature to differ from base64-decoded signature")
	}
	if _, err := polar.VerifyStandardWebhook(whsecSecret, "msg_raw", strconv.FormatInt(now, 10), sigRaw, body, now+5, 300); err != nil {
		t.Fatalf("VerifyStandardWebhook legacy raw UTF-8 fallback failed: %v", err)
	}

	// 3. Dual-secret rotation via VerifyStandardWebhookWithSecrets & ProcessWebhookRequest.
	sigSec, err := polar.SignStandardWebhook(secondarySecret, "msg_rot", now, body)
	if err != nil {
		t.Fatalf("SignStandardWebhook secondary: %v", err)
	}
	if _, err := polar.VerifyStandardWebhookWithSecrets([]string{whsecSecret, secondarySecret}, "msg_rot", strconv.FormatInt(now, 10), sigSec, body, now+5, 300); err != nil {
		t.Fatalf("VerifyStandardWebhookWithSecrets secondary failed: %v", err)
	}

	// 4. ClassifyWebhookSecret.
	if got := polar.ClassifyWebhookSecret(""); got != polar.WebhookSecretUnconfigured {
		t.Fatalf("empty secret state = %q", got)
	}
	if got := polar.ClassifyWebhookSecret("whsec_not*valid*base64!"); got != polar.WebhookSecretMalformed {
		t.Fatalf("malformed whsec state = %q", got)
	}
	if got := polar.ClassifyWebhookSecret(whsecSecret); got != polar.WebhookSecretConfigured {
		t.Fatalf("valid whsec state = %q", got)
	}
}

func TestCreateCustomerAndSubscriptionActions(t *testing.T) {
	t.Parallel()

	var capturedMethod, capturedPath string
	var capturedBody map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedMethod = r.Method
		capturedPath = r.URL.Path
		capturedBody = nil
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&capturedBody)
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/customers/":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":          "cust_new_1",
				"email":       capturedBody["email"],
				"name":        capturedBody["name"],
				"external_id": capturedBody["external_id"],
			})
		case r.Method == http.MethodPatch && r.URL.Path == "/v1/subscriptions/sub_1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                   "sub_1",
				"status":               "active",
				"cancel_at_period_end": false,
				"discount_id":          capturedBody["discount_id"],
				"current_period_end":   capturedBody["current_billing_period_end"],
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/subscriptions/sub_1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":     "sub_1",
				"status": "revoked",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := polar.NewClient(polar.Config{
		Enabled:            true,
		Env:                "sandbox",
		AccessTokenSandbox: "polar_oat_test",
		APIBaseURLOverride: srv.URL + "/v1",
	})
	ctx := context.Background()

	// CreateCustomer -> POST /v1/customers/
	cust, err := client.CreateCustomer(ctx, polar.CreateCustomerRequest{
		Email:      "buyer@example.com",
		Name:       "Buyer",
		ExternalID: "usr_99",
	})
	if err != nil || cust.ID != "cust_new_1" || cust.ExternalID != "usr_99" {
		t.Fatalf("CreateCustomer = (%+v, %v)", cust, err)
	}
	if capturedMethod != http.MethodPost || capturedPath != "/v1/customers/" {
		t.Fatalf("CreateCustomer sent %s %s, want POST /v1/customers/", capturedMethod, capturedPath)
	}

	// ApplyRetentionDiscount -> PATCH /v1/subscriptions/sub_1
	sub, err := client.ApplyRetentionDiscount(ctx, "sub_1", "disc_50off")
	if err != nil || sub.DiscountID == nil || *sub.DiscountID != "disc_50off" {
		t.Fatalf("ApplyRetentionDiscount = (%+v, %v)", sub, err)
	}

	// ExtendBillingPeriodByMonths (Jan 31 + 1 month -> Feb 28)
	baseEnd := time.Date(2027, time.January, 31, 15, 30, 0, 0, time.UTC)
	sub2, targetEnd, err := client.ExtendBillingPeriodByMonths(ctx, "sub_1", baseEnd, 1)
	if err != nil || sub2.ID != "sub_1" {
		t.Fatalf("ExtendBillingPeriodByMonths = (%+v, %v)", sub2, err)
	}
	wantEnd := time.Date(2027, time.February, 28, 15, 30, 0, 0, time.UTC)
	if !targetEnd.Equal(wantEnd) {
		t.Fatalf("targetEnd = %v, want %v", targetEnd, wantEnd)
	}

	// Uncancel & Revoke
	if _, err := client.UncancelSubscription(ctx, "sub_1"); err != nil {
		t.Fatalf("UncancelSubscription: %v", err)
	}
	revoked, err := client.RevokeSubscription(ctx, "sub_1")
	if err != nil || revoked.Status != "revoked" {
		t.Fatalf("RevokeSubscription = (%+v, %v)", revoked, err)
	}
}

func TestSubscriptionUncanceledParsingAndMonotonicRanking(t *testing.T) {
	t.Parallel()

	t1 := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	bodyUncanceled := []byte(`{
		"type": "subscription.uncanceled",
		"data": {
			"id": "sub_77",
			"status": "active",
			"customer_id": "cust_1",
			"product_id": "prod_pro",
			"cancel_at_period_end": false,
			"modified_at": "2026-12-07T10:00:00Z",
			"seats": 3,
			"customer": {"id": "cust_1", "external_id": "usr_77"}
		}
	}`)
	ev, err := polar.ParseWebhookEvent("wh_uncancel", t1.Unix(), bodyUncanceled)
	if err != nil {
		t.Fatalf("ParseWebhookEvent(subscription.uncanceled): %v", err)
	}
	if ev.Subscription == nil || ev.Subscription.SubscriptionID != "sub_77" || ev.Subscription.ExternalCustomerID != "usr_77" || ev.Subscription.Seats == nil || *ev.Subscription.Seats != 3 {
		t.Fatalf("unexpected parsed subscription.uncanceled: %+v", ev.Subscription)
	}

	// Monotonic ranking: same timestamp -> revoked (70) > canceled (60) > past_due (50) > active (40) > uncanceled (30) > created (10).
	cCreated := polar.SubscriptionStateCursor{EventAt: t1, EventID: "e1", EventType: "subscription.created", Rank: polar.SubscriptionStateRank("subscription.created", "incomplete")}
	cUncanceled := polar.NewSubscriptionStateCursor(ev)
	cCanceled := polar.SubscriptionStateCursor{EventAt: t1, EventID: "e3", EventType: "subscription.canceled", Rank: polar.SubscriptionStateRank("subscription.canceled", "canceled")}
	cRevoked := polar.SubscriptionStateCursor{
		EventAt:     t1,
		EventID:     "e4",
		EventType:   "subscription.revoked",
		Rank:        polar.SubscriptionStateRank("subscription.revoked", "revoked"),
		Restriction: polar.SubscriptionRestrictionRank("subscription.revoked", "revoked"),
	}

	if !polar.ShouldApplySubscriptionEvent(cUncanceled, cCreated) {
		t.Fatal("expected uncanceled/active to supersede created/incomplete")
	}
	if !polar.ShouldApplySubscriptionEvent(cCanceled, cUncanceled) {
		t.Fatal("expected canceled to supersede active at same timestamp")
	}
	if polar.ShouldApplySubscriptionEvent(cCreated, cCanceled) {
		t.Fatal("out-of-order older created event must NOT supersede canceled")
	}
	if !polar.ShouldApplySubscriptionEvent(cRevoked, cCanceled) {
		t.Fatal("expected revoked to supersede canceled at same timestamp")
	}

	// Newer modified_at wins even if status rank is lower (e.g. customer uncanceled 1 minute later!).
	t2 := t1.Add(time.Minute)
	cUncancelLater := cUncanceled
	cUncancelLater.ModifiedAt = &t2
	if !polar.ShouldApplySubscriptionEvent(cUncancelLater, cCanceled) {
		t.Fatal("expected later modified_at uncanceled to supersede earlier canceled")
	}

	// Legacy baseline with newer local timestamp is STILL superseded by restrictive revoked state.
	legacyLater := polar.SubscriptionStateCursor{
		EventAt:        t1.Add(5 * time.Minute),
		EventID:        "legacy:sub_77",
		EventType:      "subscription.updated",
		LegacyBaseline: true,
		Rank:           polar.SubscriptionStateRank("subscription.updated", "active"),
		Restriction:    0,
	}
	if !polar.ShouldApplySubscriptionEvent(cRevoked, legacyLater) {
		t.Fatal("expected restrictive revoked provider state to supersede legacy baseline")
	}
}

func TestSharedOrgUnmappedProductReturns202Accepted(t *testing.T) {
	t.Parallel()

	secret := "polar_whs_shared_org_secret"
	now := time.Now().UTC()
	cfg := polar.Config{
		Enabled:              true,
		Env:                  "sandbox",
		WebhookSecretSandbox: secret,
	}

	calledOwned := 0
	handler := polar.WithProductFilter([]string{"prod_owned_1", "prod_owned_2"}, func(_ context.Context, _ *polar.WebhookEvent) error {
		calledOwned++
		return nil
	})

	send := func(whID, productID string) (int, map[string]any, error) {
		body := []byte(`{"type":"order.paid","data":{"id":"ord_1","total_amount":1900,"currency":"usd","product_id":"` + productID + `"}}`)
		sig, _ := polar.SignStandardWebhook(secret, whID, now.Unix(), body)
		req := httptest.NewRequest(http.MethodPost, "/webhooks/polar", bytes.NewReader(body))
		req.Header.Set("webhook-id", whID)
		req.Header.Set("webhook-timestamp", strconv.FormatInt(now.Unix(), 10))
		req.Header.Set("webhook-signature", sig)
		return polar.ProcessWebhookRequest(context.Background(), cfg, polar.NewMemoryDedupStore(), req, now, handler)
	}

	// Unmapped product from another app in the shared Polar org -> HTTP 202 Accepted, callback NOT called!
	status, payload, err := send("wh_other_app", "prod_other_app_999")
	if err != nil || status != http.StatusAccepted || payload["ignored"] != true || payload["reason"] != "unmapped_product" {
		t.Fatalf("unmapped product = (%d, %+v, %v), want 202 ignored=true", status, payload, err)
	}
	if calledOwned != 0 {
		t.Fatalf("downstream handler should not run for unmapped product, called=%d", calledOwned)
	}

	// Owned product -> HTTP 200 OK, callback called!
	status2, _, err2 := send("wh_owned_app", "prod_owned_1")
	if err2 != nil || status2 != http.StatusOK || calledOwned != 1 {
		t.Fatalf("owned product = (%d, %v, called=%d), want 200 called=1", status2, err2, calledOwned)
	}
}

func TestOneTimeOrderPaidAndCheckoutMetadataHelpers(t *testing.T) {
	t.Parallel()

	oneTimeBody := []byte(`{
		"type": "order.paid",
		"data": {
			"id": "ord_ot_1",
			"total_amount": 4900,
			"net_amount": 4500,
			"currency": "usd",
			"billing_reason": "purchase",
			"checkout_id": "chk_1",
			"metadata": {"launch_id": "ln_123", "seats": 2, "telemetry_test": "true"}
		}
	}`)
	evOneTime, err := polar.ParseWebhookEvent("wh_ot", 1760000000, oneTimeBody)
	if err != nil {
		t.Fatalf("ParseWebhookEvent one-time: %v", err)
	}
	if !polar.IsOneTimeOrderPaid(evOneTime) {
		t.Fatal("expected IsOneTimeOrderPaid = true for one-time purchase")
	}
	if got := polar.OrderPaidEffectiveAmount(evOneTime.OrderPaid); got != 4500 {
		t.Fatalf("OrderPaidEffectiveAmount = %d, want 4500", got)
	}
	if got := polar.MetadataString(evOneTime.OrderPaid.Metadata, "launch_id", "launchId"); got != "ln_123" {
		t.Fatalf("MetadataString = %q, want ln_123", got)
	}
	if n, ok := polar.MetadataInt(evOneTime.OrderPaid.Metadata, "seats"); !ok || n != 2 {
		t.Fatalf("MetadataInt = (%d, %v), want (2, true)", n, ok)
	}
	if b, ok := polar.MetadataBool(evOneTime.OrderPaid.Metadata, "telemetry_test"); !ok || !b {
		t.Fatalf("MetadataBool = (%v, %v), want (true, true)", b, ok)
	}

	subOrderBody := []byte(`{
		"type": "order.paid",
		"data": {
			"id": "ord_sub_1",
			"total_amount": 1900,
			"currency": "usd",
			"subscription_id": "sub_1",
			"billing_reason": "subscription_cycle"
		}
	}`)
	evSub, _ := polar.ParseWebhookEvent("wh_sub_ord", 1760000000, subOrderBody)
	if polar.IsOneTimeOrderPaid(evSub) {
		t.Fatal("expected IsOneTimeOrderPaid = false for recurring subscription order")
	}

	// Checkout URL validation & metadata sanitization with consent gating.
	if !polar.IsPolarCheckoutURL("https://buy.polar.sh/chk_123") || polar.IsPolarCheckoutURL("https://evil.com/chk") {
		t.Fatal("IsPolarCheckoutURL host check failed")
	}
	if err := polar.ValidateCheckoutSession(&polar.CheckoutSession{URL: "https://buy.polar.sh/chk_1", ProductPriceID: "price_a"}, "price_b"); err == nil {
		t.Fatal("expected price mismatch error")
	}

	incoming := map[string]any{
		"utm_source":     "twitter",
		"gclid":          "gclid_secret_123",
		"referrer_host":  "https://www.perkz.to/pricing",
		"checkout_entry": "landing_pricing_page",
		"custom_key":     "ok",
	}
	noConsent := polar.SanitizeCheckoutMetadata(incoming, polar.CheckoutMetadataOptions{
		StartupSlug:      "perkz",
		OwnDomains:       []string{"perkz.to"},
		MarketingConsent: false,
	})
	if noConsent["startup_slug"] != "perkz" || noConsent["utm_source"] != "twitter" || noConsent["custom_key"] != "ok" {
		t.Fatalf("unexpected no-consent metadata: %+v", noConsent)
	}
	if _, hasGclid := noConsent["gclid"]; hasGclid {
		t.Fatal("gclid must be stripped when MarketingConsent=false")
	}
	if _, hasOwnRef := noConsent["referrer_host"]; hasOwnRef {
		t.Fatal("own-domain referrer_host must be excluded")
	}

	withConsent := polar.SanitizeCheckoutMetadata(incoming, polar.CheckoutMetadataOptions{
		StartupSlug:      "perkz",
		MarketingConsent: true,
		CookieHeader:     "_fbp=fb.1.12345; affonso_referral=aff_99",
	})
	if withConsent["gclid"] != "gclid_secret_123" || withConsent["_fbp"] != "fb.1.12345" || withConsent["affonso_referral"] != "aff_99" {
		t.Fatalf("expected consent-gated ad attribution fields, got %+v", withConsent)
	}
}

func TestRetentionDiscountDay0GuardAndMonthMath(t *testing.T) {
	t.Parallel()

	created := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	// Day-0 trial (< 48h) blocked even with active activation.
	if polar.IsEligibleForRetentionDiscount(created, true, "trialing", created.Add(47*time.Hour)) {
		t.Fatal("trial under 48h must NOT be eligible for retention discount")
	}
	// Trial >= 48h WITHOUT activation blocked.
	if polar.IsEligibleForRetentionDiscount(created, false, "trialing", created.Add(72*time.Hour)) {
		t.Fatal("trial without active activation must NOT be eligible")
	}
	// Trial >= 48h WITH activation eligible!
	if !polar.IsEligibleForRetentionDiscount(created, true, "trialing", created.Add(48*time.Hour)) {
		t.Fatal("activated trial >= 48h should be eligible")
	}
	// Paid active subscription eligible immediately!
	if !polar.IsEligibleForRetentionDiscount(created, false, "active", created) {
		t.Fatal("active paid subscription should be eligible immediately")
	}

	// CanApplyRetentionDiscount guards existing discount & pending cancel.
	disc := "disc_1"
	if err := polar.CanApplyRetentionDiscount(&polar.Subscription{Status: "active", DiscountID: &disc}, created, true, created); !errors.Is(err, polar.ErrRetentionExistingDiscount) {
		t.Fatalf("expected ErrRetentionExistingDiscount, got %v", err)
	}
	if err := polar.CanApplyRetentionDiscount(&polar.Subscription{Status: "active", CancelAtPeriodEnd: true}, created, true, created); !errors.Is(err, polar.ErrRetentionInactiveSub) {
		t.Fatalf("expected ErrRetentionInactiveSub, got %v", err)
	}
	if err := polar.CanApplyRetentionDiscount(&polar.Subscription{Status: "trialing"}, created, true, created.Add(2*time.Hour)); !errors.Is(err, polar.ErrRetentionFreshTrial) {
		t.Fatalf("expected ErrRetentionFreshTrial, got %v", err)
	}

	// AddUTCMonths leap-year month-end clamping.
	jan31Leap := time.Date(2028, time.January, 31, 9, 0, 0, 0, time.UTC)
	if got := polar.AddUTCMonths(jan31Leap, 1); !got.Equal(time.Date(2028, time.February, 29, 9, 0, 0, 0, time.UTC)) {
		t.Fatalf("leap year AddUTCMonths = %v, want 2028-02-29", got)
	}
}

func TestSignedOneClickResumeTokens(t *testing.T) {
	t.Parallel()

	secret := "super-secret-resume-signing-key"
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

	tok := polar.SignResumeToken(secret, "sub_resume_1", now, 10*24*time.Hour)
	if tok == "" {
		t.Fatal("SignResumeToken returned empty string")
	}

	// Valid verification before expiry.
	subID, ok := polar.VerifyResumeToken(secret, tok, now.Add(9*24*time.Hour))
	if !ok || subID != "sub_resume_1" {
		t.Fatalf("VerifyResumeToken valid = (%q, %v), want (sub_resume_1, true)", subID, ok)
	}

	// Expired token must fail.
	if _, ok := polar.VerifyResumeToken(secret, tok, now.Add(10*24*time.Hour+time.Second)); ok {
		t.Fatal("expired resume token must fail verification")
	}

	// Tampered token or wrong secret must fail.
	if _, ok := polar.VerifyResumeToken("wrong-secret", tok, now.Add(time.Hour)); ok {
		t.Fatal("wrong secret must fail verification")
	}
	if _, ok := polar.VerifyResumeToken(secret, tok+"X", now.Add(time.Hour)); ok {
		t.Fatal("tampered resume token must fail verification")
	}

	// BuildResumeURL formats cleanly.
	resumeURL := polar.BuildResumeURL("https://portal.sizzy.co", tok)
	if !strings.HasPrefix(resumeURL, "https://portal.sizzy.co/resume?token=") {
		t.Fatalf("unexpected resume URL: %q", resumeURL)
	}

	// EvaluateResumeStatus.
	if got := polar.EvaluateResumeStatus(&polar.Subscription{ID: "s1", Status: "active", CancelAtPeriodEnd: true}); got != polar.ResumeStatusResumable {
		t.Fatalf("resumable status = %q", got)
	}
	if got := polar.EvaluateResumeStatus(&polar.Subscription{ID: "s1", Status: "active", CancelAtPeriodEnd: false}); got != polar.ResumeStatusAlreadyActive {
		t.Fatalf("already_active status = %q", got)
	}
	if got := polar.EvaluateResumeStatus(&polar.Subscription{ID: "s1", Status: "revoked"}); got != polar.ResumeStatusEnded {
		t.Fatalf("ended status = %q", got)
	}
	if got := polar.EvaluateResumeStatus(nil); got != polar.ResumeStatusInvalid {
		t.Fatalf("invalid status = %q", got)
	}
}

func TestWebhookEmptySignatureHeaderCappedSigPartsAndStrictLegacyFallback(t *testing.T) {
	t.Parallel()

	whsecSecret := "whsec_" + base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	now := int64(1765000000)
	tsStr := strconv.FormatInt(now, 10)
	body := []byte(`{"type":"order.paid","data":{"id":"ord_1","total_amount":1000,"currency":"usd"}}`)

	// 1. Empty or whitespace signature header returns 400 ErrWebhookMissingHeaders.
	for _, emptySig := range []string{"", "   \t  "} {
		_, err := polar.VerifyStandardWebhook(whsecSecret, "msg_1", tsStr, emptySig, body, now, 300)
		if !errors.Is(err, polar.ErrWebhookMissingHeaders) {
			t.Fatalf("VerifyStandardWebhook empty sig %q = %v, want ErrWebhookMissingHeaders (400)", emptySig, err)
		}
	}
	if _, err := polar.VerifyStandardWebhook(whsecSecret, "msg_1", "  ", "v1,abc", body, now, 300); !errors.Is(err, polar.ErrWebhookMissingHeaders) {
		t.Fatalf("VerifyStandardWebhook empty timestamp = %v, want ErrWebhookMissingHeaders (400)", err)
	}

	// 2. Signature header with > MaxWebhookSignatureParts (8) entries is rejected (prevents CPU DoS),
	//    even if a valid signature is appended at the end.
	validSig, err := polar.SignStandardWebhook(whsecSecret, "msg_cap", now, body)
	if err != nil {
		t.Fatalf("SignStandardWebhook: %v", err)
	}
	tooMany := strings.Repeat("v1,AAAA ", polar.MaxWebhookSignatureParts) + validSig
	if _, err := polar.VerifyStandardWebhook(whsecSecret, "msg_cap", tsStr, tooMany, body, now, 300); !errors.Is(err, polar.ErrWebhookInvalidSignature) {
		t.Fatalf("expected ErrWebhookInvalidSignature for >%d sigParts, got %v", polar.MaxWebhookSignatureParts, err)
	}
	// Exactly MaxWebhookSignatureParts with valid sig at end succeeds.
	atLimit := strings.Repeat("v1,AAAA ", polar.MaxWebhookSignatureParts-1) + validSig
	if _, err := polar.VerifyStandardWebhook(whsecSecret, "msg_cap", tsStr, atLimit, body, now, 300); err != nil {
		t.Fatalf("expected valid sig at limit (%d parts) to pass, got %v", polar.MaxWebhookSignatureParts, err)
	}

	// 3. Malformed whsec_ secret fails closed in CandidateWebhookKeys instead of falling back to raw bytes.
	if _, err := polar.CandidateWebhookKeys("whsec_not*valid*base64!"); !errors.Is(err, polar.ErrWebhookUnconfigured) {
		t.Fatalf("malformed whsec_ should fail closed, got %v", err)
	}
	if _, err := polar.CandidateWebhookKeys("whsec_"); !errors.Is(err, polar.ErrWebhookUnconfigured) {
		t.Fatalf("empty whsec_ should fail closed, got %v", err)
	}

	// 4. DisableLegacyRawKeyFallback rejects legacy raw UTF-8 signatures while accepting standard base64 signatures.
	rawSig, err := polar.SignStandardWebhookRaw(whsecSecret, "msg_legacy", now, body)
	if err != nil {
		t.Fatalf("SignStandardWebhookRaw: %v", err)
	}
	strictCfg := polar.Config{
		Enabled:                     true,
		Env:                         "sandbox",
		WebhookSecretSandbox:        whsecSecret,
		DisableLegacyRawKeyFallback: true,
	}
	reqRaw := httptest.NewRequest(http.MethodPost, "/webhooks/polar", bytes.NewReader(body))
	reqRaw.Header.Set("webhook-id", "msg_legacy")
	reqRaw.Header.Set("webhook-timestamp", tsStr)
	reqRaw.Header.Set("webhook-signature", rawSig)
	if _, _, err := polar.ProcessWebhookRequest(context.Background(), strictCfg, nil, reqRaw, time.Unix(now, 0).UTC(), nil); !errors.Is(err, polar.ErrWebhookInvalidSignature) {
		t.Fatalf("DisableLegacyRawKeyFallback should reject raw sig, got %v", err)
	}

	stdSig, _ := polar.SignStandardWebhook(whsecSecret, "msg_std", now, body)
	reqStd := httptest.NewRequest(http.MethodPost, "/webhooks/polar", bytes.NewReader(body))
	reqStd.Header.Set("webhook-id", "msg_std")
	reqStd.Header.Set("webhook-timestamp", tsStr)
	reqStd.Header.Set("webhook-signature", stdSig)
	if status, _, err := polar.ProcessWebhookRequest(context.Background(), strictCfg, nil, reqStd, time.Unix(now, 0).UTC(), nil); err != nil || status != http.StatusOK {
		t.Fatalf("DisableLegacyRawKeyFallback should accept standard sig, got (%d, %v)", status, err)
	}
}
