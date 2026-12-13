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
	"sync"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"

	"github.com/kitze/laravel-go-polar"
)

func TestStandardWebhooksSignAndVerify(t *testing.T) {
	t.Parallel()

	whsecSecret := "whsec_" + base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	rawSecret := "polar_whs_super_secret_token"
	body := []byte(`{"type":"order.paid","data":{"id":"ord_1","total_amount":2900,"currency":"usd"}}`)
	now := int64(1730000000)

	for _, secret := range []string{whsecSecret, rawSecret} {
		sig, err := polar.SignStandardWebhook(secret, "msg_123", now, body)
		if err != nil {
			t.Fatalf("SignStandardWebhook: %v", err)
		}

		// Valid single signature.
		ts, err := polar.VerifyStandardWebhook(secret, "msg_123", strconv.FormatInt(now, 10), sig, body, now+10, 300)
		if err != nil || ts != now {
			t.Fatalf("VerifyStandardWebhook valid = (%d, %v)", ts, err)
		}

		// Valid multi-signature header (key rotation).
		ts, err = polar.VerifyStandardWebhook(secret, "msg_123", strconv.FormatInt(now, 10), "v1,invalid== "+sig, body, now+10, 300)
		if err != nil || ts != now {
			t.Fatalf("VerifyStandardWebhook multi = (%d, %v)", ts, err)
		}

		// Tampered body must fail.
		if _, err := polar.VerifyStandardWebhook(secret, "msg_123", strconv.FormatInt(now, 10), sig, []byte(`{}`), now+10, 300); !errors.Is(err, polar.ErrWebhookInvalidSignature) {
			t.Fatalf("expected ErrWebhookInvalidSignature, got %v", err)
		}

		// Expired replay timestamp must fail.
		if _, err := polar.VerifyStandardWebhook(secret, "msg_123", strconv.FormatInt(now-301, 10), sig, body, now, 300); !errors.Is(err, polar.ErrWebhookInvalidTimestamp) {
			t.Fatalf("expected ErrWebhookInvalidTimestamp, got %v", err)
		}
	}
}

func TestPolarClientEndpoints(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Polar-Version"); got != polar.DefaultAPIVersion {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/checkouts/":
			if r.Header.Get("Authorization") != "Bearer polar_oat_test" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":               "chk_1",
				"url":              "https://buy.polar.sh/chk_1",
				"status":           "open",
				"product_price_id": "price_1",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/customer-sessions/":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                  "cps_1",
				"customer_portal_url": "https://polar.sh/portal/secret",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/customers/external/usr_42/state":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":          "cust_42",
				"external_id": "usr_42",
				"granted_benefits": []map[string]any{
					{"id": "bg_1", "benefit_id": "ben_pro", "benefit_type": "custom"},
				},
				"active_subscriptions": []map[string]any{
					{"id": "sub_1", "status": "active", "amount": 1900, "currency": "usd"},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/orders/":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items":      []map[string]any{{"id": "ord_9", "paid": true, "net_amount": 4000, "total_amount": 4900, "currency": "usd"}},
				"pagination": map[string]any{"total_count": 1, "max_page": 1},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/customer-portal/license-keys/validate":
			// Public endpoint must not require Authorization header.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":              "lk_1",
				"organization_id": "org_1",
				"customer_id":     "cust_1",
				"benefit_id":      "ben_tinkerer",
				"status":          "granted",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/customer-portal/license-keys/activate":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":             "act_1",
				"license_key_id": "lk_1",
				"label":          "Tinkerer Club account",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/customer-portal/license-keys/deactivate":
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := polar.NewClient(polar.Config{
		Enabled:             true,
		Env:                 "sandbox",
		AccessTokenSandbox:  "polar_oat_test",
		BenefitProIDSandbox: "ben_pro",
		APIBaseURLOverride:  srv.URL,
	})

	ctx := context.Background()
	chk, err := client.CreateCheckout(ctx, polar.CreateCheckoutRequest{Products: []string{"prod_1"}})
	if err != nil || chk.ID != "chk_1" || chk.ProductPriceID != "price_1" {
		t.Fatalf("CreateCheckout = (%+v, %v)", chk, err)
	}

	portal, err := client.CreateCustomerPortalSession(ctx, "usr_42")
	if err != nil || portal.ID != "cps_1" {
		t.Fatalf("CreateCustomerPortalSession = (%+v, %v)", portal, err)
	}

	state, err := client.GetCustomerStateByExternalID(ctx, "usr_42")
	if err != nil || state == nil || !client.IsProState(state) || !state.HasActiveSubscription() {
		t.Fatalf("GetCustomerStateByExternalID = (%+v, %v)", state, err)
	}

	orders, err := client.ListOrders(ctx, polar.ListOrdersOptions{CustomerID: "cust_42"})
	if err != nil || len(orders.Items) != 1 || orders.Items[0].ID != "ord_9" || orders.Items[0].NetAmount != 4000 || orders.Items[0].EffectiveAmount() != 4000 {
		t.Fatalf("ListOrders = (%+v, %v)", orders, err)
	}

	lk, err := client.ValidateLicenseKey(ctx, polar.ValidateLicenseKeyRequest{
		Key:            "TINK-1234",
		OrganizationID: "org_1",
	})
	if err != nil || lk.ID != "lk_1" || lk.Status != "granted" {
		t.Fatalf("ValidateLicenseKey = (%+v, %v)", lk, err)
	}

	act, err := client.ActivateLicenseKey(ctx, polar.ActivateLicenseKeyRequest{
		Key:            "TINK-1234",
		OrganizationID: "org_1",
		Label:          "Tinkerer Club account",
	})
	if err != nil || act.ID != "act_1" {
		t.Fatalf("ActivateLicenseKey = (%+v, %v)", act, err)
	}

	if err := client.DeactivateLicenseKey(ctx, polar.DeactivateLicenseKeyRequest{
		Key:            "TINK-1234",
		OrganizationID: "org_1",
		ActivationID:   "act_1",
	}); err != nil {
		t.Fatalf("DeactivateLicenseKey: %v", err)
	}
}

func TestLaravelWebhookRouteDedupAndRetry(t *testing.T) {
	t.Parallel()

	secret := "polar_whs_test_secret_12345"
	calls := 0
	failFirst := true

	env := config.NewEnv(map[string]string{
		"APP_ENV":                      "testing",
		"APP_KEY":                      "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"SESSION_DRIVER":               "memory",
		"CACHE_STORE":                  "memory",
		"POLAR_ENABLED":                "true",
		"POLAR_ENV":                    "sandbox",
		"POLAR_WEBHOOK_SECRET_SANDBOX": secret,
	})
	app, err := laravel.New(laravel.Options{
		Env:    env,
		Config: config.FromEnv(env),
		Packages: []laravel.Package{
			polar.New(func(cfg *polar.Config) {
				cfg.OnWebhook = func(_ context.Context, ev *polar.WebhookEvent) error {
					calls++
					if failFirst {
						failFirst = false
						return errors.New("transient db error")
					}
					if ev.OrderPaid == nil || ev.OrderPaid.OrderID != "ord_77" {
						return errors.New("unexpected event payload")
					}
					return nil
				}
			}),
		},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	defer app.Close()

	body := []byte(`{"type":"order.paid","data":{"id":"ord_77","total_amount":9900,"currency":"usd","customer":{"external_id":"u_1"}}}`)
	now := time.Now().UTC().Unix()
	sig, err := polar.SignStandardWebhook(secret, "wh_001", now, body)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	send := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://localhost/webhooks/polar", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("webhook-id", "wh_001")
		req.Header.Set("webhook-timestamp", strconv.FormatInt(now, 10))
		req.Header.Set("webhook-signature", sig)
		rec := httptest.NewRecorder()
		app.ServeHTTP(rec, req)
		return rec
	}

	// 1st attempt fails transiently -> 500 and releases dedup claim!
	rec1 := send()
	if rec1.Code != http.StatusInternalServerError {
		t.Fatalf("1st status = %d, want 500", rec1.Code)
	}

	// 2nd attempt retries cleanly -> 200 {"received":true}!
	rec2 := send()
	if rec2.Code != http.StatusOK {
		t.Fatalf("2nd status = %d, body = %s", rec2.Code, rec2.Body.String())
	}

	// 3rd attempt is deduplicated -> 200 {"duplicate":true,"received":true} without re-invoking callback!
	rec3 := send()
	if rec3.Code != http.StatusOK || calls != 2 {
		t.Fatalf("3rd status = %d, calls = %d, body = %s", rec3.Code, calls, rec3.Body.String())
	}
}

func TestWebhookInFlightPanicDedupTTLAndRefundedParsing(t *testing.T) {
	t.Parallel()

	secret := "polar_whs_test_secret_12345"
	cfg := polar.Config{
		Enabled:                 true,
		Env:                     "sandbox",
		WebhookSecretSandbox:    secret,
		WebhookToleranceSeconds: 300,
		WebhookDedupTTLSeconds:  1, // shorter than replay window -> must clamp to >= 2*300+1
	}
	if got := cfg.DedupTTL(); got < 601*time.Second {
		t.Fatalf("DedupTTL = %v, want >= 601s", got)
	}

	// 1. In-flight duplicate returns 503 ErrWebhookInProgress (not 200 duplicate); once A fails, retry succeeds.
	dedup := polar.NewMemoryDedupStore()
	body := []byte(`{"type":"order.paid","data":{"id":"ord_88","total_amount":4900,"currency":"usd"}}`)
	now := time.Now().UTC()
	sig, err := polar.SignStandardWebhook(secret, "wh_inflight", now.Unix(), body)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	makeReq := func() *http.Request {
		req := httptest.NewRequest(http.MethodPost, "http://localhost/webhooks/polar", bytes.NewReader(body))
		req.Header.Set("webhook-id", "wh_inflight")
		req.Header.Set("webhook-timestamp", strconv.FormatInt(now.Unix(), 10))
		req.Header.Set("webhook-signature", sig)
		return req
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	unlockA := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(unlockA)
	errA := make(chan error, 1)
	go func() {
		_, _, err := polar.ProcessWebhookRequest(context.Background(), cfg, dedup, makeReq(), now, func(context.Context, *polar.WebhookEvent) error {
			close(entered)
			<-release
			return errors.New("db failed")
		})
		errA <- err
	}()
	select {
	case <-entered:
	case err := <-errA:
		t.Fatalf("worker A exited before callback: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for worker A callback")
	}

	// Concurrent delivery B while A is in-flight must get ErrWebhookInProgress (503).
	_, _, errB := polar.ProcessWebhookRequest(context.Background(), cfg, dedup, makeReq(), now, func(context.Context, *polar.WebhookEvent) error {
		t.Error("concurrent delivery B must not run callback while A is in-flight")
		return nil
	})
	if !errors.Is(errB, polar.ErrWebhookInProgress) {
		t.Fatalf("in-flight duplicate err = %v, want ErrWebhookInProgress", errB)
	}

	unlockA()
	if err := <-errA; err == nil {
		t.Fatal("expected A to fail")
	}

	// After A failed and released claim, retry C must run and succeed.
	ranC := false
	statusC, _, errC := polar.ProcessWebhookRequest(context.Background(), cfg, dedup, makeReq(), now, func(context.Context, *polar.WebhookEvent) error {
		ranC = true
		return nil
	})
	if errC != nil || statusC != http.StatusOK || !ranC {
		t.Fatalf("retry C = (%d, %v, ran=%v), want 200 ran=true", statusC, errC, ranC)
	}

	// 2. Callback panic must release dedup claim so retry runs cleanly.
	sigPanic, _ := polar.SignStandardWebhook(secret, "wh_panic", now.Unix(), body)
	makePanicReq := func() *http.Request {
		req := httptest.NewRequest(http.MethodPost, "http://localhost/webhooks/polar", bytes.NewReader(body))
		req.Header.Set("webhook-id", "wh_panic")
		req.Header.Set("webhook-timestamp", strconv.FormatInt(now.Unix(), 10))
		req.Header.Set("webhook-signature", sigPanic)
		return req
	}
	func() {
		defer func() { _ = recover() }()
		_, _, _ = polar.ProcessWebhookRequest(context.Background(), cfg, dedup, makePanicReq(), now, func(context.Context, *polar.WebhookEvent) error {
			panic("boom")
		})
	}()
	ranAfterPanic := false
	statusP, _, errP := polar.ProcessWebhookRequest(context.Background(), cfg, dedup, makePanicReq(), now, func(context.Context, *polar.WebhookEvent) error {
		ranAfterPanic = true
		return nil
	})
	if errP != nil || statusP != http.StatusOK || !ranAfterPanic {
		t.Fatalf("retry after panic = (%d, %v, ran=%v), want 200 ran=true", statusP, errP, ranAfterPanic)
	}

	// 3. order.refunded without refunded_amount must fail instead of falling back to order amount.
	if _, err := polar.ParseWebhookEvent("wh_ref_missing", now.Unix(), []byte(`{"type":"order.refunded","data":{"id":"ord_1","amount":9900,"currency":"usd"}}`)); !errors.Is(err, polar.ErrWebhookInvalidEventData) {
		t.Fatalf("expected ErrWebhookInvalidEventData when refunded_amount absent, got %v", err)
	}
	evRef, err := polar.ParseWebhookEvent("wh_ref_ok", now.Unix(), []byte(`{"type":"order.refunded","data":{"id":"ord_1","amount":9900,"refunded_amount":1500,"currency":"usd"}}`))
	if err != nil || evRef.OrderRefunded == nil || evRef.OrderRefunded.TotalRefundedAmount != 1500 {
		t.Fatalf("valid order.refunded = (%+v, %v)", evRef, err)
	}
}

func TestAPIErrorStatusMappingUnwrapAndProductPathValidation(t *testing.T) {
	t.Parallel()

	// Upstream 401 must map to 502 Bad Gateway, not 401 to end user.
	unauthErr := &polar.APIError{Operation: "create_checkout", Status: http.StatusUnauthorized}
	if got := unauthErr.StatusCode(); got != http.StatusBadGateway {
		t.Fatalf("401 StatusCode() = %d, want 502", got)
	}

	// Canceled context must be unwrappable via errors.Is.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	client := polar.NewClient(polar.Config{
		Enabled:            true,
		Env:                "sandbox",
		AccessTokenSandbox: "polar_oat_test",
		APIBaseURLOverride: srv.URL,
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := client.ListOrders(ctx, polar.ListOrdersOptions{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected errors.Is(err, context.Canceled), got %v", err)
	}

	// GetProduct must reject "." and ".." traversal segments.
	for _, bad := range []string{".", "..", "a/b"} {
		if _, err := client.GetProduct(context.Background(), bad); err == nil {
			t.Fatalf("GetProduct(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestPolarAPIVersionHeaderOverrideAndOrderNetAmount(t *testing.T) {
	t.Parallel()

	if polar.DefaultAPIVersion != "2026-10" {
		t.Fatalf("DefaultAPIVersion = %q, want %q", polar.DefaultAPIVersion, "2026-10")
	}

	var versions []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		versions = append(versions, r.Header.Get("Polar-Version"))
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/orders/":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{"id": "ord_net", "paid": true, "net_amount": 3500, "total_amount": 4200, "currency": "usd"},
					{"id": "ord_legacy", "paid": true, "amount": 2500, "total_amount": 2900, "currency": "usd"},
					{"id": "ord_total", "paid": true, "total_amount": 1900, "currency": "usd"},
				},
				"pagination": map[string]any{"total_count": 3, "max_page": 1},
			})
		case "/customer-portal/license-keys/validate":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":              "lk_1",
				"organization_id": "org_1",
				"customer_id":     "cust_1",
				"benefit_id":      "ben_1",
				"status":          "granted",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// 1. Default APIVersion (and whitespace-only APIVersion) sends "2026-10".
	defaultClient := polar.NewClient(polar.Config{
		Enabled:            true,
		Env:                "sandbox",
		AccessTokenSandbox: "polar_oat_test",
		APIBaseURLOverride: srv.URL,
		APIVersion:         "   ",
	})
	orders, err := defaultClient.ListOrders(context.Background(), polar.ListOrdersOptions{})
	if err != nil {
		t.Fatalf("ListOrders: %v", err)
	}
	if len(orders.Items) != 3 {
		t.Fatalf("orders len = %d, want 3", len(orders.Items))
	}
	if orders.Items[0].NetAmount != 3500 || orders.Items[0].EffectiveAmount() != 3500 {
		t.Fatalf("ord_net = %+v, EffectiveAmount = %d", orders.Items[0], orders.Items[0].EffectiveAmount())
	}
	if orders.Items[1].Amount != 2500 || orders.Items[1].EffectiveAmount() != 2500 {
		t.Fatalf("ord_legacy = %+v, EffectiveAmount = %d", orders.Items[1], orders.Items[1].EffectiveAmount())
	}
	if orders.Items[2].EffectiveAmount() != 1900 {
		t.Fatalf("ord_total EffectiveAmount = %d, want 1900", orders.Items[2].EffectiveAmount())
	}

	// 2. Custom APIVersion override sends trimmed version on both authenticated and public endpoints.
	customClient := polar.NewClient(polar.Config{
		Enabled:            true,
		Env:                "sandbox",
		AccessTokenSandbox: "polar_oat_test",
		APIBaseURLOverride: srv.URL,
		APIVersion:         " 2027-01 ",
	})
	if _, err := customClient.ListOrders(context.Background(), polar.ListOrdersOptions{}); err != nil {
		t.Fatalf("custom ListOrders: %v", err)
	}
	if _, err := customClient.ValidateLicenseKey(context.Background(), polar.ValidateLicenseKeyRequest{
		Key:            "KEY-123",
		OrganizationID: "org_1",
	}); err != nil {
		t.Fatalf("custom ValidateLicenseKey: %v", err)
	}

	wantVersions := []string{"2026-10", "2027-01", "2027-01"}
	if len(versions) != len(wantVersions) {
		t.Fatalf("captured Polar-Version headers = %v, want %v", versions, wantVersions)
	}
	for i := range wantVersions {
		if versions[i] != wantVersions[i] {
			t.Fatalf("request %d Polar-Version = %q, want %q", i, versions[i], wantVersions[i])
		}
	}

	// 3. Package.Register reads POLAR_API_VERSION from env and defaults to DefaultAPIVersion.
	for _, tc := range []struct {
		name string
		val  string
		want string
	}{
		{name: "default", val: "", want: "2026-10"},
		{name: "override", val: "2027-01", want: "2027-01"},
	} {
		envMap := map[string]string{
			"APP_ENV":        "testing",
			"APP_KEY":        "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
			"SESSION_DRIVER": "memory",
			"CACHE_STORE":    "memory",
			"POLAR_ENABLED":  "true",
			"POLAR_ENV":      "sandbox",
		}
		if tc.val != "" {
			envMap["POLAR_API_VERSION"] = tc.val
		}
		env := config.NewEnv(envMap)
		pkg := polar.New()
		app, err := laravel.New(laravel.Options{
			Env:      env,
			Config:   config.FromEnv(env),
			Packages: []laravel.Package{pkg},
		})
		if err != nil {
			t.Fatalf("%s laravel.New: %v", tc.name, err)
		}
		if got := pkg.Config().ResolvedAPIVersion(); got != tc.want {
			app.Close()
			t.Fatalf("%s ResolvedAPIVersion() = %q, want %q", tc.name, got, tc.want)
		}
		app.Close()
	}
}
