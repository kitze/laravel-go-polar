package polar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const maxAPIResponseBytes = 4 << 20

// APIError represents an error returned by the Polar API or local validation.
type APIError struct {
	Operation  string
	Status     int
	Message    string
	RetryAfter time.Duration
	Err        error
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return fmt.Sprintf("polar: %s failed with status %d", e.Operation, e.Status)
}

// Unwrap returns the underlying transport or I/O error, if any.
func (e *APIError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// StatusCode maps Polar errors to appropriate HTTP status codes for Laravel.
func (e *APIError) StatusCode() int {
	switch e.Status {
	case http.StatusUnauthorized:
		// Upstream Polar API token failure must not surface as 401 to end users.
		return http.StatusBadGateway
	case http.StatusTooManyRequests:
		return http.StatusTooManyRequests
	case http.StatusUnprocessableEntity:
		return http.StatusUnprocessableEntity
	case http.StatusNotFound:
		return http.StatusNotFound
	case http.StatusForbidden:
		return http.StatusForbidden
	case http.StatusServiceUnavailable:
		return http.StatusServiceUnavailable
	default:
		if e.Status >= 400 && e.Status < 500 {
			return e.Status
		}
		return http.StatusBadGateway
	}
}

var (
	ErrDisabled     = &APIError{Operation: "polar", Status: http.StatusServiceUnavailable, Message: "Polar billing is disabled."}
	ErrMissingToken = &APIError{Operation: "polar", Status: http.StatusInternalServerError, Message: "Polar access token is not configured for the active environment."}
)

// IsNotFound reports whether err is a Polar 404 response.
func IsNotFound(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.Status == http.StatusNotFound
}

// IsForbidden reports whether err is a Polar 403 response (e.g. activation limit reached).
func IsForbidden(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.Status == http.StatusForbidden
}

// Client talks to the Polar.sh v1 HTTP API.
type Client struct {
	cfg  Config
	http *http.Client
}

// NewClient creates a new Polar API client.
func NewClient(cfg Config) *Client {
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	return &Client{cfg: cfg, http: hc}
}

// Config returns the client's configuration snapshot.
func (c *Client) Config() Config { return c.cfg }

// IsEnabled reports whether Polar billing is enabled.
func (c *Client) IsEnabled() bool { return c.cfg.Enabled }

// HasBenefit checks whether state holds benefitID.
func (c *Client) HasBenefit(state *CustomerState, benefitID string) bool {
	return state.HasBenefit(benefitID)
}

// IsProState checks whether state holds the configured Pro benefit ID.
// Fails closed when no Pro benefit ID is configured.
func (c *Client) IsProState(state *CustomerState) bool {
	benefitID := c.cfg.ProBenefitID()
	if benefitID == "" {
		return false
	}
	return state.HasBenefit(benefitID)
}

// CreateCheckout creates a hosted Polar checkout session.
func (c *Client) CreateCheckout(ctx context.Context, req CreateCheckoutRequest) (*CheckoutSession, error) {
	if len(req.Products) == 0 {
		return nil, &APIError{Operation: "create_checkout", Status: http.StatusUnprocessableEntity, Message: "polar: products must contain at least one product ID"}
	}
	products := make([]string, len(req.Products))
	for i, p := range req.Products {
		trimmed := strings.TrimSpace(p)
		if trimmed == "" {
			return nil, &APIError{Operation: "create_checkout", Status: http.StatusUnprocessableEntity, Message: "polar: product ID must not be empty"}
		}
		products[i] = trimmed
	}
	req.Products = products
	req.ExternalCustomerID = strings.TrimSpace(req.ExternalCustomerID)
	req.DiscountID = strings.TrimSpace(req.DiscountID)
	var out CheckoutSession
	if err := c.doJSON(ctx, "create_checkout", http.MethodPost, "/checkouts/", req, &out, true); err != nil {
		return nil, err
	}
	return &out, nil
}

// CreateCustomer creates a customer in Polar (`POST /v1/customers/`).
func (c *Client) CreateCustomer(ctx context.Context, req CreateCustomerRequest) (*Customer, error) {
	req.Email = strings.TrimSpace(req.Email)
	req.Name = strings.TrimSpace(req.Name)
	req.ExternalID = strings.TrimSpace(req.ExternalID)
	if req.Email == "" {
		return nil, &APIError{Operation: "create_customer", Status: http.StatusUnprocessableEntity, Message: "polar: customer email must not be empty"}
	}
	var out Customer
	if err := c.doJSON(ctx, "create_customer", http.MethodPost, "/customers/", req, &out, true); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetSubscription retrieves a Polar subscription by ID (`GET /v1/subscriptions/{id}`).
func (c *Client) GetSubscription(ctx context.Context, subscriptionID string) (*Subscription, error) {
	trimmed := strings.TrimSpace(subscriptionID)
	if trimmed == "" || trimmed == "." || trimmed == ".." || strings.ContainsAny(trimmed, "/\\") {
		return nil, &APIError{Operation: "get_subscription", Status: http.StatusUnprocessableEntity, Message: "polar: subscription_id must not be empty"}
	}
	var out Subscription
	if err := c.doJSON(ctx, "get_subscription", http.MethodGet, "/subscriptions/"+url.PathEscape(trimmed), nil, &out, true); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdateSubscription applies a PATCH update to a Polar subscription (`PATCH /v1/subscriptions/{id}`).
func (c *Client) UpdateSubscription(ctx context.Context, subscriptionID string, req UpdateSubscriptionRequest) (*Subscription, error) {
	trimmed := strings.TrimSpace(subscriptionID)
	if trimmed == "" || trimmed == "." || trimmed == ".." || strings.ContainsAny(trimmed, "/\\") {
		return nil, &APIError{Operation: "update_subscription", Status: http.StatusUnprocessableEntity, Message: "polar: subscription_id must not be empty"}
	}
	var out Subscription
	if err := c.doJSON(ctx, "update_subscription", http.MethodPatch, "/subscriptions/"+url.PathEscape(trimmed), req, &out, true); err != nil {
		return nil, err
	}
	return &out, nil
}

// CancelSubscription schedules cancel_at_period_end on a Polar subscription.
func (c *Client) CancelSubscription(ctx context.Context, subscriptionID, reason, comment string) (*Subscription, error) {
	cancel := true
	req := UpdateSubscriptionRequest{CancelAtPeriodEnd: &cancel}
	if r := strings.TrimSpace(reason); r != "" {
		req.CustomerCancellationReason = &r
	}
	if cm := strings.TrimSpace(comment); cm != "" {
		req.CustomerCancellationComment = &cm
	}
	return c.UpdateSubscription(ctx, subscriptionID, req)
}

// UncancelSubscription clears cancel_at_period_end on a Polar subscription.
func (c *Client) UncancelSubscription(ctx context.Context, subscriptionID string) (*Subscription, error) {
	cancel := false
	return c.UpdateSubscription(ctx, subscriptionID, UpdateSubscriptionRequest{CancelAtPeriodEnd: &cancel})
}

// RevokeSubscription immediately revokes a Polar subscription (`DELETE /v1/subscriptions/{id}`).
func (c *Client) RevokeSubscription(ctx context.Context, subscriptionID string) (*Subscription, error) {
	trimmed := strings.TrimSpace(subscriptionID)
	if trimmed == "" || trimmed == "." || trimmed == ".." || strings.ContainsAny(trimmed, "/\\") {
		return nil, &APIError{Operation: "revoke_subscription", Status: http.StatusUnprocessableEntity, Message: "polar: subscription_id must not be empty"}
	}
	var out Subscription
	if err := c.doJSON(ctx, "revoke_subscription", http.MethodDelete, "/subscriptions/"+url.PathEscape(trimmed), nil, &out, true); err != nil {
		return nil, err
	}
	return &out, nil
}

// ApplyRetentionDiscount attaches discountID to subscriptionID via PATCH /v1/subscriptions/{id}.
func (c *Client) ApplyRetentionDiscount(ctx context.Context, subscriptionID, discountID string) (*Subscription, error) {
	did := strings.TrimSpace(discountID)
	if did == "" {
		return nil, &APIError{Operation: "apply_retention_discount", Status: http.StatusUnprocessableEntity, Message: "polar: discount_id must not be empty"}
	}
	return c.UpdateSubscription(ctx, subscriptionID, UpdateSubscriptionRequest{DiscountID: &did})
}

// ExtendBillingPeriodByMonths extends a subscription's current billing period end by
// freeMonths whole UTC months (clamping month-end days via AddUTCMonths) and PATCHes Polar.
func (c *Client) ExtendBillingPeriodByMonths(ctx context.Context, subscriptionID string, currentPeriodEnd time.Time, freeMonths int) (*Subscription, time.Time, error) {
	if currentPeriodEnd.IsZero() {
		return nil, time.Time{}, &APIError{Operation: "extend_billing_period", Status: http.StatusUnprocessableEntity, Message: "polar: current_period_end is required"}
	}
	target := ComputeFreeMonthExtensionEnd(currentPeriodEnd, freeMonths)
	sub, err := c.UpdateSubscription(ctx, subscriptionID, UpdateSubscriptionRequest{CurrentBillingPeriodEnd: &target})
	if err != nil {
		return nil, time.Time{}, err
	}
	return sub, target, nil
}

// CreateCustomerPortalSession creates a Polar customer portal session for externalCustomerID.
func (c *Client) CreateCustomerPortalSession(ctx context.Context, externalCustomerID string) (*CustomerPortalSession, error) {
	trimmed := strings.TrimSpace(externalCustomerID)
	if trimmed == "" {
		return nil, &APIError{Operation: "create_portal_session", Status: http.StatusUnprocessableEntity, Message: "polar: external_customer_id must not be empty"}
	}
	body := map[string]string{"external_customer_id": trimmed}
	var out CustomerPortalSession
	if err := c.doJSON(ctx, "create_portal_session", http.MethodPost, "/customer-sessions/", body, &out, true); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetCustomerStateByExternalID retrieves Polar's customer entitlement state for
// externalID, returning (nil, nil) when Polar responds 404.
func (c *Client) GetCustomerStateByExternalID(ctx context.Context, externalID string) (*CustomerState, error) {
	trimmed := strings.TrimSpace(externalID)
	if trimmed == "" || trimmed == "." || trimmed == ".." || strings.ContainsAny(trimmed, "/\\") {
		return nil, &APIError{Operation: "customer_state", Status: http.StatusUnprocessableEntity, Message: "polar: external_id must be a valid non-empty identifier"}
	}
	path := "/customers/external/" + url.PathEscape(trimmed) + "/state"
	var out CustomerState
	err := c.doJSON(ctx, "customer_state", http.MethodGet, path, nil, &out, true)
	if IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// ListOrdersOptions filters Polar orders list queries.
type ListOrdersOptions struct {
	OrganizationID string
	ProductID      string
	CustomerID     string
	Page           int
	Limit          int
}

// ListOrders lists orders from Polar's v1 orders endpoint.
func (c *Client) ListOrders(ctx context.Context, opts ListOrdersOptions) (*OrderList, error) {
	q := url.Values{}
	if opts.OrganizationID != "" {
		q.Set("organization_id", opts.OrganizationID)
	}
	if opts.ProductID != "" {
		q.Set("product_id", opts.ProductID)
	}
	if opts.CustomerID != "" {
		q.Set("customer_id", opts.CustomerID)
	}
	if opts.Page > 0 {
		q.Set("page", strconv.Itoa(opts.Page))
	}
	if opts.Limit > 0 {
		q.Set("limit", strconv.Itoa(opts.Limit))
	}
	path := "/orders/"
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	var out OrderList
	if err := c.doJSON(ctx, "list_orders", http.MethodGet, path, nil, &out, true); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListSubscriptionsOptions filters Polar subscription queries.
type ListSubscriptionsOptions struct {
	OrganizationID string
	ProductID      string
	CustomerID     string
	Active         *bool
	Page           int
	Limit          int
}

// ListSubscriptions lists subscriptions from Polar's v1 subscriptions endpoint.
func (c *Client) ListSubscriptions(ctx context.Context, opts ListSubscriptionsOptions) (*SubscriptionList, error) {
	q := url.Values{}
	if opts.OrganizationID != "" {
		q.Set("organization_id", opts.OrganizationID)
	}
	if opts.ProductID != "" {
		q.Set("product_id", opts.ProductID)
	}
	if opts.CustomerID != "" {
		q.Set("customer_id", opts.CustomerID)
	}
	if opts.Active != nil {
		q.Set("active", strconv.FormatBool(*opts.Active))
	}
	if opts.Page > 0 {
		q.Set("page", strconv.Itoa(opts.Page))
	}
	if opts.Limit > 0 {
		q.Set("limit", strconv.Itoa(opts.Limit))
	}
	path := "/subscriptions/"
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	var out SubscriptionList
	if err := c.doJSON(ctx, "list_subscriptions", http.MethodGet, path, nil, &out, true); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetProduct retrieves a Polar product by ID.
func (c *Client) GetProduct(ctx context.Context, productID string) (*Product, error) {
	trimmed := strings.TrimSpace(productID)
	if trimmed == "" || trimmed == "." || trimmed == ".." || strings.ContainsAny(trimmed, "/\\") {
		return nil, &APIError{Operation: "get_product", Status: http.StatusUnprocessableEntity, Message: "polar: product_id must not be empty"}
	}
	var out Product
	if err := c.doJSON(ctx, "get_product", http.MethodGet, "/products/"+url.PathEscape(trimmed), nil, &out, true); err != nil {
		return nil, err
	}
	return &out, nil
}

// ValidateLicenseKey validates a license key via Polar's public customer-portal
// license key endpoint (does not require an access token).
func (c *Client) ValidateLicenseKey(ctx context.Context, req ValidateLicenseKeyRequest) (*ValidatedLicenseKey, error) {
	req.Key = strings.TrimSpace(req.Key)
	req.OrganizationID = strings.TrimSpace(req.OrganizationID)
	if req.Key == "" || req.OrganizationID == "" {
		return nil, &APIError{Operation: "validate_license_key", Status: http.StatusUnprocessableEntity, Message: "polar: key and organization_id are required"}
	}
	var out ValidatedLicenseKey
	if err := c.doJSON(ctx, "validate_license_key", http.MethodPost, "/customer-portal/license-keys/validate", req, &out, false); err != nil {
		return nil, err
	}
	return &out, nil
}

// ActivateLicenseKey activates a Polar license key instance via Polar's public
// customer-portal endpoint.
func (c *Client) ActivateLicenseKey(ctx context.Context, req ActivateLicenseKeyRequest) (*LicenseKeyActivation, error) {
	req.Key = strings.TrimSpace(req.Key)
	req.OrganizationID = strings.TrimSpace(req.OrganizationID)
	req.Label = strings.TrimSpace(req.Label)
	if req.Key == "" || req.OrganizationID == "" || req.Label == "" {
		return nil, &APIError{Operation: "activate_license_key", Status: http.StatusUnprocessableEntity, Message: "polar: key, organization_id, and label are required"}
	}
	var out LicenseKeyActivation
	if err := c.doJSON(ctx, "activate_license_key", http.MethodPost, "/customer-portal/license-keys/activate", req, &out, false); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeactivateLicenseKey releases a Polar license key activation via Polar's
// public customer-portal endpoint.
func (c *Client) DeactivateLicenseKey(ctx context.Context, req DeactivateLicenseKeyRequest) error {
	req.Key = strings.TrimSpace(req.Key)
	req.OrganizationID = strings.TrimSpace(req.OrganizationID)
	req.ActivationID = strings.TrimSpace(req.ActivationID)
	if req.Key == "" || req.OrganizationID == "" || req.ActivationID == "" {
		return &APIError{Operation: "deactivate_license_key", Status: http.StatusUnprocessableEntity, Message: "polar: key, organization_id, and activation_id are required"}
	}
	return c.doJSON(ctx, "deactivate_license_key", http.MethodPost, "/customer-portal/license-keys/deactivate", req, nil, false)
}

// IngestMeterEvents submits usage meter events to Polar.
func (c *Client) IngestMeterEvents(ctx context.Context, events []MeterEvent) error {
	if len(events) == 0 {
		return nil
	}
	body := map[string]any{"events": events}
	return c.doJSON(ctx, "ingest_events", http.MethodPost, "/events/ingest", body, nil, true)
}

func (c *Client) doJSON(ctx context.Context, op, method, path string, reqBody, out any, requireAuth bool) error {
	if requireAuth && !c.cfg.Enabled {
		return ErrDisabled
	}
	base, err := c.cfg.APIBaseURL()
	if err != nil {
		return &APIError{Operation: op, Status: http.StatusInternalServerError, Message: err.Error()}
	}
	token := c.cfg.AccessToken()
	if requireAuth && token == "" {
		return ErrMissingToken
	}

	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("polar: marshal %s request: %w", op, err)
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, base+path, bodyReader)
	if err != nil {
		return fmt.Errorf("polar: build %s request: %w", op, err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Polar-Version", c.cfg.ResolvedAPIVersion())
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if requireAuth && token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return &APIError{Operation: op, Status: http.StatusBadGateway, Message: fmt.Sprintf("polar: %s transport error", op), Err: err}
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseBytes+1))
	if err != nil {
		return &APIError{Operation: op, Status: http.StatusBadGateway, Message: fmt.Sprintf("polar: %s read body error", op), Err: err}
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		apiErr := &APIError{
			Operation: op,
			Status:    resp.StatusCode,
			Message:   fmt.Sprintf("polar: %s failed with HTTP %d", op, resp.StatusCode),
		}
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable {
			apiErr.RetryAfter = parseRetryAfter(resp.Header.Get("Retry-After"), time.Now().UTC())
		}
		return apiErr
	}

	if len(respBytes) > maxAPIResponseBytes {
		return &APIError{
			Operation: op,
			Status:    http.StatusBadGateway,
			Message:   fmt.Sprintf("polar: %s response exceeds size limit", op),
		}
	}

	if out != nil {
		data := bytes.TrimSpace(respBytes)
		if len(data) == 0 || bytes.Equal(data, []byte("null")) {
			return &APIError{
				Operation: op,
				Status:    http.StatusBadGateway,
				Message:   fmt.Sprintf("polar: %s missing response object", op),
			}
		}
		if err := json.Unmarshal(data, out); err != nil {
			return &APIError{
				Operation: op,
				Status:    http.StatusBadGateway,
				Message:   fmt.Sprintf("polar: decode %s response", op),
				Err:       err,
			}
		}
	}
	return nil
}

func parseRetryAfter(value string, now time.Time) time.Duration {
	ra := strings.TrimSpace(value)
	if ra == "" {
		return 0
	}
	if secs, err := strconv.ParseInt(ra, 10, 64); err == nil {
		if secs <= 0 {
			return 0
		}
		const maxSecs = int64(math.MaxInt64 / time.Second)
		if secs > maxSecs {
			return time.Duration(maxSecs) * time.Second
		}
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(ra); err == nil {
		if now.IsZero() {
			now = time.Now().UTC()
		}
		d := t.UTC().Sub(now.UTC())
		if d <= 0 {
			return 0
		}
		return d
	}
	return 0
}
