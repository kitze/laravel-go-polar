package polar

import (
	"encoding/json"
	"fmt"
	"time"
)

// CreateCheckoutRequest creates a hosted Polar checkout session.
type CreateCheckoutRequest struct {
	Products           []string       `json:"products"`
	SuccessURL         string         `json:"success_url,omitempty"`
	ReturnURL          string         `json:"return_url,omitempty"`
	ExternalCustomerID string         `json:"external_customer_id,omitempty"`
	CustomerEmail      string         `json:"customer_email,omitempty"`
	CustomerName       string         `json:"customer_name,omitempty"`
	DiscountID         string         `json:"discount_id,omitempty"`
	Amount             *int64         `json:"amount,omitempty"`
	Metadata           map[string]any `json:"metadata,omitempty"`
}

// CheckoutSession represents a Polar checkout session response.
type CheckoutSession struct {
	ID             string `json:"id"`
	URL            string `json:"url"`
	Status         string `json:"status,omitempty"`
	ProductPriceID string `json:"product_price_id,omitempty"`
	ExpiresAt      string `json:"expires_at,omitempty"`
}

// CreateCustomerRequest creates a Polar customer record via POST /v1/customers/.
type CreateCustomerRequest struct {
	Email      string         `json:"email"`
	Name       string         `json:"name,omitempty"`
	ExternalID string         `json:"external_id,omitempty"`
	Metadata   map[string]any `json:"metadata,omitempty"`
}

// Customer represents a Polar customer returned by /v1/customers/.
type Customer struct {
	ID             string         `json:"id"`
	Email          string         `json:"email"`
	Name           string         `json:"name,omitempty"`
	ExternalID     string         `json:"external_id,omitempty"`
	OrganizationID string         `json:"organization_id,omitempty"`
	CreatedAt      string         `json:"created_at,omitempty"`
	ModifiedAt     string         `json:"modified_at,omitempty"`
	Metadata       map[string]any `json:"metadata,omitempty"`
}

// DiscountRef represents an active discount attached to a Polar subscription.
type DiscountRef struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
}

// UpdateSubscriptionRequest is the PATCH payload for /v1/subscriptions/{id}.
type UpdateSubscriptionRequest struct {
	ProductID                   *string    `json:"product_id,omitempty"`
	ProrationBehavior           *string    `json:"proration_behavior,omitempty"`
	DiscountID                  *string    `json:"discount_id,omitempty"`
	Seats                       *int       `json:"seats,omitempty"`
	CancelAtPeriodEnd           *bool      `json:"cancel_at_period_end,omitempty"`
	CustomerCancellationReason  *string    `json:"customer_cancellation_reason,omitempty"`
	CustomerCancellationComment *string    `json:"customer_cancellation_comment,omitempty"`
	CurrentBillingPeriodEnd     *time.Time `json:"current_billing_period_end,omitempty"`
	Revoke                      *bool      `json:"revoke,omitempty"`
}

// CustomerPortalSession represents a Polar customer portal session response.
type CustomerPortalSession struct {
	ID                string `json:"id"`
	CustomerPortalURL string `json:"customer_portal_url"`
}

// String redacts the sensitive portal URL.
func (s CustomerPortalSession) String() string {
	return fmt.Sprintf("CustomerPortalSession{ID:%q, CustomerPortalURL:[REDACTED]}", s.ID)
}

// Subscription represents a Polar recurring subscription.
type Subscription struct {
	ID                string       `json:"id"`
	Status            string       `json:"status"`
	Amount            int64        `json:"amount"`
	Currency          string       `json:"currency"`
	RecurringInterval string       `json:"recurring_interval"`
	CancelAtPeriodEnd bool         `json:"cancel_at_period_end"`
	CurrentPeriodEnd  string       `json:"current_period_end,omitempty"`
	StartedAt         string       `json:"started_at,omitempty"`
	EndsAt            string       `json:"ends_at,omitempty"`
	TrialEnd          string       `json:"trial_end,omitempty"`
	ModifiedAt        string       `json:"modified_at,omitempty"`
	ProductID         string       `json:"product_id,omitempty"`
	CustomerID        string       `json:"customer_id,omitempty"`
	DiscountID        *string      `json:"discount_id,omitempty"`
	Discount          *DiscountRef `json:"discount,omitempty"`
	Seats             *int         `json:"seats,omitempty"`
}

// GrantedBenefit represents a Polar granted benefit on a customer.
type GrantedBenefit struct {
	ID          string          `json:"id"`
	BenefitID   string          `json:"benefit_id"`
	BenefitType string          `json:"benefit_type"`
	GrantedAt   string          `json:"granted_at,omitempty"`
	Properties  json.RawMessage `json:"properties,omitempty"`
}

// CustomerMeter represents a usage meter on a Polar customer.
type CustomerMeter struct {
	ID            string  `json:"id"`
	MeterID       string  `json:"meter_id"`
	CreditedUnits int64   `json:"credited_units"`
	ConsumedUnits float64 `json:"consumed_units"`
	Balance       float64 `json:"balance"`
}

// CustomerState represents Polar's unified customer entitlement state.
type CustomerState struct {
	ID                  string           `json:"id"`
	ExternalID          string           `json:"external_id,omitempty"`
	Email               string           `json:"email,omitempty"`
	ActiveSubscriptions []Subscription   `json:"active_subscriptions"`
	GrantedBenefits     []GrantedBenefit `json:"granted_benefits"`
	ActiveMeters        []CustomerMeter  `json:"active_meters"`
}

// HasBenefit reports whether the customer holds the given Polar benefit ID.
func (s *CustomerState) HasBenefit(benefitID string) bool {
	if s == nil || benefitID == "" {
		return false
	}
	for _, b := range s.GrantedBenefits {
		if b.BenefitID == benefitID {
			return true
		}
	}
	return false
}

// HasActiveSubscription reports whether the customer has an active or trialing subscription.
func (s *CustomerState) HasActiveSubscription() bool {
	if s == nil {
		return false
	}
	for _, sub := range s.ActiveSubscriptions {
		if sub.Status == "active" || sub.Status == "trialing" {
			return true
		}
	}
	return false
}

// MeterEvent represents a usage event ingested into Polar meters.
type MeterEvent struct {
	Name               string         `json:"name"`
	ExternalCustomerID string         `json:"external_customer_id"`
	ExternalID         string         `json:"external_id,omitempty"`
	Timestamp          string         `json:"timestamp,omitempty"`
	Metadata           map[string]any `json:"metadata,omitempty"`
}

// Order represents a Polar order object.
type Order struct {
	ID             string          `json:"id"`
	Status         string          `json:"status"`
	Paid           bool            `json:"paid"`
	Amount         int64           `json:"amount"`
	NetAmount      int64           `json:"net_amount"`
	TotalAmount    int64           `json:"total_amount"`
	RefundedAmount int64           `json:"refunded_amount"`
	Currency       string          `json:"currency"`
	CustomerID     string          `json:"customer_id"`
	ProductID      string          `json:"product_id,omitempty"`
	CheckoutID     string          `json:"checkout_id,omitempty"`
	CreatedAt      string          `json:"created_at,omitempty"`
	Metadata       map[string]any  `json:"metadata,omitempty"`
	Customer       *OrderCustomer  `json:"customer,omitempty"`
	Raw            json.RawMessage `json:"-"`
}

// EffectiveAmount returns the order's minor-unit amount, preferring NetAmount
// (canonical from Polar API 2026-10 onward), falling back to legacy Amount,
// and finally TotalAmount.
func (o Order) EffectiveAmount() int64 {
	if o.NetAmount > 0 {
		return o.NetAmount
	}
	if o.Amount > 0 {
		return o.Amount
	}
	return o.TotalAmount
}

// OrderCustomer is the embedded customer summary on Polar orders/subscriptions.
type OrderCustomer struct {
	ID         string `json:"id"`
	Email      string `json:"email,omitempty"`
	ExternalID string `json:"external_id,omitempty"`
	DeletedAt  string `json:"deleted_at,omitempty"`
}

// Pagination holds Polar list pagination metadata.
type Pagination struct {
	TotalCount int `json:"total_count"`
	MaxPage    int `json:"max_page"`
}

// OrderList is a paginated list of Polar orders.
type OrderList struct {
	Items      []Order    `json:"items"`
	Pagination Pagination `json:"pagination"`
}

// SubscriptionList is a paginated list of Polar subscriptions.
type SubscriptionList struct {
	Items      []Subscription `json:"items"`
	Pagination Pagination     `json:"pagination"`
}

// Product represents a Polar product object.
type Product struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	OrganizationID string `json:"organization_id"`
	IsRecurring    bool   `json:"is_recurring"`
	IsArchived     bool   `json:"is_archived"`
}

// ValidateLicenseKeyRequest validates a license key against Polar's public
// customer-portal endpoint.
type ValidateLicenseKeyRequest struct {
	Key            string         `json:"key"`
	OrganizationID string         `json:"organization_id"`
	ActivationID   string         `json:"activation_id,omitempty"`
	BenefitID      string         `json:"benefit_id,omitempty"`
	CustomerID     string         `json:"customer_id,omitempty"`
	IncrementUsage *int           `json:"increment_usage,omitempty"`
	Conditions     map[string]any `json:"conditions,omitempty"`
}

// ValidatedLicenseKey is the response returned by Polar license key validation.
type ValidatedLicenseKey struct {
	ID               string         `json:"id"`
	OrganizationID   string         `json:"organization_id"`
	CustomerID       string         `json:"customer_id"`
	BenefitID        string         `json:"benefit_id"`
	Key              string         `json:"key"`
	DisplayKey       string         `json:"display_key"`
	Status           string         `json:"status"`
	LimitActivations *int           `json:"limit_activations,omitempty"`
	Usage            int            `json:"usage"`
	LimitUsage       *int           `json:"limit_usage,omitempty"`
	Validations      int            `json:"validations"`
	ExpiresAt        string         `json:"expires_at,omitempty"`
	Customer         *OrderCustomer `json:"customer,omitempty"`
}

// ActivateLicenseKeyRequest activates a Polar license key instance.
type ActivateLicenseKeyRequest struct {
	Key            string         `json:"key"`
	OrganizationID string         `json:"organization_id"`
	Label          string         `json:"label"`
	Conditions     map[string]any `json:"conditions,omitempty"`
	Meta           map[string]any `json:"meta,omitempty"`
}

// LicenseKeyActivation is the response from activating a Polar license key.
type LicenseKeyActivation struct {
	ID           string               `json:"id"`
	LicenseKeyID string               `json:"license_key_id"`
	Label        string               `json:"label"`
	CreatedAt    string               `json:"created_at,omitempty"`
	LicenseKey   *ValidatedLicenseKey `json:"license_key,omitempty"`
}

// DeactivateLicenseKeyRequest releases a Polar license key activation.
type DeactivateLicenseKeyRequest struct {
	Key            string `json:"key"`
	OrganizationID string `json:"organization_id"`
	ActivationID   string `json:"activation_id"`
}
