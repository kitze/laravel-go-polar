package polar

import (
	"errors"
	"strings"
	"time"
)

const (
	// TrialRetentionMinAge is the minimum elapsed trial duration (48h) required
	// before a trialing subscription becomes eligible for a retention discount
	// (prevents Day-0 trial discount farming).
	TrialRetentionMinAge = 48 * time.Hour

	// RetentionMonthlyDiscountPercent is the default monthly retention discount percentage.
	RetentionMonthlyDiscountPercent = 50
	// RetentionMonthlyDiscountMonths is the default duration for monthly retention discounts.
	RetentionMonthlyDiscountMonths = 3
	// RetentionAnnualDiscountPercent is the default annual retention discount percentage.
	RetentionAnnualDiscountPercent = 30
)

var (
	ErrRetentionExistingDiscount = errors.New("polar: subscription already has an active discount")
	ErrRetentionInactiveSub      = errors.New("polar: retention offers require an active subscription without pending cancellation")
	ErrRetentionFreshTrial       = errors.New("polar: retention discount is not yet available for a brand-new trial")
)

// IsEligibleForRetentionDiscount checks Day-0 retention discount eligibility.
// Paid `active` subscriptions are eligible immediately. `trialing` subscriptions
// require BOTH an active product activation AND at least TrialRetentionMinAge (48h)
// elapsed since createdAt to prevent Day-0 trial discount farming.
func IsEligibleForRetentionDiscount(createdAt time.Time, hasActiveActivation bool, status string, now time.Time) bool {
	norm := strings.ToLower(strings.TrimSpace(status))
	if norm != "trialing" {
		return norm == "active"
	}
	if !hasActiveActivation || createdAt.IsZero() {
		return false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return now.UTC().Sub(createdAt.UTC()) >= TrialRetentionMinAge
}

// CanApplyRetentionDiscount validates whether a live Polar subscription can
// receive a retention discount (checks existing discount, active/trialing status,
// non-canceled state, and Day-0 trial guard).
func CanApplyRetentionDiscount(sub *Subscription, createdAt time.Time, hasActiveActivation bool, now time.Time) error {
	if sub == nil {
		return ErrRetentionInactiveSub
	}
	if (sub.DiscountID != nil && strings.TrimSpace(*sub.DiscountID) != "") || sub.Discount != nil {
		return ErrRetentionExistingDiscount
	}
	norm := strings.ToLower(strings.TrimSpace(sub.Status))
	if (norm != "active" && norm != "trialing") || sub.CancelAtPeriodEnd {
		return ErrRetentionInactiveSub
	}
	if norm == "trialing" && !IsEligibleForRetentionDiscount(createdAt, hasActiveActivation, norm, now) {
		return ErrRetentionFreshTrial
	}
	return nil
}

// AddUTCMonths adds whole UTC calendar months to date while clamping month-end
// overflow days (for example Jan 31 + 1 month -> Feb 28 or Feb 29 on leap years).
func AddUTCMonths(date time.Time, months int) time.Time {
	d := date.UTC()
	totalMonths := (d.Year()*12 + int(d.Month()-1)) + months
	targetYear := totalMonths / 12
	rem := totalMonths % 12
	if rem < 0 {
		rem += 12
		targetYear--
	}
	targetMonth := time.Month(rem + 1)
	lastDay := time.Date(targetYear, targetMonth+1, 0, 0, 0, 0, 0, time.UTC).Day()
	day := min(d.Day(), lastDay)
	return time.Date(targetYear, targetMonth, day, d.Hour(), d.Minute(), d.Second(), d.Nanosecond(), time.UTC)
}

// ComputeFreeMonthExtensionEnd calculates the extended billing period end timestamp
// for a free-month retention offer (defaults to 1 month when freeMonths <= 0).
func ComputeFreeMonthExtensionEnd(currentPeriodEnd time.Time, freeMonths int) time.Time {
	if freeMonths <= 0 {
		freeMonths = 1
	}
	return AddUTCMonths(currentPeriodEnd, freeMonths)
}
