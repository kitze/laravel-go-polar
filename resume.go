package polar

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultResumeTokenTTL is the default 10-day expiration for 1-click resume links.
	DefaultResumeTokenTTL = 10 * 24 * time.Hour
	resumeTokenDomain     = "polar-subscription-resume"
)

// ResumeTokenStatus classifies a subscription's 1-click resume eligibility.
type ResumeTokenStatus string

const (
	ResumeStatusInvalid       ResumeTokenStatus = "invalid"
	ResumeStatusEnded         ResumeTokenStatus = "ended"
	ResumeStatusAlreadyActive ResumeTokenStatus = "already_active"
	ResumeStatusResumable     ResumeTokenStatus = "resumable"
)

func computeResumeSignature(secret, payload string) string {
	// Domain-separated key derivation: key = HMAC-SHA256(secret, "polar-subscription-resume").
	kMac := hmac.New(sha256.New, []byte(secret))
	_, _ = kMac.Write([]byte(resumeTokenDomain))
	derived := kMac.Sum(nil)

	sigMac := hmac.New(sha256.New, derived)
	_, _ = sigMac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(sigMac.Sum(nil))
}

// SignResumeToken mints a domain-separated HMAC-SHA256 signed 1-click subscription
// resume token (`<subscriptionID>.<expiresAtMs>.<sig>`). Returns "" if secret or
// subscriptionID is empty (fail closed).
func SignResumeToken(secret, subscriptionID string, now time.Time, ttl time.Duration) string {
	secret = strings.TrimSpace(secret)
	subscriptionID = strings.TrimSpace(subscriptionID)
	if secret == "" || subscriptionID == "" || strings.Contains(subscriptionID, ".") {
		return ""
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if ttl <= 0 {
		ttl = DefaultResumeTokenTTL
	}
	expiresAtMs := now.UTC().UnixMilli() + ttl.Milliseconds()
	payload := subscriptionID + "." + strconv.FormatInt(expiresAtMs, 10)
	return payload + "." + computeResumeSignature(secret, payload)
}

// VerifyResumeToken verifies signature and expiration of a signed 1-click resume
// token in constant time, returning (subscriptionID, true) on success.
func VerifyResumeToken(secret, token string, now time.Time) (string, bool) {
	secret = strings.TrimSpace(secret)
	if secret == "" || strings.TrimSpace(token) == "" {
		return "", false
	}
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return "", false
	}
	subID, expStr, sig := parts[0], parts[1], parts[2]
	expected := computeResumeSignature(secret, subID+"."+expStr)
	if len(sig) != len(expected) || subtle.ConstantTimeCompare([]byte(sig), []byte(expected)) != 1 {
		return "", false
	}
	expMs, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil {
		return "", false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if expMs <= now.UTC().UnixMilli() {
		return "", false
	}
	return subID, true
}

// BuildResumeURL formats `<baseURL>/resume?token=<token>` for 1-click resume emails.
func BuildResumeURL(baseURL, token string) string {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	u, err := url.Parse(base)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "/resume?token=" + url.QueryEscape(token)
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/resume"
	q := u.Query()
	q.Set("token", token)
	u.RawQuery = q.Encode()
	return u.String()
}

// EvaluateResumeStatus inspects a Polar subscription to determine whether a
// 1-click resume flow should show ended, already_active, resumable, or invalid.
func EvaluateResumeStatus(sub *Subscription) ResumeTokenStatus {
	if sub == nil || strings.TrimSpace(sub.ID) == "" {
		return ResumeStatusInvalid
	}
	status := strings.ToLower(strings.TrimSpace(sub.Status))
	if IsTerminalSubscriptionStatus(status) {
		return ResumeStatusEnded
	}
	switch status {
	case "active", "trialing":
		if sub.CancelAtPeriodEnd {
			return ResumeStatusResumable
		}
		return ResumeStatusAlreadyActive
	default:
		return ResumeStatusInvalid
	}
}
