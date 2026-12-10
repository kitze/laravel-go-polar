// Package polar provides a Polar.sh v1 API client, Standard Webhooks HMAC-SHA256
// signature verification with replay protection and atomic deduplication, and
// Laravel for Go package integration.
package polar

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

const (
	DefaultAPIVersion              = "2026-10"
	MinWebhookToleranceSeconds     = 1
	MaxWebhookToleranceSeconds     = 3600
	DefaultWebhookToleranceSeconds = 300
	DefaultWebhookDedupTTLSeconds  = 86400
	DefaultWebhookPath             = "/webhooks/polar"
)

// Environment selects Polar sandbox or production API endpoints.
type Environment string

const (
	EnvSandbox    Environment = "sandbox"
	EnvProduction Environment = "production"
)

// ParseEnvironment strictly parses POLAR_ENV ("sandbox" or "production").
func ParseEnvironment(raw string) (Environment, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "sandbox":
		return EnvSandbox, nil
	case "production":
		return EnvProduction, nil
	default:
		return "", fmt.Errorf("polar: invalid POLAR_ENV %q; expected \"sandbox\" or \"production\"", raw)
	}
}

// APIBaseURL returns the default Polar v1 API base URL for env.
func (e Environment) APIBaseURL() string {
	if e == EnvProduction {
		return "https://api.polar.sh/v1"
	}
	return "https://sandbox-api.polar.sh/v1"
}

// Config configures the polar package and API client.
type Config struct {
	Enabled                       bool
	Env                           string
	AccessTokenSandbox            string
	AccessTokenProd               string
	WebhookSecretSandbox          string
	WebhookSecretProd             string
	WebhookSecretSecondarySandbox string
	WebhookSecretSecondaryProd    string
	BenefitProIDSandbox           string
	BenefitProIDProd              string
	WebhookPath                   string
	WebhookToleranceSeconds       int
	WebhookDedupTTLSeconds        int
	APIBaseURLOverride            string
	// APIVersion pins the Polar-Version HTTP request header (defaults to DefaultAPIVersion).
	APIVersion                    string
	HTTPClient                    *http.Client

	// DisableLegacyRawKeyFallback disables accepting legacy raw UTF-8 whsec_ signatures
	// and enforces strict Standard Webhooks base64 key decoding only.
	DisableLegacyRawKeyFallback bool

	// OnWebhook is an optional callback invoked by the auto-mounted webhook route
	// when Enabled is true and OnWebhook is non-nil.
	OnWebhook WebhookCallback
	// DedupStore optionally overrides the default in-memory webhook dedup store.
	DedupStore DedupStore
}

// Environment parses and validates Config.Env.
func (c Config) Environment() (Environment, error) {
	env := strings.TrimSpace(c.Env)
	if env == "" {
		return EnvSandbox, nil
	}
	return ParseEnvironment(env)
}

// APIBaseURL returns the active Polar API base URL (without trailing slash).
func (c Config) APIBaseURL() (string, error) {
	if custom := strings.TrimSpace(c.APIBaseURLOverride); custom != "" {
		return strings.TrimRight(custom, "/"), nil
	}
	env, err := c.Environment()
	if err != nil {
		return "", err
	}
	return env.APIBaseURL(), nil
}

// ResolvedAPIVersion returns the configured Polar API version header value,
// defaulting to DefaultAPIVersion ("2026-10") when APIVersion is empty.
func (c Config) ResolvedAPIVersion() string {
	if v := strings.TrimSpace(c.APIVersion); v != "" {
		return v
	}
	return DefaultAPIVersion
}

// AccessToken returns the trimmed access token for the active environment.
func (c Config) AccessToken() string {
	env, err := c.Environment()
	if err != nil {
		return ""
	}
	if env == EnvProduction {
		return strings.TrimSpace(c.AccessTokenProd)
	}
	return strings.TrimSpace(c.AccessTokenSandbox)
}

// WebhookSecret returns the trimmed webhook secret for the active environment.
func (c Config) WebhookSecret() string {
	env, err := c.Environment()
	if err != nil {
		return ""
	}
	if env == EnvProduction {
		return strings.TrimSpace(c.WebhookSecretProd)
	}
	return strings.TrimSpace(c.WebhookSecretSandbox)
}

// WebhookSecrets returns all configured webhook secrets for the active
// environment (primary plus optional secondary rotation secret).
func (c Config) WebhookSecrets() []string {
	env, err := c.Environment()
	if err != nil {
		return nil
	}
	var out []string
	if env == EnvProduction {
		if s := strings.TrimSpace(c.WebhookSecretProd); s != "" {
			out = append(out, s)
		}
		if s := strings.TrimSpace(c.WebhookSecretSecondaryProd); s != "" {
			out = append(out, s)
		}
	} else {
		if s := strings.TrimSpace(c.WebhookSecretSandbox); s != "" {
			out = append(out, s)
		}
		if s := strings.TrimSpace(c.WebhookSecretSecondarySandbox); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// ProBenefitID returns the configured Pro benefit ID for the active environment.
func (c Config) ProBenefitID() string {
	env, err := c.Environment()
	if err != nil {
		return ""
	}
	if env == EnvProduction {
		return strings.TrimSpace(c.BenefitProIDProd)
	}
	return strings.TrimSpace(c.BenefitProIDSandbox)
}

// ToleranceSeconds validates and returns the replay window in seconds.
func (c Config) ToleranceSeconds() (int64, error) {
	secs := c.WebhookToleranceSeconds
	if secs == 0 {
		secs = DefaultWebhookToleranceSeconds
	}
	if secs < MinWebhookToleranceSeconds || secs > MaxWebhookToleranceSeconds {
		return 0, fmt.Errorf("polar: POLAR_WEBHOOK_TOLERANCE_SECONDS must be between %d and %d", MinWebhookToleranceSeconds, MaxWebhookToleranceSeconds)
	}
	return int64(secs), nil
}

// DedupTTL returns the webhook deduplication TTL, clamped to at least the full
// replay tolerance window (2*tolerance + 1s) and guarded against duration overflow.
func (c Config) DedupTTL() time.Duration {
	secs := int64(c.WebhookDedupTTLSeconds)
	if secs <= 0 {
		secs = DefaultWebhookDedupTTLSeconds
	}
	if tol, err := c.ToleranceSeconds(); err == nil {
		minSecs := 2*tol + 1
		if secs < minSecs {
			secs = minSecs
		}
	}
	const maxSecs = int64(math.MaxInt64 / time.Second)
	if secs > maxSecs {
		secs = maxSecs
	}
	return time.Duration(secs) * time.Second
}

// NormalizedWebhookPath validates and normalizes WebhookPath.
func (c Config) NormalizedWebhookPath() (string, error) {
	p := strings.TrimSpace(c.WebhookPath)
	if p == "" {
		p = DefaultWebhookPath
	}
	if !strings.HasPrefix(p, "/") || strings.Contains(p, "//") || len(p) < 2 {
		return "", fmt.Errorf("polar: invalid POLAR_WEBHOOK_PATH %q; must start with '/'", p)
	}
	return strings.TrimRight(p, "/"), nil
}

// Package is the Laravel package wrapper for Polar billing.
type Package struct {
	configure []func(*Config)
	cfg       Config
	client    *Client
	dedup     DedupStore
}

// New creates a new Polar Laravel package.
func New(configure ...func(*Config)) *Package {
	return &Package{configure: configure}
}

// Register installs Polar into a Laravel application.
func (p *Package) Register(app *laravel.Registrar) error {
	env := app.Env()
	fallbackToken := env.String("POLAR_ACCESS_TOKEN", "")
	fallbackSecret := env.String("POLAR_WEBHOOK_SECRET", "")
	cfg := Config{
		Enabled:                 env.Bool("POLAR_ENABLED", false),
		Env:                     env.String("POLAR_ENV", string(EnvSandbox)),
		AccessTokenSandbox:      firstNonEmpty(env.String("POLAR_ACCESS_TOKEN_SANDBOX", ""), fallbackToken),
		AccessTokenProd:         firstNonEmpty(env.String("POLAR_ACCESS_TOKEN_PROD", ""), fallbackToken),
		WebhookSecretSandbox:    firstNonEmpty(env.String("POLAR_WEBHOOK_SECRET_SANDBOX", ""), fallbackSecret),
		WebhookSecretProd:       firstNonEmpty(env.String("POLAR_WEBHOOK_SECRET_PROD", ""), fallbackSecret),
		BenefitProIDSandbox:     env.String("POLAR_BENEFIT_PRO_ID_SANDBOX", ""),
		BenefitProIDProd:        env.String("POLAR_BENEFIT_PRO_ID_PROD", ""),
		WebhookPath:             env.String("POLAR_WEBHOOK_PATH", DefaultWebhookPath),
		WebhookToleranceSeconds: env.Int("POLAR_WEBHOOK_TOLERANCE_SECONDS", DefaultWebhookToleranceSeconds),
		WebhookDedupTTLSeconds:  env.Int("POLAR_WEBHOOK_DEDUP_TTL_SECONDS", DefaultWebhookDedupTTLSeconds),
		APIBaseURLOverride:      env.String("POLAR_API_BASE_URL", ""),
		APIVersion:              env.String("POLAR_API_VERSION", DefaultAPIVersion),
	}

	for _, fn := range p.configure {
		fn(&cfg)
	}

	if _, err := cfg.Environment(); err != nil {
		return err
	}
	if _, err := cfg.ToleranceSeconds(); err != nil {
		return err
	}
	webhookPath, err := cfg.NormalizedWebhookPath()
	if err != nil {
		return err
	}

	p.cfg = cfg
	p.client = NewClient(cfg)
	if cfg.DedupStore != nil {
		p.dedup = cfg.DedupStore
	} else {
		p.dedup = NewMemoryDedupStore()
	}

	app.Services(p)
	app.Services(p.client)

	if cfg.OnWebhook != nil {
		handler := p.WebhookHandler(cfg.OnWebhook)
		app.Bare(func(route *routing.Router, _ *config.Config) {
			route.Post(webhookPath, handler).Name("polar.webhook")
		})
	}
	return nil
}

// From returns the registered Polar Package from ctx.
func From(ctx context.Context) *Package {
	return laravel.ServicesOf[*Package](ctx)
}

// ClientFrom returns the registered Polar *Client from ctx.
func ClientFrom(ctx context.Context) *Client {
	return laravel.ServicesOf[*Client](ctx)
}

// Client returns the underlying Polar API client.
func (p *Package) Client() *Client { return p.client }

// Config returns the active Polar configuration.
func (p *Package) Config() Config { return p.cfg }

// WebhookHandler builds a Laravel web.Handler that verifies Polar Standard
// Webhooks signatures, deduplicates deliveries, and invokes onEvent.
func (p *Package) WebhookHandler(onEvent WebhookCallback) web.Handler {
	return NewWebhookHandler(p.cfg, p.dedup, onEvent)
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
