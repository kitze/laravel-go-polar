# laravel-go-polar

[![Go Reference](https://pkg.go.dev/badge/github.com/kitze/laravel-go-polar.svg)](https://pkg.go.dev/github.com/kitze/laravel-go-polar)
[![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Polar v1 billing API client (checkouts, subscriptions, orders, meters, license keys) and verified Standard Webhooks HMAC-SHA256 handler for Laravel for Go.

Built for [Laravel for Go (`go.laravel.com`)](https://go.laravel.com).

## Installation

```bash
go get github.com/kitze/laravel-go-polar
```

## Key Features

- Complete Polar v1 REST client for checkouts, customer portal sessions, orders, subscriptions, meters, and license keys.
- Standard Webhooks HMAC-SHA256 signature verification with replay window checks and pluggable deduplication.
- Callback and typed event hooks (`c.OnWebhook`) for subscription/order lifecycle automation.
- Supports both Polar production and sandbox environments via environment configuration.

## Quick Start

Register the package in your Laravel for Go `bootstrap/app.go`:

```go
package bootstrap

import (
	"github.com/kitze/laravel-go-polar"
	laravel "go.laravel.com"
)

func Options() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{
			polar.New(),
		},
	}
}

// Retrieve inside any handler:
// client := polar.From(r).Client()
```

## Verification

```bash
go vet ./...
go test -race -count=1 ./...
```

## License

MIT — see [LICENSE](LICENSE).
