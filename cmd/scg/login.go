package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/data-insights-ai/rho-scg/internal/config"
	"github.com/data-insights-ai/rho-scg/internal/login"
)

// runLogin signs this machine in without anyone copying a key: the platform
// hands out a short code, the person approves it in the browser, and the
// CLI collects a key of that organization once. The key is stored in the
// user's config directory with owner-only permissions.
func runLogin(ctx context.Context, args []string) error {
	fs := newFlags("login")
	noBrowser := fs.Bool("no-browser", false, "print the link instead of opening the browser")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	cfg := config.Load()
	if !login.Secure(cfg.PlatformBaseURL) {
		return fmt.Errorf("refusing to sign in over %s: use https", cfg.PlatformBaseURL)
	}
	client := &http.Client{Timeout: 30 * time.Second}
	return login.Device(ctx, client, cfg.PlatformBaseURL, *noBrowser, os.Stdout)
}

// runLogout forgets the stored key. The key itself keeps working until it
// is revoked in the organization page; say so.
func runLogout(args []string) error {
	fs := newFlags("logout")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	return login.Logout(os.Stdout)
}
