package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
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
	withPassword := fs.Bool("password", false, "sign in with an address and password instead of the browser")
	email := fs.String("email", "", "the address to sign in with (only with --password)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	cfg := config.Load()
	if !login.Secure(cfg.PlatformBaseURL) {
		return fmt.Errorf("refusing to sign in over %s: use https", cfg.PlatformBaseURL)
	}
	client := &http.Client{Timeout: 30 * time.Second}
	if *withPassword {
		// Deliberately no --password=value: a flag lands in the shell
		// history and in every process listing on the machine.
		password, err := login.ReadPassword(os.Stdin, os.Stdout)
		if err != nil {
			return fmt.Errorf("could not read the password: %w", err)
		}
		return login.Password(ctx, client, cfg.PlatformBaseURL, strings.TrimSpace(*email), password, os.Stdout)
	}
	if *email != "" {
		return errors.New("--email only applies to scg login --password")
	}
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
