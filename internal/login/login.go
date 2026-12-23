// Package login signs a machine in and stores the key it gets.
package login

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"time"

	"github.com/data-insights-ai/rho-scg/internal/config"
)

// Secure allows https everywhere and plain http only on this machine
// (a local platform in development), never a key over the network in clear.
func Secure(base string) bool {
	u, err := url.Parse(base)
	if err != nil {
		return false
	}
	switch u.Scheme {
	case "https":
		return u.Host != ""
	case "http":
		host := u.Hostname()
		return host == "localhost" || host == "127.0.0.1" || host == "::1"
	}
	return false
}

// Device runs the device flow against base and stores the key it yields.
func Device(ctx context.Context, client *http.Client, base string, noBrowser bool, out io.Writer) error {
	var start struct {
		DeviceCode      string `json:"device_code"`
		UserCode        string `json:"user_code"`
		VerificationURL string `json:"verification_url"`
		ExpiresAt       string `json:"expires_at"`
		Interval        int    `json:"interval"`
	}
	if err := postJSON(ctx, client, base+"/v1/device", "", nil, &start); err != nil {
		return fmt.Errorf("could not start the sign-in: %w", err)
	}
	// The opener of the system starts whatever program an address belongs to.
	if !Secure(start.VerificationURL) {
		return errors.New("could not start the sign-in: the platform named no web page to open")
	}
	if start.Interval < 1 {
		start.Interval = 5
	}

	_, _ = fmt.Fprintf(out, "Sign in to SCG\n\n  Code:  %s\n  Open:  %s\n\n", start.UserCode, start.VerificationURL)
	if !noBrowser && openBrowser(ctx, start.VerificationURL) {
		_, _ = fmt.Fprintln(out, "Your browser is opening the page. Approve the code there, then come back here.")
	} else {
		_, _ = fmt.Fprintln(out, "Open the link in a browser, sign in to your organization and approve the code.")
	}
	_, _ = fmt.Fprintln(out, "Waiting…")

	ticker := time.NewTicker(time.Duration(start.Interval) * pollUnit)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
		var got struct {
			Organization string `json:"organization"`
			Key          struct {
				Token  string `json:"token"`
				Prefix string `json:"prefix"`
			} `json:"key"`
		}
		err := postJSON(ctx, client, base+"/v1/device/token", "", map[string]string{"device_code": start.DeviceCode}, &got)
		var pending *httpError
		switch {
		case errors.As(err, &pending) && pending.status == 428:
			continue
		case errors.As(err, &pending) && pending.status == 410:
			return errors.New("the code expired before it was approved; run scg login again")
		case err != nil:
			return fmt.Errorf("sign-in failed: %w", err)
		}
		path, err := config.SaveCredentials(config.Credentials{
			APIKey: got.Key.Token, Organization: got.Organization, PlatformURL: base,
			KeyPrefix: got.Key.Prefix, SavedAt: time.Now().UTC(),
		})
		if err != nil {
			return fmt.Errorf("signed in, but the key could not be stored: %w", err)
		}
		_, _ = fmt.Fprintf(out, "\nSigned in to %s. Key %s… stored in %s (owner-only).\n", got.Organization, got.Key.Prefix, path)
		_, _ = fmt.Fprintln(out, "scg uses it from now on; SCG_API_KEY in the environment still takes precedence, so CI is unchanged.")
		return nil
	}
}

// Logout removes the stored key.
func Logout(out io.Writer) error {
	creds, _ := config.LoadCredentials()
	path, err := config.RemoveCredentials()
	if err != nil {
		return err
	}
	if creds.APIKey == "" {
		_, _ = fmt.Fprintln(out, "Nothing was stored.")
		return nil
	}
	_, _ = fmt.Fprintf(out, "Forgot the key %s… for %s (%s removed).\n", creds.KeyPrefix, creds.Organization, path)
	_, _ = fmt.Fprintln(out, "The key itself keeps working until you revoke it in your organization page.")
	return nil
}

// pollUnit scales the server's poll interval; tests shrink it.
var pollUnit = time.Second

type httpError struct {
	status int
	body   string
}

func (e *httpError) Error() string {
	if e.body != "" {
		return fmt.Sprintf("HTTP %d: %s", e.status, e.body)
	}
	return fmt.Sprintf("HTTP %d", e.status)
}

// postJSON sends a JSON body (nil for none) and decodes a JSON response;
// non-2xx statuses become *httpError with the server's message.
func postJSON(ctx context.Context, client *http.Client, url, session string, body, out any) error {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "scg/"+config.Version)
	if session != "" {
		req.Header.Set("X-Session-Token", session)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var msg struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(raw, &msg)
		return &httpError{status: resp.StatusCode, body: msg.Error}
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}

// openBrowser tries the platform's opener; false when it could not.
func openBrowser(ctx context.Context, url string) bool {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.CommandContext(ctx, "open", url)
	case "windows":
		cmd = exec.CommandContext(ctx, "rundll32", "url.dll,FileProtocolHandler", url)
	default:
		if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
			return false
		}
		cmd = exec.CommandContext(ctx, "xdg-open", url)
	}
	return cmd.Start() == nil
}
