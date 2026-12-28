package private

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/data-insights-ai/rho-scg/internal/fault"
	"github.com/data-insights-ai/rho-scg/parser"
)

const (
	maxPackages = 2000
	maxDocument = 16 << 20
	maxDigest   = 1000
	maxWait     = 30 * time.Second
)

// document is what an npm registry says about a package.
type document struct {
	Tags     map[string]string `json:"dist-tags"`
	Versions map[string]struct {
		Dist struct {
			Integrity string `json:"integrity"`
			Tarball   string `json:"tarball"`
		} `json:"dist"`
	} `json:"versions"`
}

// npmName is stricter than npm once was: the name becomes part of an address.
var npmName = regexp.MustCompile(`^(@[A-Za-z0-9~_-][A-Za-z0-9~._-]*/)?[A-Za-z0-9~_-][A-Za-z0-9~._-]*$`)

// document reads a package once in a run, whatever number of its versions is
// asked for.
func (r *Registries) document(ctx context.Context, registry, name string) (document, error) {
	if !npmName.MatchString(name) || len(name) > 214 {
		return document{}, &failure{ErrNotFound, fmt.Sprintf("%q is no name of an npm package", name)}
	}
	address := registry + url.PathEscape(name)
	r.mu.Lock()
	read, ok := r.packages[address]
	if !ok {
		if len(r.packages) >= maxPackages {
			r.mu.Unlock()
			return document{}, fault.Operationalf("more than %d private packages", maxPackages)
		}
		read = sync.OnceValues(func() (document, error) { return r.fetch(ctx, registry, address, name) })
		r.packages[address] = read
	}
	r.mu.Unlock()
	return read()
}

func (r *Registries) fetch(ctx context.Context, registry, address, name string) (document, error) {
	var doc document
	user, err := r.user()
	if err != nil {
		return doc, fault.Operationalf("%w", err)
	}
	authorization, err := user.authorization(registry)
	if err != nil {
		return doc, fault.Operationalf("%w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return doc, fault.Operationalf("%w", err)
	}
	// The short form has the digests and no descriptions.
	req.Header.Set("Accept", "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8")
	req.Header.Set("User-Agent", "scg")
	hint := ""
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	} else {
		_, exactly, _ := strings.Cut(registry, "//")
		hint = fmt.Sprintf(" (asked without credentials: your npm configuration has none for exactly //%s%s)", exactly, user.note)
	}
	client := outsider
	if user.names(req.URL.Host) {
		client = insider
	}
	res, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return doc, ctx.Err()
		}
		return doc, fault.Operationalf("%s did not answer: %v", registry, err)
	}
	defer func() { _ = res.Body.Close() }()
	switch {
	case res.StatusCode == http.StatusOK:
	case res.StatusCode == http.StatusNotFound:
		return doc, &failure{ErrNotFound, fmt.Sprintf("%s does not have %s%s", registry, name, hint)}
	case res.StatusCode == http.StatusUnauthorized, res.StatusCode == http.StatusForbidden:
		return doc, fault.Operationalf("%s refuses to show %s%s", registry, name, hint)
	case res.StatusCode >= 300 && res.StatusCode < 400:
		return doc, fault.Operationalf("%s answers with a redirect, which scg does not follow", registry)
	default:
		return doc, fault.Operationalf("%s answers %d for %s", registry, res.StatusCode, name)
	}
	body := &io.LimitedReader{R: res.Body, N: maxDocument}
	if err := json.UnmarshalRead(body, &doc); err != nil {
		if ctx.Err() != nil {
			return document{}, ctx.Err()
		}
		if body.N <= 0 {
			return document{}, fault.Operationalf("%s says more than %d MB about %s", registry, maxDocument>>20, name)
		}
		// Not with the error's text: it could quote the answer.
		return document{}, fault.Operationalf("what %s says about %s is not what an npm registry answers", registry, name)
	}
	return doc, nil
}

var publicHosts = map[string]bool{"registry.npmjs.org": true, "registry.yarnpkg.com": true}

// digest is the sha512 of a version, as npm writes it.
func (d document) digest(registry, name, version string) (string, error) {
	v, ok := d.Versions[version]
	if !ok {
		return "", &failure{ErrNotFound, fmt.Sprintf("%s does not have %s@%s; one from elsewhere is not yours", registry, name, version)}
	}
	if from, err := url.Parse(v.Dist.Tarball); err == nil && publicHosts[strings.ToLower(from.Host)] {
		if own, err := url.Parse(registry); err != nil || !publicHosts[own.Host] {
			return "", &failure{ErrNotFound, fmt.Sprintf("%s only passes on the public package %s@%s, which is not yours", registry, name, version)}
		}
	}
	digests := parser.SHA512Digests(v.Dist.Integrity)
	if len(digests) == 0 || len(v.Dist.Integrity) > maxDigest {
		return "", &failure{ErrNoDigest, fmt.Sprintf("%s states no sha512 of %s@%s, so there is nothing to compare with", registry, name, version)}
	}
	return strings.Join(digests, " "), nil
}

// insider reaches the hosts the user's own configuration names, wherever they are
// and by the user's proxy. outsider reaches public addresses only and directly:
// the address comes from the repository, and what it leads to must not be a
// service that only this machine can see.
var (
	insider  = newClient(http.ProxyFromEnvironment, nil)
	outsider = newClient(nil, onlyPublic)
)

func newClient(proxy func(*http.Request) (*url.URL, error), control func(network, address string, c syscall.RawConn) error) *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second, Control: control}
	return &http.Client{
		Timeout: maxWait,
		Transport: &http.Transport{
			Proxy: proxy, DialContext: dialer.DialContext, ForceAttemptHTTP2: true, MaxIdleConnsPerHost: 8,
			TLSHandshakeTimeout: 10 * time.Second, MaxResponseHeaderBytes: 64 << 10,
		},
		// A redirect could carry credentials away, or lead around onlyPublic.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// notPublic are the ranges beside those netip knows: shared by providers, the
// addresses that stand for one of IPv4, and reserved ones.
var notPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("64:ff9b:1::/48"), netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("fec0::/10"),
}

// onlyPublic sees the address after the name was looked up.
func onlyPublic(_, address string, _ syscall.RawConn) error {
	to, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	ip := to.Addr().Unmap().WithZone("")
	refused := !ip.IsGlobalUnicast() || ip.IsPrivate()
	for _, p := range notPublic {
		refused = refused || p.Contains(ip)
	}
	if refused {
		return fmt.Errorf("%s is not a public address; scg connects to it only if your own npm configuration, outside of the repository, names the host", ip)
	}
	return nil
}
