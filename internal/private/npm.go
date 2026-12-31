package private

import (
	"cmp"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/data-insights-ai/rho-scg/internal/fault"
	"github.com/data-insights-ai/rho-scg/parser"
)

const (
	maxPackages = 2000
	maxDocument = 16 << 20
	maxDigest   = 1000
	maxName     = 214
	// maxRead is for all answers of a run.
	maxRead = 512 << 20
	maxWait = 30 * time.Second
)

// document is what an npm registry says about the versions and tags of a package that
// somebody asked for. The rest of an answer is not kept: it can be large.
type document struct {
	tags     map[string]string
	versions map[string]published
}

type published struct {
	Dist struct {
		Integrity string `json:"integrity"`
		Tarball   string `json:"tarball"`
	} `json:"dist"`
}

// want is a version or a tag.
type want struct{ version, tag string }

// reading is a package in a run. It is read once for all that is announced before.
type reading struct {
	mu     sync.Mutex
	wanted map[want]bool // and true once it was read
	doc    document
	err    error
}

// npmName is stricter than npm once was: the name becomes part of an address.
var npmName = regexp.MustCompile(`^(@[A-Za-z0-9~_-][A-Za-z0-9~._-]*/)?[A-Za-z0-9~_-][A-Za-z0-9~._-]*$`)

// reading is what is known of a package; nil if there are too many of them.
func (r *Registries) reading(address string) *reading {
	r.mu.Lock()
	defer r.mu.Unlock()
	p := r.packages[address]
	if p == nil && len(r.packages) < maxPackages {
		p = &reading{wanted: map[want]bool{}}
		r.packages[address] = p
	}
	return p
}

// announce says that a version of a private package will be asked for.
func (r *Registries) announce(name, version string) {
	if registry, _ := r.rules.PrivateRegistry(npm, name); registry != "" && npmName.MatchString(name) && len(name) <= maxName {
		if p := r.reading(registry + url.PathEscape(name)); p != nil {
			p.mu.Lock()
			defer p.mu.Unlock()
			if w := (want{version: version}); !p.wanted[w] {
				p.wanted[w] = false
			}
		}
	}
}

// document is what the registry says about a version or a tag of a package.
func (r *Registries) document(ctx context.Context, registry, name string, w want) (document, error) {
	if !npmName.MatchString(name) || len(name) > maxName {
		return document{}, &failure{ErrNotFound, fmt.Sprintf("%q is no name of an npm package", name)}
	}
	address := registry + url.PathEscape(name)
	p := r.reading(address)
	if p == nil {
		return document{}, fault.Operationalf("more than %d private packages", maxPackages)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.err == nil && !p.wanted[w] {
		p.wanted[w] = false
		p.doc, p.err = r.fetch(ctx, registry, address, name, p.wanted)
		for w := range p.wanted {
			p.wanted[w] = true
		}
	}
	return p.doc, p.err
}

func (r *Registries) fetch(ctx context.Context, registry, address, name string, wanted map[want]bool) (document, error) {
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
	if err := refused(res.StatusCode, registry, name, hint); err != nil {
		return doc, err
	}
	body := &io.LimitedReader{R: &counted{res.Body, &r.read}, N: maxDocument}
	if doc, err = readDocument(body, wanted); err != nil {
		if ctx.Err() != nil {
			return document{}, ctx.Err()
		}
		if errors.Is(err, errTooMuch) {
			return document{}, fault.Operationalf("the private registries sent more than %d MB in this run", maxRead>>20)
		}
		if body.N <= 0 {
			return document{}, fault.Operationalf("%s says more than %d MB about %s", registry, maxDocument>>20, name)
		}
		// Not with the error's text: it could quote the answer.
		return document{}, fault.Operationalf("what %s says about %s is not what an npm registry answers", registry, name)
	}
	return doc, nil
}

// refused is what the status of a registry's answer means, nil if it is one.
func refused(status int, registry, what, hint string) error {
	switch {
	case status == http.StatusOK:
		return nil
	case status == http.StatusNotFound:
		return &failure{ErrNotFound, fmt.Sprintf("%s does not have %s%s", registry, what, hint)}
	case status == http.StatusUnauthorized, status == http.StatusForbidden:
		return fault.Operationalf("%s refuses to show %s%s", registry, what, hint)
	case status >= 300 && status < 400:
		return fault.Operationalf("%s answers with a redirect, which scg does not follow", registry)
	}
	return fault.Operationalf("%s answers %d for %s", registry, status, what)
}

var errTooMuch = errors.New("too much in this run")

// counted adds what is read to the total of a run.
type counted struct {
	from  io.Reader
	total *atomic.Int64
}

func (c *counted) Read(p []byte) (int, error) {
	n, err := c.from.Read(p)
	if c.total.Add(int64(n)) > maxRead {
		return 0, errTooMuch
	}
	return n, err
}

// readDocument takes the wanted parts out of an answer without holding the others.
func readDocument(from io.Reader, wanted map[want]bool) (document, error) {
	doc := document{tags: map[string]string{}, versions: map[string]published{}}
	// Names that occur twice are refused below, where they matter: remembering all
	// would take as much memory as the answer.
	dec := jsontext.NewDecoder(from, jsontext.AllowDuplicateNames(true))
	seen := map[string]bool{}
	err := members(dec, func(part string) error {
		if (part == "dist-tags" || part == "versions") && seen[part] {
			return errors.New("twice")
		}
		seen[part] = true
		switch {
		case dec.PeekKind() == 'n':
			return dec.SkipValue()
		case part == "dist-tags":
			return members(dec, func(tag string) error { return take(dec, doc.tags, tag, wanted, want{tag: tag}) })
		case part == "versions":
			return members(dec, func(version string) error {
				return take(dec, doc.versions, version, wanted, want{version: version})
			})
		}
		return dec.SkipValue()
	})
	if err != nil {
		return document{}, err
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return document{}, cmp.Or(err, errors.New("something follows the answer"))
	}
	return doc, nil
}

// members calls each for every member of an object, to read its value.
func members(dec *jsontext.Decoder, each func(name string) error) error {
	if token, err := dec.ReadToken(); err != nil || token.Kind() != '{' {
		return cmp.Or(err, errors.New("no object"))
	}
	for dec.PeekKind() == '"' {
		token, err := dec.ReadToken()
		if err != nil {
			return err
		}
		if err := each(token.String()); err != nil {
			return err
		}
	}
	_, err := dec.ReadToken()
	return err
}

// take reads a value into its place if it is wanted.
func take[V any](dec *jsontext.Decoder, into map[string]V, name string, wanted map[want]bool, w want) error {
	if _, ok := wanted[w]; !ok {
		return dec.SkipValue()
	}
	if _, twice := into[name]; twice {
		return errors.New("twice")
	}
	raw, err := dec.ReadValue()
	if err != nil {
		return err
	}
	var v V
	err = json.Unmarshal(raw, &v)
	into[name] = v
	return err
}

// digest is the sha512 of a version, as npm writes it.
func (d document) digest(registry, name, version string) (string, error) {
	v, ok := d.versions[version]
	if !ok {
		return "", &failure{ErrNotFound, fmt.Sprintf("%s does not have %s@%s; one from elsewhere is not yours", registry, name, version)}
	}
	if parser.PublicNPM(parser.HostOf(v.Dist.Tarball)) && !parser.PublicNPM(parser.HostOf(registry)) {
		return "", &failure{ErrNotFound, fmt.Sprintf("%s only passes on the public package %s@%s, which is not yours", registry, name, version)}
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
		return fmt.Errorf("%s is not a public address; scg connects to it only if your own configuration of npm, pip, uv or Docker, outside of the repository, names the host", ip)
	}
	return nil
}
