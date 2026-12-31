package private

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/data-insights-ai/rho-scg/api"
	"github.com/data-insights-ai/rho-scg/internal/fault"
	"github.com/data-insights-ai/rho-scg/parser"
	"github.com/data-insights-ai/rho-scg/policy"
)

const (
	docker = string(api.EcoDocker)
	// maxToken bounds what a registry sends to log in; real ones have some 5 KB.
	maxToken = 64 << 10
	// manifestTypes are the forms of an image, that of several platforms first.
	manifestTypes = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"
)

var (
	imageName   = regexp.MustCompile(`^[a-z0-9]+(([._]|__|-+|/)[a-z0-9]+)*$`)
	imageTag    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	imageDigest = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	challenge   = regexp.MustCompile(`([a-z]+)="([^"]*)"`)
)

// image is what is known of an image in a run. It is asked for once.
type image struct {
	once   sync.Once
	digest string
	err    error
}

// dockerUser is what Docker was told by its user, never by the repository.
type dockerUser struct {
	Auths map[string]struct {
		Auth          string `json:"auth"`
		IdentityToken string `json:"identitytoken"`
	} `json:"auths"`
	CredsStore  string            `json:"credsStore"`
	CredHelpers map[string]string `json:"credHelpers"`

	note string // why the file was not read
}

// dockerSettings reads the config.json of the user.
func dockerSettings(repository string) (dockerUser, error) {
	var u dockerUser
	dir := os.Getenv("DOCKER_CONFIG")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return u, err
		}
		dir = filepath.Join(home, ".docker")
	}
	path := filepath.Join(dir, "config.json")
	data, note, err := userFile(path, repository)
	if err != nil {
		return u, err
	}
	if data != nil {
		if err := json.Unmarshal(data, &u); err != nil {
			return dockerUser{}, fmt.Errorf("%s is not what Docker writes", path) // not its text: it has passwords
		}
	}
	u.note = note
	return u, nil
}

// login is the user's name and password for a registry in the form of Basic, empty if
// there is none; hint says why.
func (u dockerUser) login(host string) (basic, hint string) {
	found := u.Auths[configName(host)]
	switch {
	case found.IdentityToken != "":
		return "", "; Docker has a token for it that scg cannot use"
	case found.Auth != "":
		if plain, err := base64.StdEncoding.DecodeString(found.Auth); err != nil || !strings.Contains(string(plain), ":") {
			return "", "; what Docker has for it is no name and password"
		}
		return found.Auth, ""
	case u.CredsStore != "" || u.CredHelpers[configName(host)] != "":
		return "", "; Docker keeps your passwords in another program, which scg does not start"
	}
	return "", fmt.Sprintf(": your Docker configuration has none for %s%s", host, u.note)
}

// names reports whether the user has logged in to this host.
func (u dockerUser) names(host string) bool {
	_, ok := u.Auths[configName(host)]
	return ok || u.CredHelpers[configName(host)] != ""
}

// configName is how Docker calls a registry in its configuration.
func configName(host string) string {
	if host == policy.DockerHub {
		return "https://index.docker.io/v1/"
	}
	return host
}

// imageAt splits a reference into what a registry is asked for.
func imageAt(reference string) (host, name, version string, ok bool) {
	host, rest := policy.ImageHost(strings.TrimPrefix(reference, "docker://"))
	name, version = rest, "latest"
	if before, digest, found := strings.Cut(rest, "@"); found {
		if name, version = before, digest; !imageDigest.MatchString(digest) {
			return "", "", "", false
		}
		if i := strings.LastIndex(name, ":"); i > strings.LastIndex(name, "/") {
			name = name[:i] // the digest counts
		}
	} else {
		if i := strings.LastIndex(rest, ":"); i > strings.LastIndex(rest, "/") {
			name, version = rest[:i], rest[i+1:]
		}
		if !imageTag.MatchString(version) {
			return "", "", "", false
		}
	}
	if host == policy.DockerHub && !strings.Contains(name, "/") {
		name = "library/" + name
	}
	return host, name, version, len(name) <= 255 && imageName.MatchString(name)
}

// imageDigestAt is the digest a private registry has for an image.
func (r *Registries) imageDigestAt(ctx context.Context, registry, reference string) (string, error) {
	r.mu.Lock()
	found := r.images[reference]
	if found == nil && len(r.images) < maxPackages {
		found = &image{}
		r.images[reference] = found
	}
	r.mu.Unlock()
	if found == nil {
		return "", fault.Operationalf("more than %d private images", maxPackages)
	}
	found.once.Do(func() { found.digest, found.err = r.askImage(ctx, registry, reference) })
	return found.digest, found.err
}

func (r *Registries) askImage(ctx context.Context, registry, reference string) (string, error) {
	host, name, version, ok := imageAt(reference)
	if !ok || host != parser.HostOf(registry) {
		return "", fault.Operationalf("%q is no image of %s", reference, registry)
	}
	user, err := r.dockerUser()
	if err != nil {
		return "", fault.Operationalf("%w", err)
	}
	basic, hint := user.login(host)
	if basic == "" {
		hint = " (asked without credentials" + hint + ")"
	}
	client := outsider
	if user.names(host) {
		client = insider
	}
	if host == policy.DockerHub {
		registry = "https://registry-1.docker.io/"
	}
	address := registry + "v2/" + name + "/manifests/" + version
	status, header, err := askManifest(ctx, client, address, "")
	if err == nil && status == http.StatusUnauthorized {
		var authorization string
		if authorization, err = authorize(ctx, client, registry, name, basic, header); err == nil && authorization != "" {
			status, header, err = askManifest(ctx, client, address, authorization)
		}
	}
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", fault.Operationalf("%s did not answer: %v", registry, err)
	}
	switch {
	case status == http.StatusOK:
	case status == http.StatusNotFound:
		return "", &failure{ErrNotFound, fmt.Sprintf("%s does not have %s%s", registry, reference, hint)}
	case status == http.StatusUnauthorized, status == http.StatusForbidden:
		return "", fault.Operationalf("%s refuses to show %s%s", registry, reference, hint)
	case status >= 300 && status < 400:
		return "", fault.Operationalf("%s answers with a redirect, which scg does not follow", registry)
	default:
		return "", fault.Operationalf("%s answers %d for %s", registry, status, reference)
	}
	digest := header.Get("Docker-Content-Digest")
	if !imageDigest.MatchString(digest) {
		return "", fault.Operationalf("%s does not say which digest %s has", registry, reference)
	}
	if imageDigest.MatchString(version) && version != digest {
		return "", fault.Operationalf("%s answers with another image than %s", registry, reference)
	}
	return digest, nil
}

// askManifest asks for the headers of an image only: a pull would count.
func askManifest(ctx context.Context, client *http.Client, address, authorization string) (status int, header http.Header, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, address, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", manifestTypes)
	req.Header.Set("User-Agent", "scg")
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	res, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	return res.StatusCode, res.Header, res.Body.Close()
}

// authorize is the header a registry asks for in a refusal, empty if it cannot be had.
// The registry says where its tokens are to be had, and gets the password there, as with
// docker login. It is one the user has logged in to; for any other basic is empty.
func authorize(ctx context.Context, client *http.Client, registry, name, basic string, refusal http.Header) (string, error) {
	kind, rest, _ := strings.Cut(refusal.Get("WWW-Authenticate"), " ")
	if strings.EqualFold(kind, "Basic") && basic != "" {
		return "Basic " + basic, nil
	}
	if !strings.EqualFold(kind, "Bearer") {
		return "", nil
	}
	said := map[string]string{}
	for _, m := range challenge.FindAllStringSubmatch(rest, -1) {
		said[m[1]] = m[2]
	}
	realm, err := url.Parse(said["realm"])
	if err != nil || realm.Host == "" || realm.User != nil || realm.Scheme != "https" && !strings.HasPrefix(registry, "http://") {
		return "", fmt.Errorf("it does not say where its tokens are to be had")
	}
	query := realm.Query()
	if said["service"] != "" {
		query.Set("service", said["service"])
	}
	query.Set("scope", "repository:"+name+":pull")
	realm.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, realm.String(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "scg")
	if basic != "" {
		req.Header.Set("Authorization", "Basic "+basic)
	}
	res, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return "", nil // the refusal stands
	}
	var answer struct {
		Token  string `json:"token"`
		Access string `json:"access_token"`
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, maxToken))
	if err != nil {
		return "", err
	}
	token := ""
	if json.Unmarshal(data, &answer) == nil {
		token = cmp.Or(answer.Token, answer.Access)
	}
	if token == "" || strings.ContainsFunc(token, func(c rune) bool { return c <= ' ' || c > '~' }) {
		return "", fmt.Errorf("%s gives no token", realm.Host)
	}
	return "Bearer " + token, nil
}
