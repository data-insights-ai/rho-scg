package private

import (
	"context"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/data-insights-ai/rho-scg/api"
	"github.com/data-insights-ai/rho-scg/internal/fault"
	"github.com/data-insights-ai/rho-scg/parser"
	"github.com/data-insights-ai/rho-scg/policy"
)

const pypi = string(api.EcoPyPI)

var (
	pythonName = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	sha256Hex  = regexp.MustCompile(`^[a-f0-9]{64}$`)
	anchor     = regexp.MustCompile(`(?is)<a\s([^>]*)>`)
	hrefValue  = regexp.MustCompile(`(?is)(?:^|\s)href\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	addressIn  = regexp.MustCompile(`https?://[^\s"']+`)
)

// pythonFile is a file of a package, as its index lists it.
type pythonFile struct{ name, sha256, host string }

// project is what an index says about a package. It is read once in a run.
type project struct {
	once  sync.Once
	files []pythonFile
	err   error
}

// pythonUser are the logins the user has given Python's tools, never the repository:
// those of .netrc by host, those in the addresses of pip's and uv's settings by address.
type pythonUser struct {
	hosts, addresses map[string]string // in the form of Basic
	named            map[string]bool   // hosts the settings name
	note             string
}

func pythonSettings(repository string) (pythonUser, error) {
	u := pythonUser{hosts: map[string]string{}, addresses: map[string]string{}, named: map[string]bool{}}
	home, err := os.UserHomeDir()
	if err != nil {
		return u, err
	}
	netrc := []string{os.Getenv("NETRC")}
	if netrc[0] == "" {
		netrc = []string{filepath.Join(home, ".netrc"), filepath.Join(home, "_netrc")}
	}
	for _, path := range netrc {
		if path == os.DevNull {
			continue
		}
		data, note, err := userFile(path, repository)
		if err != nil {
			return u, err
		}
		u.note += note
		u.readNetrc(string(data))
	}
	settings := []string{os.Getenv("PIP_CONFIG_FILE")}
	if settings[0] == "" {
		settings = []string{filepath.Join(home, ".config", "pip", "pip.conf"), filepath.Join(home, ".pip", "pip.conf"), filepath.Join(home, "Library", "Application Support", "pip", "pip.conf")}
		if dir := os.Getenv("APPDATA"); dir != "" {
			settings = append(settings, filepath.Join(dir, "pip", "pip.ini"))
		}
	}
	for _, path := range settings {
		if path == os.DevNull {
			continue
		}
		data, note, err := userFile(path, repository)
		if err != nil {
			return u, err
		}
		u.note += note
		u.readAddresses(string(data))
	}
	for _, name := range []string{"PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "UV_INDEX_URL", "UV_EXTRA_INDEX_URL", "UV_DEFAULT_INDEX", "UV_INDEX"} {
		u.readAddresses(os.Getenv(name))
	}
	return u, nil
}

// readNetrc takes the machines out of a .netrc. Its default is for no host in
// particular, so it is not used.
func (u pythonUser) readNetrc(text string) {
	var words []string
	macro := false
	for line := range strings.Lines(text) {
		fields := strings.Fields(line)
		switch {
		case len(fields) == 0:
			macro = false // a macro ends with an empty line
		case macro || strings.HasPrefix(fields[0], "#"):
		case fields[0] == "macdef":
			macro = true
		default:
			words = append(words, fields...)
		}
	}
	machine, login, password := "", "", ""
	keep := func() {
		if machine != "" && password != "" && u.hosts[machine] == "" {
			u.hosts[machine] = base64.StdEncoding.EncodeToString([]byte(login + ":" + password))
		}
		machine, login, password = "", "", ""
	}
	for i := 0; i < len(words); i++ {
		if words[i] == "default" {
			keep()
			continue
		}
		if i+1 == len(words) {
			break
		}
		switch words[i] {
		case "machine":
			keep()
			machine = strings.ToLower(words[i+1])
			u.named[machine] = true
		case "login":
			login = words[i+1]
		case "password":
			password = words[i+1]
		case "account":
		default:
			continue
		}
		i++
	}
	keep()
}

// readAddresses takes the hosts out of addresses, and the login of one that has it.
func (u pythonUser) readAddresses(text string) {
	for _, found := range addressIn.FindAllString(text, -1) {
		at, err := url.Parse(found)
		if err != nil {
			continue
		}
		user := at.User
		at.User = nil
		exactly, err := policy.RegistryAddress(at.String())
		if err != nil {
			continue
		}
		u.named[parser.HostOf(exactly)] = true
		if user != nil {
			password, _ := user.Password()
			u.addresses[exactly] = base64.StdEncoding.EncodeToString([]byte(user.Username() + ":" + password))
		}
	}
}

func (u pythonUser) login(registry string) string {
	if basic := u.addresses[registry]; basic != "" {
		return basic
	}
	return u.hosts[parser.HostOf(registry)]
}

// pythonFiles are the files an index has of a package.
func (r *Registries) pythonFiles(ctx context.Context, registry, name string) ([]pythonFile, error) {
	if !pythonName.MatchString(name) || len(name) > maxName {
		return nil, &failure{ErrNotFound, fmt.Sprintf("%q is no name of a Python package", name)}
	}
	address := registry + name + "/"
	r.mu.Lock()
	p := r.projects[address]
	if p == nil && len(r.projects) < maxPackages {
		p = &project{}
		r.projects[address] = p
	}
	r.mu.Unlock()
	if p == nil {
		return nil, fault.Operationalf("more than %d private packages", maxPackages)
	}
	p.once.Do(func() { p.files, p.err = r.fetchPython(ctx, registry, address, name) })
	return p.files, p.err
}

func (r *Registries) fetchPython(ctx context.Context, registry, address, name string) ([]pythonFile, error) {
	user, err := r.pythonUser()
	if err != nil {
		return nil, fault.Operationalf("%w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, fault.Operationalf("%w", err)
	}
	req.Header.Set("Accept", "application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html;q=0.2, text/html;q=0.1")
	req.Header.Set("User-Agent", "scg")
	hint := ""
	if basic := user.login(registry); basic != "" {
		req.Header.Set("Authorization", "Basic "+basic)
	} else {
		hint = fmt.Sprintf(" (asked without credentials: neither your .netrc nor an index address in your pip or uv settings has some for it%s)", user.note)
	}
	client := outsider
	if user.named[parser.HostOf(registry)] {
		client = insider
	}
	res, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fault.Operationalf("%s did not answer: %v", registry, err)
	}
	defer func() { _ = res.Body.Close() }()
	if err := refused(res.StatusCode, registry, name, hint); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(&counted{res.Body, &r.read}, maxDocument+1))
	switch {
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case errors.Is(err, errTooMuch):
		return nil, fault.Operationalf("the private registries sent more than %d MB in this run", maxRead>>20)
	case err != nil:
		return nil, fault.Operationalf("%s did not answer to the end: %v", registry, err)
	case len(data) > maxDocument:
		return nil, fault.Operationalf("%s says more than %d MB about %s", registry, maxDocument>>20, name)
	}
	base := req.URL
	var files []pythonFile
	if kind, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type")); strings.HasSuffix(kind, "json") {
		files, err = readPythonJSON(data, base)
	} else {
		files = readPythonHTML(string(data), base)
	}
	// A page to sign in is one without files too.
	if err != nil || !slices.ContainsFunc(files, func(f pythonFile) bool {
		return strings.HasSuffix(f.name, ".whl") || f.sha256 != "" || strings.HasSuffix(f.name, ".gz")
	}) {
		return nil, fault.Operationalf("what %s says about %s is not what an index of Python packages answers%s", registry, name, hint)
	}
	return files, nil
}

func readPythonJSON(data []byte, base *url.URL) ([]pythonFile, error) {
	var page struct {
		Files []struct {
			Name   string            `json:"filename"`
			URL    string            `json:"url"`
			Hashes map[string]string `json:"hashes"`
		} `json:"files"`
	}
	if err := json.Unmarshal(data, &page); err != nil {
		return nil, err
	}
	var out []pythonFile
	for _, f := range page.Files {
		out = append(out, pythonFile{f.Name, hexOf(f.Hashes["sha256"]), hostFrom(base, f.URL)})
	}
	return out, nil
}

// readPythonHTML reads the page of a package, whose links are its files.
func readPythonHTML(page string, base *url.URL) []pythonFile {
	var out []pythonFile
	for _, a := range anchor.FindAllStringSubmatch(page, -1) {
		m := hrefValue.FindStringSubmatch(a[1])
		if m == nil {
			continue
		}
		to, err := url.Parse(html.UnescapeString(m[1] + m[2]))
		if err != nil {
			continue
		}
		digest := ""
		for part := range strings.SplitSeq(to.Fragment, "&") {
			if v, ok := strings.CutPrefix(part, "sha256="); ok {
				digest = hexOf(v)
			}
		}
		out = append(out, pythonFile{to.Path[strings.LastIndex(to.Path, "/")+1:], digest, hostFrom(base, to.String())})
	}
	return out
}

func hexOf(s string) string {
	if s = strings.ToLower(s); sha256Hex.MatchString(s) {
		return s
	}
	return ""
}

func hostFrom(base *url.URL, address string) string {
	to, err := base.Parse(address)
	if err != nil {
		return ""
	}
	return parser.HostOf(to.String())
}

// pythonRelease are the digests of the files of a version, that of the source first, as
// the platform takes them.
func (r *Registries) pythonRelease(ctx context.Context, registry, name, version string) ([]string, error) {
	files, err := r.pythonFiles(ctx, registry, name)
	if err != nil {
		return nil, err
	}
	var found []pythonFile
	for _, f := range files {
		if parser.PythonFile(f.name, name, version) {
			found = append(found, f)
		}
	}
	if len(found) == 0 {
		return nil, &failure{ErrNotFound, fmt.Sprintf("%s does not have %s %s; one from elsewhere is not yours", registry, name, version)}
	}
	slices.SortFunc(found, func(a, b pythonFile) int { return strings.Compare(sourceFirst(a.name), sourceFirst(b.name)) })
	var out []string
	for _, f := range found {
		if f.host == "files.pythonhosted.org" && !parser.IsPyPI(registry) {
			return nil, &failure{ErrNotFound, fmt.Sprintf("%s only passes on the public package %s %s, which is not yours", registry, name, version)}
		}
		if f.sha256 != "" {
			out = append(out, f.sha256)
		}
	}
	if len(out) == 0 {
		return nil, &failure{ErrNoDigest, fmt.Sprintf("%s states no sha256 of %s %s, so there is nothing to compare with", registry, name, version)}
	}
	return out, nil
}

func sourceFirst(name string) string {
	if strings.HasSuffix(name, ".whl") {
		return "1" + name
	}
	return "0" + name
}

// otherPython says what is wrong with where a lock file takes a private package from,
// empty if nothing is or if its index does not answer: then nothing counts as verified.
func (r *Registries) otherPython(ctx context.Context, t parser.ToolRef, registry string) string {
	const instead = ": another package of the same name may have taken its place"
	if parser.IsPyPI(t.Index) && !parser.IsPyPI(registry) {
		return "takes it from PyPI" + instead
	}
	if registry == "" {
		return ""
	}
	if from, err := policy.RegistryAddress(t.Index); t.Index != "" && (err != nil || from != registry) {
		return "takes it from another index than the declared one"
	}
	if was, known := r.recorded[key{t.Ecosystem, t.Reference}]; known && was != registry || len(t.SHA256) == 0 {
		return "" // nobody is asked, or nothing is demanded
	}
	has, err := r.pythonRelease(ctx, registry, t.Name, t.Version)
	if err != nil {
		return ""
	}
	for _, demanded := range t.SHA256 {
		switch {
		case demanded == "":
			return "states no sha256 of one of its files, though " + registry + " does"
		case !slices.Contains(has, demanded):
			return "demands a file that " + registry + " does not have (sha256 " + demanded[:12] + "…)" + instead
		}
	}
	return ""
}
