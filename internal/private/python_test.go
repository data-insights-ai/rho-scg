package private

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/data-insights-ai/rho-scg/internal/fault"
	"github.com/data-insights-ai/rho-scg/internal/selection"
	"github.com/data-insights-ai/rho-scg/internal/testutil"
	"github.com/data-insights-ai/rho-scg/manifest"
	"github.com/data-insights-ai/rho-scg/parser"
	"github.com/data-insights-ai/rho-scg/policy"
)

var (
	sumA, sumB, sumC = strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
)

const listing = `<!DOCTYPE html><html><body>
<a href="../../files/acme_lib-1.0-py3-none-any.whl#sha256=AAAA">acme_lib-1.0-py3-none-any.whl</a><br/>
<a data-requires-python="&gt;=3.8" href='/files/acme_lib-1.0.tar.gz#sha256=BBBB'>x</a>
<a href="acme-lib-2.0.tar.gz">no digest</a>
<a href="https://files.pythonhosted.org/packages/acme_lib-3.0.tar.gz#sha256=BBBB">of PyPI</a>
</body></html>`

func index(t *testing.T) *httptest.Server {
	t.Helper()
	page := strings.NewReplacer("AAAA", sumA, "BBBB", sumB).Replace(listing)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Basic "+basic("me:s3cret") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/simple/acme-lib/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(page))
		case "/simple/acme-json/":
			w.Header().Set("Content-Type", "application/vnd.pypi.simple.v1+json")
			_, _ = w.Write([]byte(`{"files":[{"filename":"acme_json-1.0.tar.gz","url":"x","hashes":{"sha256":"` + sumA + `"}}]}`))
		case "/simple/acme-login/":
			_, _ = w.Write([]byte(`<html><a href="/sign-in">Sign in</a></html>`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// python declares acme-* at the index; netrc is the user's.
func python(t *testing.T, srv *httptest.Server, netrc string) *Registries {
	t.Helper()
	dir, home := t.TempDir(), t.TempDir()
	for _, name := range []string{"NETRC", "PIP_CONFIG_FILE", "PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "UV_INDEX_URL", "UV_EXTRA_INDEX_URL", "UV_DEFAULT_INDEX", "UV_INDEX", "APPDATA"} {
		t.Setenv(name, "")
	}
	testutil.Home(t, home)
	text := "version: 1\nprivate: [{package: 'pypi:acme-*', registry: '" + srv.URL + "/simple'}]"
	for name, content := range map[string]string{filepath.Join(dir, policy.FileName): text, filepath.Join(home, ".netrc"): strings.ReplaceAll(netrc, "HOST", strings.TrimPrefix(srv.URL, "http://"))} {
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rules, err := policy.Find(dir)
	if err != nil {
		t.Fatal(err)
	}
	return New(rules, dir)
}

const login = "machine HOST login me password s3cret\n"

func TestPython(t *testing.T) {
	srv := index(t)
	r := python(t, srv, login)
	for ref, want := range map[string]string{"acme-lib@1.0": sumB, "acme-lib@1.0.0": sumB, "acme-json@1.0": sumA} {
		got, err := r.Resolve(t.Context(), pypi, ref)
		if err != nil || got.Hash != want || got.Algorithm != "sha256" || got.Source != selection.PrivateSource+srv.URL+"/simple/" {
			t.Errorf("%s: %+v, %v", ref, got, err)
		}
	}
	for ref, want := range map[string]string{
		"acme-lib@9": "does not have", "acme-none@1": "does not have", "acme-lib@3.0": "only passes on",
		"acme-lib@2.0": "no sha256", "acme-login@1": "not what an index",
	} {
		_, err := r.Resolve(t.Context(), pypi, ref)
		_, operational := errors.AsType[*fault.Operational](err)
		if err == nil || !strings.Contains(err.Error(), want) || operational != (ref == "acme-login@1") {
			t.Errorf("%s: %v, want %q", ref, err, want)
		}
	}
	// The recorded file counts as long as the index has it.
	for recorded, want := range map[string]string{sumA: sumA, sumC: sumB} {
		r := python(t, srv, login)
		r.Remember(&manifest.Lockfile{Pipelines: []manifest.PipelineEntry{{Steps: []manifest.StepEntry{{Tools: []manifest.ToolEntry{
			{Ecosystem: pypi, Reference: "acme-lib@1.0", Hash: recorded, Source: selection.PrivateSource + srv.URL + "/simple/"},
		}}}}}})
		if got, err := r.Resolve(t.Context(), pypi, "acme-lib@1.0"); err != nil || got.Hash != want {
			t.Errorf("recorded %s: %+v, %v", recorded[:4], got, err)
		}
	}
}

func TestPython_Credentials(t *testing.T) {
	srv := index(t)
	at := strings.TrimPrefix(srv.URL, "http://")
	for name, tt := range map[string]struct{ netrc, variable, want string }{
		"on several lines":   {"# x\nmachine other.example login a password b\nmachine HOST\n  login me\n  password s3cret\n", "", ""},
		"password first":     {"machine HOST password s3cret login me", "", ""},
		"named, no login":    {"", "http://" + at + "/simple/", "without credentials"},
		"in the address":     {"", "http://me:s3cret@" + at + "/simple/", ""},
		"of another path":    {"", "http://me:s3cret@" + at + "/other/", "without credentials"},
		"of another host":    {"machine other.example login me password s3cret\n", "", "not a public address"},
		"for no host at all": {"default login me password s3cret\n", "", "not a public address"},
		"in a macro":         {"macdef x\nmachine HOST login me password s3cret\n\n", "", "not a public address"},
	} {
		r := python(t, srv, tt.netrc)
		t.Setenv("UV_INDEX", tt.variable)
		_, err := r.Resolve(t.Context(), pypi, "acme-lib@1.0")
		if tt.want == "" && err != nil || tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want) || strings.Contains(err.Error(), "s3cret")) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestPython_LockFiles(t *testing.T) {
	srv := index(t)
	uv := func(from, files string) string {
		return "version = 1\n[[package]]\nname = \"acme-lib\"\nversion = \"1.0\"\nsource = { registry = \"" + from + "\" }\n" + files
	}
	good := "sdist = { url = \"u\", hash = \"sha256:" + sumB + "\" }\nwheels = [{ url = \"u\", hash = \"sha256:" + sumA + "\" }]\n"
	bad := strings.Replace(good, sumA, sumC, 1)
	poetry := func(source, digest string) string {
		return "[[package]]\nname = \"acme-lib\"\nversion = \"1.0\"\nfiles = [{file = \"f\", hash = \"sha256:" + digest + "\"}]\n" + source
	}
	legacy := "[package.source]\ntype = \"legacy\"\nurl = \"" + srv.URL + "/simple\"\nreference = \"acme\"\n"
	pipfile := func(index, digest string) string {
		return `{"_meta":{"sources":[{"name":"pypi","url":"https://pypi.org/simple"},{"name":"acme","url":"` + srv.URL + `/simple"}]},"default":{"acme-lib":{"version":"==1.0","index":"` + index + `","hashes":["sha256:` + digest + `"]}}}`
	}
	for name, tt := range map[string]struct{ file, text, want string }{
		"uv":                                       {"uv.lock", uv(srv.URL+"/simple", good), ""},
		"uv, another file":                         {"uv.lock", uv(srv.URL+"/simple", bad), "demands a file"},
		"uv, a file without a digest":              {"uv.lock", uv(srv.URL+"/simple", strings.Replace(good, "sha256:"+sumA, "md5:0", 1)), "states no sha256"},
		"uv, from PyPI":                            {"uv.lock", uv("https://pypi.org/simple", good), "from PyPI"},
		"uv, from elsewhere":                       {"uv.lock", uv("https://evil.example/simple", good), "another index"},
		"poetry":                                   {"poetry.lock", poetry(legacy, sumA), ""},
		"poetry, another file":                     {"poetry.lock", poetry(legacy, sumC), "demands a file"},
		"poetry, uv's own project":                 {"poetry.lock", poetry("[package.source]\nvirtual = \".\"\n", sumA), "from PyPI"},
		"poetry, uv's keys":                        {"poetry.lock", poetry("[package.source]\nregistry = \""+srv.URL+"/simple\"\n", sumA), "from PyPI"},
		"poetry, uv's list of files":               {"poetry.lock", strings.Replace(poetry(legacy, sumA), "files = [", "files = []\nwheels = [", 1), "states no sha256"},
		"poetry, the older list":                   {"poetry.lock", strings.Replace(poetry(legacy, sumA), "files = [", "files = []\nother = [", 1) + "[metadata.files]\nacme-lib = [{file = \"f\", hash = \"sha256:" + sumA + "\"}]\n", "states no sha256"},
		"uv, poetry's keys":                        {"uv.lock", uv(srv.URL+"/simple", "files = [{file = \"f\", hash = \"sha256:"+sumA+"\"}]\n"), "states no sha256"},
		"poetry, from PyPI":                        {"poetry.lock", poetry("", sumA), "from PyPI"},
		"pipenv":                                   {"Pipfile.lock", pipfile("acme", sumA), ""},
		"pipenv, another file":                     {"Pipfile.lock", pipfile("acme", sumC), "demands a file"},
		"pipenv, from PyPI":                        {"Pipfile.lock", pipfile("pypi", sumA), "from PyPI"},
		"uv, twice, one from PyPI":                 {"uv.lock", uv(srv.URL+"/simple", good) + "[[package]]\nname = \"acme-lib\"\nversion = \"1.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n" + good, "from PyPI"},
		"uv, twice, one another file":              {"uv.lock", uv(srv.URL+"/simple", good) + "[[package]]\nname = \"acme-lib\"\nversion = \"1.0\"\nsource = { registry = \"" + srv.URL + "/simple\" }\n" + bad, "demands a file"},
		"pipenv, unknown source":                   {"Pipfile.lock", pipfile("other", sumA), "another index"},
		"pipenv, two of a name":                    {"Pipfile.lock", strings.Replace(pipfile("acme", sumA), "\"pypi\"", "\"acme\"", 1), "another index"},
		"pipenv, in two groups":                    {"Pipfile.lock", strings.TrimSuffix(pipfile("acme", sumA), "}") + `,"develop":{"acme-lib":{"version":"==1.0","index":"acme","hashes":["sha256:` + sumC + `"]}}}`, "demands a file"},
		"pipenv, without a digest":                 {"Pipfile.lock", strings.Replace(pipfile("acme", sumA), "sha256:"+sumA, "", 1), "states no sha256"},
		"pip":                                      {"requirements.txt", "acme-lib==1.0 --hash=sha256:" + sumA, ""},
		"pip, without a digest":                    {"requirements.txt", "acme-lib==1.0", ""},
		"pip, without a digest on the second line": {"requirements.txt", "acme-lib==1.0; python_version<'3' --hash=sha256:" + sumA + "\nacme-lib==1.0", ""},
		"pip, without a digest on the first line":  {"requirements.txt", "acme-lib==1.0\nacme-lib==1.0; python_version<'3' --hash=sha256:" + sumA, ""},
		"pipenv, a source that is no name":         {"Pipfile.lock", strings.Replace(pipfile("acme", sumA), "\"index\":\"acme\"", "\"index\":7", 1), "another index"},
		"pip, another file":                        {"requirements.txt", "acme-lib==1.0 --hash sha256:" + sumC, "demands a file"},
	} {
		parse := parser.NewPythonLockParser().Parse
		if tt.file == "requirements.txt" {
			parse = parser.NewPyPIRequirementsParser().Parse
		}
		wf, err := parse(tt.file, []byte(tt.text))
		if err != nil {
			t.Fatal(name, err)
		}
		r := python(t, srv, login)
		if err := r.Exclude(t.Context(), []*parser.WorkflowFile{wf}); err != nil {
			t.Fatal(err)
		}
		err = r.Foreign()
		if tt.want == "" && err != nil || tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
			t.Errorf("%s: %v, want %q", name, err, tt.want)
		}
		if strings.HasPrefix(name, "pip, without a digest") {
			if len(wf.Tools) != 0 || len(wf.Unsupported) != 1 || wf.Unsupported[0].Reason != NoHash {
				t.Errorf("%s: %+v, %+v", name, wf.Tools, wf.Unsupported)
			}
			continue
		}
		if tt.want == "" && (len(wf.Tools) != 1 || wf.Tools[0].Reference != "acme-lib@1.0" || len(wf.Steps) != 1) {
			t.Errorf("%s: %+v, %+v", name, wf.Tools, wf.Steps)
		}
	}
}

// A package whose index states no digest is listed as not covered, and stays so.
func TestPython_NoDigestInTheIndex(t *testing.T) {
	srv := index(t)
	files := func(digest, more string) []*parser.WorkflowFile {
		wf, err := parser.NewPythonLockParser().Parse("uv.lock", []byte("version = 1\n[[package]]\nname = \"acme-lib\"\nversion = \"2.0\"\nsource = { registry = \""+srv.URL+"/simple\" }\nsdist = { url = \"u\", hash = \"sha256:"+digest+"\" }\n"+strings.ReplaceAll(more, "INDEX", srv.URL+"/simple/")))
		if err != nil {
			t.Fatal(err)
		}
		if err := python(t, srv, login).Exclude(t.Context(), []*parser.WorkflowFile{wf}); err != nil {
			t.Fatal(err)
		}
		return []*parser.WorkflowFile{wf}
	}
	first := files(sumA, "")
	selection.MoveUnprovable(first, func(parser.ToolRef, string) (hash, reason string) { return "", NoDigest })
	if len(first[0].Tools) != 0 || len(first[0].Unsupported) != 1 {
		t.Fatalf("%+v", first[0])
	}
	u := first[0].Unsupported[0]
	lf := &manifest.Lockfile{Version: manifest.CurrentVersion, Pipelines: []manifest.PipelineEntry{{NotCovered: []manifest.NotCoveredEntry{{Ecosystem: u.Ecosystem, Declaration: u.Raw, Reason: u.Reason}}}}}
	if changes := selection.Compare(files(sumA, ""), lf); len(changes) != 0 {
		t.Errorf("%+v", changes)
	}
	if changes := selection.Compare(files(sumB, ""), lf); len(changes) == 0 {
		t.Error("another file goes unnoticed")
	}
	twin := "[[package]]\nname = \"acme-lib\"\nversion = \"2.0\"\nsource = { registry = \"INDEX\" }\nsdist = { url = \"u\", hash = \"sha256:" + sumB + "\" }\n"
	if changes := selection.Compare(files(sumA, twin), lf); len(changes) == 0 {
		t.Error("another file goes unnoticed beside the recorded one")
	}
}
