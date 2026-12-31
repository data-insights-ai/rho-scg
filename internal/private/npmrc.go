package private

import (
	"cmp"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	maxSettings = 1 << 20
	prefix      = "npm_config_"
)

// settings are what npm was told by its user, never by the repository.
type settings struct {
	path   string
	note   string // why the file was not read
	values map[string]string
}

// userSettings reads the user's .npmrc and the npm_config_ variables.
func userSettings(repository string) (settings, error) {
	s := settings{values: map[string]string{}}
	fromEnvironment := map[string]string{}
	for _, variable := range os.Environ() {
		name, value, _ := strings.Cut(variable, "=")
		if value != "" && len(name) > len(prefix) && strings.EqualFold(name[:len(prefix)], prefix) {
			key := name[len(prefix):]
			if !strings.HasPrefix(key, "//") {
				key = strings.ToLower(key)
			}
			fromEnvironment[key] = value
		}
	}
	if s.path = fromEnvironment["userconfig"]; s.path == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return s, err
		}
		s.path = filepath.Join(home, ".npmrc")
	}
	if err := s.read(repository); err != nil {
		return s, err
	}
	for key, value := range fromEnvironment {
		s.values[key] = value
	}
	return s, nil
}

func (s *settings) read(repository string) error {
	data, note, err := userFile(s.path, repository)
	if err != nil {
		return err
	}
	s.note = note
	for line := range strings.Lines(string(data)) {
		line = strings.TrimSpace(line)
		if key, value, ok := strings.Cut(line, "="); ok && line[0] != '#' && line[0] != ';' {
			s.values[unquoted(key)] = unquoted(value)
		}
	}
	return nil
}

// userFile reads settings of the user, nil if there are none. note says why a file was
// not read: one in the repository is not the user's own, not even by a link.
func userFile(name, repository string) (data []byte, note string, err error) {
	path, err := filepath.Abs(name)
	if err == nil {
		path, err = filepath.EvalSymlinks(path)
	}
	if errors.Is(err, fs.ErrNotExist) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	if real, err := filepath.EvalSymlinks(repository); err != nil {
		return nil, "", err
	} else if rel, err := filepath.Rel(real, path); err == nil && filepath.IsLocal(rel) {
		return nil, "; your " + filepath.Base(name) + " was not read because it lies in the repository", nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, "", err
	}
	if !info.Mode().IsRegular() || info.Size() > maxSettings {
		return nil, "", fmt.Errorf("%s is no file of settings", name)
	}
	f, err := os.Open(path) // #nosec G304 -- the user's own file
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = f.Close() }()
	data, err = io.ReadAll(io.LimitReader(f, maxSettings))
	return data, "", err
}

func unquoted(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 1 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}

// authorization is the header for a registry, empty if the user has no credentials
// for exactly this host and path. npm would also use those of the host alone; but
// the path comes from the repository, and a host may serve more than one owner.
func (s settings) authorization(registry string) (string, error) {
	wanted := registry[strings.Index(registry, "//"):]
	found := map[string]string{}
	for key, value := range s.values {
		i := strings.LastIndex(key, ":")
		if i < 0 || !strings.HasPrefix(key, "//") || address(key[:i]) != wanted {
			continue
		}
		switch name := key[i+1:]; name {
		case "_authToken", "_auth", "username", "_password":
			value, err := expand(value)
			if err != nil {
				return "", fmt.Errorf("the npm credentials for %s: %w", registry, err)
			}
			found[name] = value
		}
	}
	switch {
	case found["_authToken"] != "":
		return "Bearer " + found["_authToken"], nil
	case found["_auth"] != "":
		return "Basic " + found["_auth"], nil
	case found["username"] != "" && found["_password"] != "":
		password, err := base64.StdEncoding.DecodeString(found["_password"])
		if err != nil {
			return "", fmt.Errorf("the npm credentials for %s: _password is not base64, as npm writes it", registry)
		}
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(found["username"]+":"+string(password))), nil
	}
	return "", nil
}

// address brings //host/path into the form of a declared registry.
func address(s string) string {
	host, path, _ := strings.Cut(strings.TrimPrefix(s, "//"), "/")
	host = strings.TrimSuffix(strings.ToLower(host), ":443")
	if path = strings.TrimSuffix(path, "/"); path != "" {
		path += "/"
	}
	return "//" + host + "/" + path
}

// names reports whether the user configured this host, for whatever path.
func (s settings) names(host string) bool {
	for key, value := range s.values {
		if i := strings.LastIndex(key, ":"); i >= 0 && strings.HasPrefix(key, "//") {
			if strings.HasPrefix(address(key[:i]), "//"+host+"/") {
				return true
			}
		}
		if key == "registry" || strings.HasPrefix(key, "@") && strings.HasSuffix(key, ":registry") {
			value, err := expand(value)
			if u, bad := url.Parse(value); cmp.Or(err, bad) == nil && strings.HasPrefix(address("//"+u.Host), "//"+host+"/") {
				return true
			}
		}
	}
	return false
}

var variable = regexp.MustCompile(`\$\{[^${}]+\}`)

// expand puts in the variables of the environment, as npm does.
func expand(value string) (string, error) {
	var missing error
	value = variable.ReplaceAllStringFunc(value, func(use string) string {
		name := use[2 : len(use)-1]
		v, ok := os.LookupEnv(name)
		if !ok {
			missing = fmt.Errorf("the variable %s is not set", name)
		}
		return v
	})
	return value, missing
}
