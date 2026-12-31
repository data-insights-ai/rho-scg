package policy

import (
	"strings"
	"testing"
)

// An image is private however the name of its registry is written.
func TestPrivateRegistry_SpellingsOfAnImage(t *testing.T) {
	rules, err := read(strings.NewReader("version: 1\nprivate: [{package: 'docker:r.example:443/*', registry: 'https://r.example:443'}, {package: 'docker:acme/*'}]"), true)
	if err != nil {
		t.Fatal(err)
	}
	for image, want := range map[string]bool{
		"r.example/a:1": true, "r.example:443/a:1": true, "R.example:443/a": true, "docker://r.example:443/a:1": true, "r.example:5000/a:1": false,
		"acme/a:1": true, "docker.io:443/acme/a": true, "registry.hub.docker.com/acme/a:1": true, "index.docker.io/acme/a": true, "alpine:3": false, "docker.io/library/alpine:3": false,
	} {
		if _, private := rules.PrivateRegistry("docker", image); private != want {
			t.Errorf("%s: %v", image, private)
		}
	}
}
