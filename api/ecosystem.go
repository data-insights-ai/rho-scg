// Package api is the contract between the SCG platform and its clients: the
// names of the ecosystems and what the endpoints under /v1 send.
package api

// Ecosystem names where a dependency comes from.
type Ecosystem string

const (
	EcoGitHubAction Ecosystem = "github_action"
	EcoDocker       Ecosystem = "docker"
	EcoPyPI         Ecosystem = "pypi"
	EcoNPM          Ecosystem = "npm"
	EcoGo           Ecosystem = "go_module"
	EcoCargo        Ecosystem = "cargo"
	EcoComposer     Ecosystem = "composer"
)

// Ecosystems are all of them.
var Ecosystems = []Ecosystem{EcoGitHubAction, EcoDocker, EcoPyPI, EcoNPM, EcoGo, EcoCargo, EcoComposer}
