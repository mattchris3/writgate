// Package version holds the writgate build version.
package version

// These are set at build time by GoReleaser (see .goreleaser.yaml), or with:
//
//	go build -ldflags "-X github.com/mattchris3/writgate/internal/version.Version=v0.1.0"
//
// A plain `go install` of a tagged release reports the module version
// instead, with no commit or date.
var (
	Version = "dev"
	Commit  = ""
	Date    = ""
)
