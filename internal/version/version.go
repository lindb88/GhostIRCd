// Package version holds the build version, set at link time with
//
//	go build -ldflags "-X github.com/lindb88/GhostIRCd/internal/version.Version=1.0.0"
package version

// Version is the release version, or "dev" for an untagged build.
var Version = "dev"

// String is the version as shown to clients, e.g. "ghostircd-1.0.0".
func String() string { return "ghostircd-" + Version }
