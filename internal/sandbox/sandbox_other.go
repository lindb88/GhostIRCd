//go:build !openbsd

package sandbox

// Supported reports whether Apply restricts anything on this system.
const Supported = false

// Name describes the mechanism, for the log.
const Name = ""

// Apply does nothing on this system.
func Apply(Policy) error { return nil }
