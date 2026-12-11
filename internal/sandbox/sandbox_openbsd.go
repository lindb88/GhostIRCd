//go:build openbsd

package sandbox

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// Supported reports whether Apply restricts anything on this system.
const Supported = true

// Name describes the mechanism, for the log.
const Name = "pledge and unveil"

// Apply unveils p's paths, locks unveil, and pledges p's promises with no
// exec promises, so the server can never run another program.
func Apply(p Policy) error {
	for _, r := range p.Rules {
		if err := unix.Unveil(r.Path, r.Perm); err != nil {
			return fmt.Errorf("unveil %s %s: %w", r.Path, r.Perm, err)
		}
	}
	if err := unix.UnveilBlock(); err != nil {
		return fmt.Errorf("locking unveil: %w", err)
	}
	if err := unix.Pledge(p.Promises(), ""); err != nil {
		return fmt.Errorf("pledge %q: %w", p.Promises(), err)
	}
	return nil
}
