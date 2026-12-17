//go:build erl_test_owner

package fixture

import "context"

// WithSupervisor only narrows authority. Every existing local recheck must
// also observe the active joint decision, held files and supervisor intent.
func (c Change) WithSupervisor(live func() bool) Change {
	local := c.check
	c.check = func(ctx context.Context) bool {
		return local != nil && live != nil && live() && local(ctx) && live()
	}
	return c
}
