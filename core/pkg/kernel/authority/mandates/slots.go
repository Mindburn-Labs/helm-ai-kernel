package mandates

import (
	"context"
	"sync"
)

// TenantSlots is how many connections of a pool one tenant may hold at a time in
// this process, so that tenants whose transactions wait leave the others some.
type TenantSlots struct {
	Each int      // 0 is no limit
	held sync.Map // tenant ID -> chan struct{}
}

// Hold waits until the tenant may have one more connection. release gives it
// back.
func (s *TenantSlots) Hold(ctx context.Context, tenantID string) (release func(), err error) {
	if s.Each == 0 {
		return func() {}, nil
	}
	v, _ := s.held.LoadOrStore(tenantID, make(chan struct{}, s.Each))
	slots := v.(chan struct{})
	select {
	case slots <- struct{}{}:
		return func() { <-slots }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
