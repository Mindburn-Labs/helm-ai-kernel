package testkit

import (
	"context"
	"fmt"
	"strings"
)

// Installed answers as every workspace's GitHub connections would, from
// installation IDs by tenant and lower-case owner (custody.Installations).
func Installed(byTenantOwner map[[2]string]int64) func(context.Context, string, string, string) (int64, error) {
	return func(_ context.Context, tenantID, _, owner string) (int64, error) {
		if id, ok := byTenantOwner[[2]string{tenantID, strings.ToLower(owner)}]; ok {
			return id, nil
		}
		return 0, fmt.Errorf("no GitHub connection for %s", owner)
	}
}
