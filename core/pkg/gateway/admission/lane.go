package admission

import (
	"context"
	"database/sql"
	"sync"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/mandates"
)

// lane is one way to run a transaction: over which connections, with which
// options, and with which place in the tenant's queue.
type lane struct {
	db   *sql.DB
	opts sql.TxOptions
	// enter takes the place. Nil stands in no queue and waits for nobody.
	enter func(context.Context, *sql.Tx, string) error
	// perTenant is how many connections one tenant may hold here, so that
	// tenants whose transactions wait leave the others some. 0 is no limit.
	perTenant int
	held      sync.Map // tenant ID -> chan struct{}
}

// newLanes returns the lanes of a Service. What ends acts is checked over the
// connections of the fences: no act can keep one from it.
func newLanes(db, fences *sql.DB) (acts, fence, reads, checks *lane) {
	write := sql.TxOptions{Isolation: sql.LevelReadCommitted}
	read := sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true}
	return &lane{db: db, opts: write, enter: mandates.SharePlace, perTenant: 16},
		&lane{db: fences, opts: write, enter: mandates.TakePlace, perTenant: 1},
		&lane{db: db, opts: read},
		&lane{db: fences, opts: read}
}

// hold waits until the tenant may have one more connection. release gives it
// back.
func (l *lane) hold(ctx context.Context, tenantID string) (release func(), err error) {
	if l.perTenant == 0 {
		return func() {}, nil
	}
	v, _ := l.held.LoadOrStore(tenantID, make(chan struct{}, l.perTenant))
	slots := v.(chan struct{})
	select {
	case slots <- struct{}{}:
		return func() { <-slots }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
