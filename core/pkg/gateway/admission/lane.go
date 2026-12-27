package admission

import (
	"context"
	"database/sql"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kernel/authority/mandates"
)

// lane is one way to run a transaction: over which connections, with which
// options, and with which place in the tenant's queue.
type lane struct {
	db   *sql.DB
	opts sql.TxOptions
	// enter takes the place. Nil stands in no queue and waits for nobody.
	enter func(context.Context, *sql.Tx, string) error
	// slots is how many connections one tenant may hold here.
	slots mandates.TenantSlots
}

// newLanes returns the lanes of a Service. What ends acts is checked over the
// connections of the fences: no act can keep one from it.
func newLanes(db, fences *sql.DB) (acts, fence, reads, checks *lane) {
	write := sql.TxOptions{Isolation: sql.LevelReadCommitted}
	read := sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true}
	return &lane{db: db, opts: write, enter: mandates.SharePlace, slots: mandates.TenantSlots{Each: 16}},
		&lane{db: fences, opts: write, enter: mandates.TakePlace, slots: mandates.TenantSlots{Each: 1}},
		&lane{db: db, opts: read},
		&lane{db: fences, opts: read}
}
