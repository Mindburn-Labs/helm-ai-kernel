package main

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// liteSQLiteConnectionPragmas are the settings every physical connection to
// the Lite receipt database needs. SQLite scopes them to one connection, and
// database/sql replaces connections (the receipt store retires them hourly),
// so they are applied as each connection opens. busy_timeout comes first, so
// the statements after it wait for a lock instead of failing on one.
// store.NewSQLiteReceiptStore applies the same values once to the pool it is
// given; this list keeps them on its replacements and on every other opener.
var liteSQLiteConnectionPragmas = []string{
	"PRAGMA busy_timeout=5000",
	"PRAGMA journal_mode=WAL",
	"PRAGMA synchronous=NORMAL",
	"PRAGMA temp_store=MEMORY",
	"PRAGMA wal_autocheckpoint=1000",
}

// openLiteSQLite opens the Lite Mode database, <dataDir>/helm.db, for every
// process that uses it: serve, the emergency-stop fence of proxy and mcp
// serve, and the report and rollup commands. Any of them can be the last to
// close the database, so each must keep the WAL for read-only backup clients.
// Pool sizing stays with the caller.
func openLiteSQLite(dsn string) (*sql.DB, error) {
	connector, err := sqlite.NewConnector(dsn)
	if err != nil {
		return nil, err
	}
	return sql.OpenDB(liteSQLiteConnector{connector}), nil
}

// liteSQLiteConnector configures each physical connection as it opens.
type liteSQLiteConnector struct {
	driver.Connector
}

func (c liteSQLiteConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	if err := configureLiteSQLiteConn(ctx, conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func configureLiteSQLiteConn(ctx context.Context, conn driver.Conn) error {
	control, ok := conn.(sqlite.FileControl)
	if !ok {
		return errors.New("SQLite receipt connection lacks file control")
	}
	// The last connection to close normally unlinks the WAL and its index.
	// Keeping both lets a backup reader open the database on a read-only
	// mount after every writer has closed.
	if _, err := control.FileControlPersistWAL("main", 1); err != nil {
		// In-memory databases and VFSes without this file control keep their
		// existing behavior. Recovery qualification checks the actual files.
		var sqliteErr *sqlite.Error
		if !errors.As(err, &sqliteErr) || sqliteErr.Code() != sqlite3.SQLITE_NOTFOUND {
			return fmt.Errorf("retain receipt WAL for read-only backup: %w", err)
		}
	}
	execer, ok := conn.(driver.ExecerContext)
	if !ok {
		return errors.New("SQLite receipt connection cannot execute statements")
	}
	for _, pragma := range liteSQLiteConnectionPragmas {
		if _, err := execer.ExecContext(ctx, pragma, nil); err != nil {
			return fmt.Errorf("configure SQLite receipt connection (%s): %w", pragma, err)
		}
	}
	return nil
}
