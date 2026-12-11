package mysql

import (
	"bytes"
	"context"
	"database/sql"
)

const (
	quoteGrantIdentifiers = "SET SESSION sql_quote_show_create = 1"
	showRestoreGrants     = "SHOW GRANTS"
	restoreGrantCount     = 5
)

type restoreGrants [restoreGrantCount]string

func (state catalog) expectedRestoreGrants(quote string) restoreGrants {
	user, host := state.account()
	_, key := state.grantSchema()
	identifier := func(value string) string { return quote + value + quote }
	actor := " TO " + identifier(user) + "@" + identifier(host)
	metadata := " ON " + identifier("mysql") + "."
	return restoreGrants{
		"GRANT USAGE ON *.*" + actor,
		"GRANT SHOW_ROUTINE ON *.*" + actor,
		"GRANT SELECT, INSERT, CREATE, REFERENCES, SHOW VIEW, EVENT, TRIGGER ON " + identifier(key) + ".*" + actor,
		"GRANT SELECT (" + identifier("Db") + ", " + identifier("Host") + ", " + identifier("User") + ")" + metadata + identifier("db") + actor,
		"GRANT SELECT (" + identifier("User") + ")" + metadata + identifier("user") + actor,
	}
}

func verifyRestoreGrants(ctx context.Context, conn *sql.Conn, state catalog) (_ restoreGrants, result error) {
	if _, err := conn.ExecContext(ctx, quoteGrantIdentifiers); err != nil {
		return restoreGrants{}, safeError(ctx, err, ErrVisibility)
	}
	// Bare SHOW GRANTS includes mandatory roles even when none are active.
	// Cancel rejected reads so the driver can abandon extra server rows.
	readCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	rows, err := conn.QueryContext(readCtx, showRestoreGrants)
	if err != nil {
		return restoreGrants{}, safeError(ctx, err, ErrVisibility)
	}
	defer func() {
		if result != nil {
			cancel()
		}
		_ = rows.Close() // Preserve the already classified result.
	}()

	want := state.expectedRestoreGrants("`")
	for i := range want {
		var line sql.RawBytes
		if !rows.Next() || rows.Scan(&line) != nil {
			return restoreGrants{}, safeError(ctx, rows.Err(), ErrVisibility)
		}
		if i == 0 && !bytes.Equal(line, []byte(want[i])) {
			want = state.expectedRestoreGrants(`"`) // ANSI_QUOTES changes only the identifier delimiter.
		}
		if !bytes.Equal(line, []byte(want[i])) {
			return restoreGrants{}, ErrVisibility
		}
	}
	if rows.Next() || rows.Err() != nil {
		return restoreGrants{}, safeError(ctx, rows.Err(), ErrVisibility)
	}
	return want, nil
}
