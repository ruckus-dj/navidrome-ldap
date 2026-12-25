package migrations

import (
	"context"
	"database/sql"
	"errors"

	"github.com/pressly/goose/v3"
)

func init() {
	goose.AddMigrationContext(upAddUserAuthType, downAddUserAuthType)
}

func upAddUserAuthType(ctx context.Context, tx *sql.Tx) error {
	// Older LDAP installations already have this column under a different migration version.
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pragma_table_info('user') WHERE name = 'auth_type')`).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		_, err := tx.ExecContext(ctx, `ALTER TABLE user ADD COLUMN auth_type VARCHAR NOT NULL DEFAULT 'local'`)
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE user SET password = '' WHERE auth_type = 'ldap' AND password <> ''`)
	return err
}

func downAddUserAuthType(ctx context.Context, tx *sql.Tx) error {
	// Dropping the discriminator would turn directory users into empty-password local accounts.
	var ldap bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM user WHERE auth_type = 'ldap')`).Scan(&ldap); err != nil {
		return err
	}
	if ldap {
		return errors.New("refusing to drop auth_type while LDAP users exist")
	}
	_, err := tx.ExecContext(ctx, `DROP INDEX IF EXISTS idx_user_auth_type; ALTER TABLE user DROP COLUMN auth_type`)
	return err
}
