# MariaDB 11.4 backup and restore setup

Use a direct TLS endpoint with a DNS name or IP address covered by the server’s certificate. In dbclutch, select **MariaDB 11.4 LTS** and paste the public CA certificate chain in PEM format. Test the connection, then save the reusable profile. Enter the password again for each operation.

## Provision the instance identity

An administrator creates this table once on each independent MariaDB instance. Generate a new random lowercase RFC 4122 version 4 UUID on a trusted machine. Substitute it for `NEW_LOWERCASE_V4_UUID` before inserting the row.

```sql
CREATE DATABASE dbclutch_identity;
CREATE TABLE dbclutch_identity.instance (
    row_id INT PRIMARY KEY CHECK (row_id = 1),
    instance_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
) ENGINE=InnoDB;
INSERT INTO dbclutch_identity.instance VALUES (1, 'NEW_LOWERCASE_V4_UUID');
```

Keep the UUID stable across restarts, network changes, and upgrades. When a full server clone becomes an independent instance, give the clone its own new UUID before selecting it in dbclutch. Keep the original instance’s marker. An archive remembers the source marker’s fingerprint, so a same-named empty target with a distinct marker can be restored while the source is offline. A matching fingerprint and database name prevents replay. Renewing the original marker changes how earlier backups identify that instance. After identity loss, recover the original marker from infrastructure records before using those backups.

## Grant access to the operation accounts

Replace the example schema names and account identifiers with your own. Provision the accounts with TLS required. Use direct schema grants and only the listed catalog columns. For a literal underscore in a database name, escape it in the database-level grant, for example `` `company\_orders`.* ``.

```sql
GRANT SELECT, TRIGGER, EVENT, SHOW VIEW, SHOW CREATE ROUTINE
ON `orders`.* TO 'backup_user'@'client_host';
GRANT SELECT (instance_id) ON dbclutch_identity.instance TO 'backup_user'@'client_host';
GRANT SELECT (Host, Db, User) ON mysql.db TO 'backup_user'@'client_host';

GRANT SELECT, CREATE, INSERT, REFERENCES, TRIGGER, EVENT, SHOW VIEW, SHOW CREATE ROUTINE
ON `ordersrestore`.* TO 'restore_user'@'client_host';
GRANT SELECT (instance_id) ON dbclutch_identity.instance TO 'restore_user'@'client_host';
GRANT SELECT (Host, Db, User) ON mysql.db TO 'restore_user'@'client_host';
GRANT SELECT (User) ON mysql.global_priv TO 'restore_user'@'client_host';
GRANT SELECT (User) ON mysql.procs_priv TO 'restore_user'@'client_host';
GRANT SELECT (User) ON mysql.proxies_priv TO 'restore_user'@'client_host';
```

Use a dedicated restore account with only these grants and a single host entry. Keep `PUBLIC` without explicit grants and leave roles and proxy grants unassigned. Keep the server’s `init_connect` empty and the endpoint, account and grants stable throughout the operation.

## Run the operations

- Pause schema changes until backup finishes. Ordinary InnoDB writes can continue during the transactional backup. Use ordinary base tables with indexes and foreign keys confined to the database. The app refuses views, triggers, routines, events, sequences, system-versioned tables, non-InnoDB tables and unsupported storage clauses.
- Create the destination database in advance with matching character set, collation and identifier case behavior. Keep it empty and under your exclusive control until restore finishes.
- A failed or cancelled restore can leave committed changes. Inspect the destination and use a fresh, empty database when retrying.
