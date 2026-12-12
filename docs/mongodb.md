# MongoDB 8.0 setup

Use a direct MongoDB Community 8.0 standalone with stable feature compatibility version (FCV) 8.0. Set `security.authorization` to `enabled` in the `mongod` configuration or start it with `--auth`. Save the database name, endpoint, username, explicit authentication database, and public CA certificates in dbclutch. Enter the SCRAM-SHA-256 password for each operation. Intel macOS development uses the verified MongoDB Database Tools 100.20.1 pair.

The endpoint must present a CA-signed server certificate whose SAN matches the saved host. Give each backend its own leaf certificate with `basicConstraints=CA:FALSE`, server key usage and an exclusive private key. Leave certificate-signing usage off the leaf. Use a certificate chain without OCSP responder URLs, the TLS must-staple extension or stapled responses. The app verifies the configured CA and hostname, then the native tool trusts the verified backend leaf for that job. If the leaf changes, the app stops the reconnect before authenticating. Run a fresh preflight after an intentional certificate renewal.

## Provision the instance marker

Run this once as an administrator on each source or destination standalone. Reserve the entire `dbclutch_meta` database for the marker. Its `instance` collection must contain exactly this document. `UUID()` creates the random BSON UUID.

```javascript
db.getSiblingDB("dbclutch_meta").instance.insertOne({
  _id: "server_identity",
  uuid: UUID()
})
```

Keep the marker across ordinary restarts and certificate renewals. Before an independent physical clone is used, have its administrator provision an exclusive server certificate and key and replace the clone’s marker UUID. Stop app operations while changing the marker. The app reads the marker with a collection-only grant and keeps a fingerprint in its private SQLite catalog.

## Create scoped operation accounts

Create these custom roles in `admin`. Substitute the exact application database name. Create each SCRAM-SHA-256 user in its chosen authentication database, then grant it the corresponding role from `admin`. Keep the authentication database separate from the application database when possible. Saved profiles have the same fields for either operation.

```javascript
const administrative = db.getSiblingDB("admin")
const checks = [
  { resource: { cluster: true }, actions: ["getParameter"] },
  { resource: { db: "dbclutch_meta", collection: "instance" }, actions: ["find"] }
]

administrative.createRole({
  role: "dbclutch_backup_example",
  privileges: [
    ...checks,
    { resource: { db: "example", collection: "" }, actions: ["find", "listCollections", "listIndexes"] }
  ],
  roles: []
})

administrative.createRole({
  role: "dbclutch_restore_example",
  privileges: [
    ...checks,
    { resource: { db: "example", collection: "" }, actions: ["insert", "listCollections", "createIndex"] }
  ],
  roles: []
})

db.getSiblingDB("operator_accounts").createUser({
  user: "example_backup",
  pwd: passwordPrompt(),
  roles: [{ role: "dbclutch_backup_example", db: "admin" }],
  mechanisms: ["SCRAM-SHA-256"]
})
```

Repeat the user step with the restore role for the dedicated restore account. Keep each account scoped to its selected database and the shared checks above. The app requires the server to deny a read-only, empty query outside those grants before it proceeds.

## Backup and restore

Finish any in-progress source index builds, then pause writes and schema changes until the backup completes. Backup captures one whole database with ordinary collections. Names must use ASCII letters, digits, underscores or hyphens and start with a letter, digit or underscore. Use ordinary ascending or descending indexes (including compound and unique indexes) and BSON collection validators. Views, capped or time-series collections, system collections, replica-set or sharded deployments, users and roles, and oplog data are outside this scope.

Select a separate, dedicated destination. Use the exact spelling of a fresh database name and leave it without any collections. A differently cased spelling of the source on the same instance is refused. The scoped catalog checks use the exact namespace. If an unrelated database already uses another capitalization, MongoDB refuses to create the conflicting namespace. Keep the endpoint, topology, certificate, instance marker, account and grants stable, and prevent all other writers and administrative changes until restore finishes.

After a restore failure or cancellation that may have applied changes, leave that destination untouched and retry with a fresh empty destination. If a connection, identity, catalog or archive check fails before launch, correct the reported issue and verify again.
