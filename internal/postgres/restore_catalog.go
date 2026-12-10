package postgres

const restoreVersionSQL = `
SELECT pg_catalog.current_setting('server_version_num'), pg_catalog.version(),
       pg_catalog.current_setting('default_transaction_read_only')
`

// Database OID and PID are visible even when another role's activity is redacted.
// Query prepared transactions separately because they no longer have a backend.
const restoreQuietSQL = `
SELECT (NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_stat_activity AS activity
    JOIN pg_catalog.pg_database AS db ON db.oid = activity.datid
    WHERE db.datname = pg_catalog.current_database()
      AND activity.pid <> pg_catalog.pg_backend_pid()
) AND NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_prepared_xacts WHERE database = pg_catalog.current_database()
))::text
`

const restoreIdentitySQL = `
SELECT db.oid::text, control.system_identifier::text, db.datname::text,
       pg_catalog.pg_encoding_to_char(db.encoding),
       CASE WHEN db.datlocprovider IN ('b', 'i') THEN db.datlocale ELSE db.datcollate END,
       (db.oid < 16384 OR db.datistemplate OR current_user <> session_user
        OR session_user <> $1::text)::text,
       role.oid::text,
       (db.datdba = role.oid AND role.rolcanlogin AND NOT EXISTS (
           SELECT 1 FROM pg_catalog.pg_roles AS elevated
           WHERE (elevated.rolsuper OR elevated.rolcreaterole OR elevated.rolcreatedb
                  OR elevated.rolreplication OR elevated.rolbypassrls
                  OR (elevated.oid < 16384 AND elevated.rolname <> 'pg_database_owner'))
             AND pg_catalog.pg_has_role(role.oid, elevated.oid, 'MEMBER')
       ))::text,
       pg_catalog.pg_is_in_recovery()::text,
       (db.datlocprovider IN ('b', 'c', 'i') AND db.daticurules IS NULL
        AND db.datcollversion IS NOT DISTINCT FROM pg_catalog.pg_database_collation_actual_version(db.oid))::text
FROM pg_catalog.pg_database AS db
CROSS JOIN pg_catalog.pg_control_system() AS control
JOIN pg_catalog.pg_roles AS role ON role.rolname = session_user
WHERE db.datname = pg_catalog.current_database()
`

// PostgreSQL reserves OIDs below FirstNormalObjectId (16384) for system
// objects, including initdb's catalog and information_schema. Check objects
// and dependencies directly so information_schema visibility cannot hide them.
// A dump can change the public schema comment seeded by initdb or its security labels.
const restoreStockSQL = `
SELECT (
    EXISTS (
        SELECT 1 FROM pg_catalog.pg_namespace AS ns
        JOIN pg_catalog.pg_init_privs AS initial ON initial.objoid = ns.oid
          AND initial.classoid = 'pg_catalog.pg_namespace'::pg_catalog.regclass
          AND initial.objsubid = 0 AND initial.privtype = 'i'
        WHERE ns.oid = 2200 AND ns.nspname = 'public'
          AND ns.nspowner = 'pg_database_owner'::pg_catalog.regrole
          AND ns.nspacl = initial.initprivs
          AND pg_catalog.obj_description(ns.oid, 'pg_namespace') COLLATE pg_catalog."C"
              IS NOT DISTINCT FROM 'standard public schema'
          AND NOT EXISTS (
              SELECT 1 FROM pg_catalog.pg_seclabel AS label
              WHERE label.classoid = 'pg_catalog.pg_namespace'::pg_catalog.regclass
                AND label.objoid = ns.oid AND label.objsubid = 0
          )
          AND pg_catalog.has_schema_privilege(ns.oid, 'USAGE')
          AND pg_catalog.has_schema_privilege(ns.oid, 'CREATE')
    )
    AND (SELECT count(*) FROM pg_catalog.pg_extension) = 1
    AND EXISTS (
        SELECT 1 FROM pg_catalog.pg_extension AS extension
        WHERE extension.extname = 'plpgsql' AND extension.extversion = '1.0'
          AND extension.oid < 16384 AND extension.extowner = 10
          AND extension.extnamespace = 'pg_catalog'::pg_catalog.regnamespace
          AND NOT extension.extrelocatable AND extension.extconfig IS NULL AND extension.extcondition IS NULL
    )
    AND NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_namespace WHERE oid >= 16384
        UNION ALL
        SELECT 1 FROM pg_catalog.pg_class WHERE oid >= 16384
        UNION ALL
        SELECT 1 FROM pg_catalog.pg_proc WHERE oid >= 16384
        UNION ALL
        SELECT 1 FROM pg_catalog.pg_type WHERE oid >= 16384
        UNION ALL
        SELECT 1 FROM pg_catalog.pg_depend WHERE objid >= 16384
        UNION ALL
        SELECT 1 FROM pg_catalog.pg_shdepend WHERE objid >= 16384
          AND dbid = (SELECT oid FROM pg_catalog.pg_database WHERE datname = pg_catalog.current_database())
        UNION ALL
        SELECT 1 FROM pg_catalog.pg_default_acl
        UNION ALL
        SELECT 1 FROM pg_catalog.pg_event_trigger
        UNION ALL
        SELECT 1 FROM pg_catalog.pg_foreign_data_wrapper
        UNION ALL
        SELECT 1 FROM pg_catalog.pg_foreign_server
        UNION ALL
        SELECT 1 FROM pg_catalog.pg_inherits
        UNION ALL
        SELECT 1 FROM pg_catalog.pg_largeobject_metadata
        UNION ALL
        SELECT 1 FROM pg_catalog.pg_policy
        UNION ALL
        SELECT 1 FROM pg_catalog.pg_publication
        UNION ALL
        SELECT 1 FROM pg_catalog.pg_subscription
        WHERE subdbid = (SELECT oid FROM pg_catalog.pg_database WHERE datname = pg_catalog.current_database())
        UNION ALL
        SELECT 1 FROM pg_catalog.pg_trigger WHERE NOT tgisinternal
    )
)::text
`
