package postgres

// Catalog scans deliberately bypass information_schema privilege filters. The
// allowlist covers ordinary persistent tables, indexes, sequences and schemas,
// including their implicit row types, constraints and TOAST storage. The scan
// of pg_subscription uses only the publicly readable subdbid column.
const scopeSQL = `
SELECT EXISTS (
    SELECT 1 FROM pg_catalog.pg_extension AS e
    WHERE NOT (e.extname = 'plpgsql' AND e.extversion = '1.0' AND e.oid < 16384
               AND e.extnamespace = 'pg_catalog'::pg_catalog.regnamespace
               AND e.extconfig IS NULL AND e.extcondition IS NULL)
    UNION ALL
    SELECT 1 FROM pg_catalog.pg_namespace AS ns
    WHERE ns.oid >= 16384 AND ns.nspname ~ '^pg_'
          AND ns.nspname !~ '^pg_(toast_)?temp_[0-9]+$'
    UNION ALL
    SELECT 1 FROM pg_catalog.pg_class AS rel
    JOIN pg_catalog.pg_namespace AS ns ON ns.oid = rel.relnamespace
    WHERE rel.oid >= 16384 AND ns.nspname !~ '^pg_(toast_)?temp_[0-9]+$'
      AND (rel.relkind NOT IN ('r', 'i', 'S', 't') OR rel.relpersistence <> 'p'
           OR rel.relrowsecurity OR rel.relforcerowsecurity OR rel.relispartition
           OR ns.nspname IN ('pg_catalog', 'information_schema'))
    UNION ALL
    SELECT 1 FROM pg_catalog.pg_inherits
    UNION ALL
    SELECT 1 FROM pg_catalog.pg_policy
    UNION ALL
    SELECT 1 FROM pg_catalog.pg_trigger WHERE NOT tgisinternal
    UNION ALL
    SELECT 1 FROM pg_catalog.pg_foreign_data_wrapper
    UNION ALL
    SELECT 1 FROM pg_catalog.pg_foreign_server
    UNION ALL
    SELECT 1 FROM pg_catalog.pg_publication
    UNION ALL
    SELECT 1 FROM pg_catalog.pg_subscription
    WHERE subdbid = (SELECT oid FROM pg_catalog.pg_database
                     WHERE datname = pg_catalog.current_database())
    UNION ALL
    SELECT 1 FROM pg_catalog.pg_largeobject_metadata
    UNION ALL
    SELECT 1 FROM pg_catalog.pg_type AS t
    JOIN pg_catalog.pg_namespace AS ns ON ns.oid = t.typnamespace
    LEFT JOIN pg_catalog.pg_class AS rel ON rel.oid = t.typrelid
    WHERE t.oid >= 16384 AND ns.nspname !~ '^pg_(toast_)?temp_[0-9]+$'
      AND (ns.nspname IN ('pg_catalog', 'information_schema')
           OR NOT (COALESCE(rel.relkind IN ('r', 't'), false)
                   OR (t.typcategory = 'A' AND t.typelem <> 0)))
    UNION ALL
    SELECT 1 FROM pg_catalog.pg_depend AS dep
    WHERE dep.objid >= 16384
      AND (dep.refclassid = 'pg_catalog.pg_extension'::pg_catalog.regclass
           OR dep.classid NOT IN (
              'pg_catalog.pg_namespace'::pg_catalog.regclass,
              'pg_catalog.pg_class'::pg_catalog.regclass,
              'pg_catalog.pg_type'::pg_catalog.regclass,
              'pg_catalog.pg_attrdef'::pg_catalog.regclass,
              'pg_catalog.pg_constraint'::pg_catalog.regclass,
              'pg_catalog.pg_trigger'::pg_catalog.regclass,
              'pg_catalog.pg_default_acl'::pg_catalog.regclass
           ))
)::text,
(NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_class AS rel
    JOIN pg_catalog.pg_namespace AS ns ON ns.oid = rel.relnamespace
    WHERE rel.oid >= 16384 AND rel.relkind IN ('r', 'S')
      AND ns.nspname !~ '^pg_(toast_)?temp_[0-9]+$'
      AND (NOT pg_catalog.has_schema_privilege(ns.oid, 'USAGE')
           OR (rel.relkind = 'r' AND NOT pg_catalog.has_table_privilege(rel.oid, 'SELECT'))
           OR (rel.relkind = 'S' AND NOT pg_catalog.has_sequence_privilege(rel.oid, 'SELECT')))
))::text
`
