-- ============================================================================
-- Hypermass: assetdb performance changes
-- ============================================================================
--
-- asset-db creates its tables, indexes and functions by itself when an engine
-- first connects to an empty database. This file changes what it created, for
-- speed only: every function returns what it returned before.
-- Apply it once to every new assetdb, after the first start of an engine.
--
--   psql -h <host> -U postgres -d assetdb -v ON_ERROR_STOP=1 -f hypermass_tuning.sql
--
-- * Safe to run again, and safe while engines are running. On a large database
--   the two index builds take long and need free disk space (roughly 15 GB each
--   for 380 million links).
-- * Do NOT run it with --single-transaction (-1): indexes are built
--   CONCURRENTLY, which cannot happen inside a transaction.
-- * asset-db applies each of its migrations once, so an engine start does not
--   undo this file. After an asset-db UPGRADE, check whether a new migration
--   touches the same objects, and run this file again.
-- * hypermass_functions.sql (the reporting functions) is independent of it.
-- * How to undo everything: see the end of this file.
-- ============================================================================

\set ON_ERROR_STOP on

DO $$
BEGIN
    IF to_regclass('public.edge') IS NULL OR to_regprocedure('public.edges_for_entity(bigint,text,timestamp without time zone,text[])') IS NULL THEN
        RAISE EXCEPTION 'the asset-db schema is missing: start a Hypermass engine on this database first';
    END IF;
END
$$;

-- An index build that was interrupted leaves an invalid index behind, which
-- IF NOT EXISTS would take for a finished one. Remove such a leftover first.
SELECT format('DROP INDEX CONCURRENTLY public.%I', c.relname)
FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
WHERE NOT i.indisvalid AND c.relnamespace = 'public'::regnamespace
  AND c.relname IN ('idx_edge_from_label', 'idx_edge_to_label')
\gexec

-- ----------------------------------------------------------------------------
-- 1. Links of an entity by their label
-- ----------------------------------------------------------------------------
-- An entity can have tens of thousands of links of one kind and a single one of
-- another: a netblock "contains" its addresses and has one "registration".
-- Without the label in the index, all of them are read to find that one.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_edge_from_label ON public.edge (from_entity_id, label);
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_edge_to_label   ON public.edge (to_entity_id, label);

-- ----------------------------------------------------------------------------
-- 2. edges_for_entity: the engine's most expensive query
-- ----------------------------------------------------------------------------
-- The original tests the direction inside one OR condition, so that the links
-- in BOTH directions are read whichever is asked for, and filters the labels
-- only after reading. Here each direction is a branch of its own, which is not
-- executed unless asked for, and each label is looked up in the index.
-- OFFSET 0 is needed: it keeps the planner from turning the lookup per label
-- into a join that reads all links again. Labels are compared as text as well,
-- because the original distinguishes upper and lower case.
CREATE OR REPLACE FUNCTION public.edges_for_entity(
    _entity_id bigint,
    _direction text DEFAULT 'both',
    _since     timestamp without time zone DEFAULT NULL,
    _labels    text[] DEFAULT NULL
) RETURNS TABLE (
    edge_id        bigint,
    created_at     timestamp without time zone,
    updated_at     timestamp without time zone,
    etype_name     text,
    from_entity_id bigint,
    to_entity_id   bigint,
    label          citext,
    content        jsonb
)
LANGUAGE sql
STABLE
AS $fn$
    SELECT e.edge_id, e.created_at, e.updated_at, te.name AS etype_name,
           e.from_entity_id, e.to_entity_id, e.label, e.content
    FROM (
        SELECT x.* FROM public.edge x
        WHERE lower(_direction) IN ('out', 'both') AND _labels IS NULL
          AND x.from_entity_id = _entity_id
        UNION ALL
        SELECT x.* FROM (SELECT DISTINCT unnest(_labels) AS l) n
        CROSS JOIN LATERAL (
            SELECT * FROM public.edge y
            WHERE y.from_entity_id = _entity_id AND y.label = n.l::citext AND y.label::text = n.l
            OFFSET 0) x
        WHERE lower(_direction) IN ('out', 'both')
        UNION ALL
        SELECT x.* FROM public.edge x
        WHERE lower(_direction) IN ('in', 'both') AND _labels IS NULL
          AND x.to_entity_id = _entity_id
        UNION ALL
        SELECT x.* FROM (SELECT DISTINCT unnest(_labels) AS l) n
        CROSS JOIN LATERAL (
            SELECT * FROM public.edge y
            WHERE y.to_entity_id = _entity_id AND y.label = n.l::citext AND y.label::text = n.l
            OFFSET 0) x
        WHERE lower(_direction) IN ('in', 'both')
    ) e
    JOIN public.edge_type_lu te ON te.id = e.etype_id
    WHERE _since IS NULL OR e.updated_at >= _since
    ORDER BY e.updated_at DESC, e.edge_id DESC;
$fn$;

-- ----------------------------------------------------------------------------
-- 3. Indexes that only repeat the beginning of another index
-- ----------------------------------------------------------------------------
-- Every insert, and nearly every update, has to write each index of a table.
-- These answer no question that the index named behind them does not answer.
DROP INDEX CONCURRENTLY IF EXISTS public.idx_edge_from_id;          -- idx_edge_from_label
DROP INDEX CONCURRENTLY IF EXISTS public.idx_edge_from;             -- idx_edge_from_label
DROP INDEX CONCURRENTLY IF EXISTS public.idx_edge_to_id;            -- idx_edge_to_label
DROP INDEX CONCURRENTLY IF EXISTS public.idx_edge_to;               -- idx_edge_to_label
DROP INDEX CONCURRENTLY IF EXISTS public.idx_entity_tag_entity_id;  -- idx_entity_tag_entity_updated
DROP INDEX CONCURRENTLY IF EXISTS public.idx_edge_tag_edge_id;      -- idx_edge_tag_edge_updated

-- ----------------------------------------------------------------------------
-- 4. Rows that many scans write at the same time
-- ----------------------------------------------------------------------------
-- asset-db rewrites a row each time it is seen again, even if nothing changed.
-- Two scans that see the same network wait for each other, and every rewrite
-- has to be logged and vacuumed.
--
-- entity_upsert: an entity that exists with the same key and was confirmed in
-- the last hour is returned without being locked or written. Only
-- entity.updated_at is affected, by up to an hour; the time an asset was last
-- seen is kept in the asset's own table and is still written every time.
CREATE OR REPLACE FUNCTION public.entity_upsert(
    _etype_name  citext,
    _natural_key citext,
    _table_name  citext,
    _row_id      bigint
) RETURNS bigint
LANGUAGE plpgsql
AS $fn$
DECLARE
    v_etype_id  smallint;
    v_entity_id bigint;
BEGIN
    IF _etype_name IS NULL OR _natural_key IS NULL OR _table_name IS NULL OR _row_id IS NULL THEN
        RAISE EXCEPTION 'entity_upsert requires non-NULL etype_name, natural_key, table_name, row_id';
    END IF;

    SELECT id INTO v_etype_id
    FROM public.entity_type_lu
    WHERE name = _etype_name::text;

    IF v_etype_id IS NULL THEN
        RAISE EXCEPTION 'entity_type_lu has no entry for name=%', _etype_name;
    END IF;

    SELECT entity_id INTO v_entity_id
    FROM public.entity
    WHERE etype_id = v_etype_id AND row_id = _row_id
      AND natural_key::text = lower(_natural_key::text)
      AND updated_at > now() - interval '1 hour';

    IF v_entity_id IS NOT NULL THEN
        RETURN v_entity_id;
    END IF;

    INSERT INTO public.entity (
        etype_id, natural_key, table_name, row_id
    )
    VALUES (
        v_etype_id, lower(_natural_key)::citext, lower(_table_name)::citext, _row_id
    )
    ON CONFLICT (etype_id, row_id) DO UPDATE
    SET
        natural_key = EXCLUDED.natural_key,
        updated_at  = now()
    RETURNING entity_id INTO v_entity_id;

    RETURN v_entity_id;
END
$fn$;

-- autonomoussystem_upsert: at most one rewrite per network and minute, and
-- nobody waits for another scan that is writing the same one.
CREATE OR REPLACE FUNCTION public.autonomoussystem_upsert(_asn integer, _attrs jsonb DEFAULT '{}'::jsonb)
 RETURNS bigint
 LANGUAGE plpgsql
AS $function$
DECLARE
    v_id bigint;
    v_got_lock boolean;
BEGIN
    IF _asn IS NULL THEN
        RAISE EXCEPTION 'autonomoussystem_upsert requires non-NULL asn';
    END IF;

    -- Try to acquire a non-blocking advisory lock scoped to this ASN.
    -- 42 is a fixed namespace constant so this lock key space doesn't
    -- collide with any other advisory locks used elsewhere.
    SELECT pg_try_advisory_xact_lock(42, _asn) INTO v_got_lock;

    IF NOT v_got_lock THEN
        -- Another concurrent worker already holds this ASN's lock.
        -- Don't wait - just return the current row without updating.
        SELECT id INTO v_id FROM public.autonomoussystem WHERE asn = _asn;
        RETURN v_id;
    END IF;

    INSERT INTO public.autonomoussystem (
        asn, attrs
    ) VALUES (
        _asn, _attrs
    )
    ON CONFLICT (asn) DO UPDATE
    SET
        attrs      = autonomoussystem.attrs || COALESCE(EXCLUDED.attrs, '{}'::jsonb),
        updated_at = now()
    WHERE autonomoussystem.updated_at < now() - interval '1 minute'
    RETURNING id INTO v_id;

    IF v_id IS NULL THEN
        SELECT id INTO v_id FROM public.autonomoussystem WHERE asn = _asn;
    END IF;

    RETURN v_id;
END
$function$;

-- ----------------------------------------------------------------------------
-- 5. Indexes of a new asset-db that no query of Hypermass uses
-- ----------------------------------------------------------------------------
-- The production database has been running without them.
DROP INDEX CONCURRENTLY IF EXISTS public.idx_contactrecord_created_at;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_contactrecord_updated_at_id_desc;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_domainrecord_created_at;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_domainrecord_name;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_domainrecord_object_id;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_domainrecord_punycode;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_domainrecord_whois_server;
DROP INDEX CONCURRENTLY IF EXISTS public.gin_edge_tag_content;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_edge_tag_created_at;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_edge_tag_property_name_value;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_edge_tag_property_name;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_edge_tag_tt_name;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_edge_tag_ttype_id;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_edge_tag_ttype_name_value;
DROP INDEX CONCURRENTLY IF EXISTS public.gin_edge_content;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_edge_created_at;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_edge_etype;
DROP INDEX CONCURRENTLY IF EXISTS public.gin_entity_tag_content;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_entity_tag_created_at;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_entity_tag_tt_name;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_entity_tag_ttype_id;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_entity_tag_ttype_name_value;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_entity_created_at;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_entity_updated_at;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_file_basename;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_file_created_at;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_file_file_type;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_file_updated_at_id_desc;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_fqdn_created_at;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_identifier_created_at;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_identifier_updated_at_id_desc;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_ipaddress_created_at;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_netblock_created_at;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_netblock_updated_at_id_desc;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_person_updated_at_id_desc;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_phone_updated_at_id_desc;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_service_service_type;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_service_updated_at_id_desc;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_tlscertificate_created_at;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_tlscertificate_subject_common_name;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_tlscertificate_updated_at_id_desc;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_url_created_at;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_url_scheme;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_url_updated_at_id_desc;

-- ----------------------------------------------------------------------------
-- 6. Vacuum of the large tables
-- ----------------------------------------------------------------------------
-- PostgreSQL's default waits until 20% of a table has changed, which is too
-- late for these tables. Much less than 2% has them vacuumed all day: each
-- vacuum reads all indexes of the table, however few rows changed.
ALTER TABLE public.edge       SET (autovacuum_vacuum_scale_factor = 0.02);
ALTER TABLE public.edge_tag   SET (autovacuum_vacuum_scale_factor = 0.02);
ALTER TABLE public.entity     SET (autovacuum_vacuum_scale_factor = 0.02);
ALTER TABLE public.entity_tag SET (autovacuum_vacuum_scale_factor = 0.02);
ALTER TABLE public.fqdn       SET (autovacuum_vacuum_scale_factor = 0.02);
ALTER TABLE public.ipaddress  SET (autovacuum_vacuum_scale_factor = 0.02);

-- Server settings that belong to it, for whoever runs the server (all need a
-- restart of PostgreSQL):
--   wal_buffers = 64MB
--   multixact_offset_buffers = 32MB and multixact_member_buffers = 64MB
--   (PostgreSQL 17 and later; the defaults of 128 and 256 kB were read past
--   about 31,000 times a second with 26 scans: SELECT * FROM pg_stat_slru)
--   huge_pages = try, with enough huge pages reserved on the host:
--   vm.nr_hugepages >= "SHOW shared_memory_size_in_huge_pages"

-- ---------------------------------------------------------------------------
-- 7. Names that differ only in upper and lower case
-- ---------------------------------------------------------------------------
-- entity.natural_key is stored in lower case and is unique; identifier.id_value
-- is unique with its case. "ACME INC." after "Acme Inc." got its own identifier
-- row, whose entity then broke the unique constraint: the whole write failed and
-- the organization's name was lost. The stored spelling is now used.
CREATE OR REPLACE FUNCTION public.identifier_upsert_entity_json(_rec jsonb)
 RETURNS bigint
 LANGUAGE plpgsql
AS $fn$
DECLARE
    v_row       bigint;
    v_unique_id text;
    v_stored    text;
    v_value     text;
BEGIN
    v_unique_id := NULLIF(_rec->>'unique_id', '');

    -- 0) The entity key ignores upper and lower case, the identifier table does
    --    not: "ACME Inc." after "Acme Inc." was refused and lost. Use the stored spelling.
    SELECT i.unique_id, i.id_value INTO v_stored, v_value
    FROM public.entity e
    JOIN public.entity_type_lu t ON t.id = e.etype_id AND t.name = 'identifier'
    JOIN public.identifier i ON i.id = e.row_id
    WHERE e.natural_key = lower(v_unique_id)::citext;
    IF v_stored IS NOT NULL AND v_stored <> v_unique_id THEN
        v_unique_id := v_stored;
        _rec := _rec || jsonb_build_object('unique_id', v_stored, 'id', v_value);
    END IF;

    -- 1) Upsert into identifier by unique_id.
    v_row := public.identifier_upsert_json(_rec);

    -- 2) Upsert into entity via the generic helper.
    RETURN public.entity_upsert(
        _etype_name  := 'identifier'::citext,
        _natural_key := v_unique_id::citext,
        _table_name  := 'public.identifier'::citext,
        _row_id      := v_row
    );
END
$fn$;

-- ---------------------------------------------------------------------------
-- 8. Date and tag-name indexes that made every refresh expensive
-- ---------------------------------------------------------------------------
-- About 97% of Hypermass's writes only refresh updated_at. While any index holds
-- updated_at, Postgres must add an entry to every index of the table each time.
-- Without these it changes the row alone (live: 77-93% of the updates), and
-- writes half to two thirds less log. Tags are read by entity or edge, which the
-- unique indexes of entity_tag and edge_tag serve. 76 GB on the live database.
-- Queries of your own that search edges or tags by date alone become slow.
DROP INDEX CONCURRENTLY IF EXISTS public.idx_edge_tag_edge_updated;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_edge_tag_updated_at;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_edge_updated_at;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_entity_tag_entity_updated;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_entity_tag_property_name;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_entity_tag_property_name_value;
DROP INDEX CONCURRENTLY IF EXISTS public.idx_entity_tag_updated_at;

-- ============================================================================
-- Undo (asset-db's original state; remove the "-- " and run without -1)
-- ============================================================================
-- CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_edge_from_id ON public.edge (from_entity_id);
-- CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_edge_to_id ON public.edge (to_entity_id);
-- CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_edge_from ON public.edge (from_entity_id, etype_id, to_entity_id);
-- CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_edge_to ON public.edge (to_entity_id, etype_id, from_entity_id);
-- CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_entity_tag_entity_id ON public.entity_tag (entity_id);
-- CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_edge_tag_edge_id ON public.edge_tag (edge_id);
-- ALTER TABLE public.edge RESET (autovacuum_vacuum_scale_factor);  -- and the other five tables
-- DROP INDEX CONCURRENTLY IF EXISTS public.idx_edge_from_label;
-- DROP INDEX CONCURRENTLY IF EXISTS public.idx_edge_to_label;
-- and the original functions, with CREATE OR REPLACE, from asset-db (v0.24.4),
-- migrations/postgres: edges_for_entity and entity_upsert in
-- 002_graph_functions.sql, autonomoussystem_upsert in 005_autonomous_system.sql.
-- The indexes of section 5 are in the migration of their table, and so is the
-- function of section 7 (identifier_upsert_entity_json). The indexes of section 8:
--   CREATE INDEX CONCURRENTLY idx_edge_tag_edge_updated ON public.edge_tag USING btree (edge_id, updated_at DESC);
--   CREATE INDEX CONCURRENTLY idx_edge_tag_updated_at ON public.edge_tag USING btree (updated_at);
--   CREATE INDEX CONCURRENTLY idx_edge_updated_at ON public.edge USING btree (updated_at);
--   CREATE INDEX CONCURRENTLY idx_entity_tag_entity_updated ON public.entity_tag USING btree (entity_id, updated_at DESC);
--   CREATE INDEX CONCURRENTLY idx_entity_tag_property_name ON public.entity_tag USING btree (property_name);
--   CREATE INDEX CONCURRENTLY idx_entity_tag_property_name_value ON public.entity_tag USING btree (property_name, property_value);
--   CREATE INDEX CONCURRENTLY idx_entity_tag_updated_at ON public.entity_tag USING btree (updated_at);
