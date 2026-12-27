-- The AGE graph as a projection of inventory, findings and running containers (Story 6.1): its labels
-- and indexes, the outbox that triggers fill in the transaction of each change, and its state.
-- NOTE: AGE's functions, types and casts need ag_catalog on the search_path (0001).
SET LOCAL search_path = ag_catalog, public;

-- Only the owner login can create a label, so a new label is a migration (DW-25).
SELECT create_vlabel('supply_chain', 'Cve');
SELECT create_vlabel('supply_chain', 'Package');
SELECT create_vlabel('supply_chain', 'Artifact');
SELECT create_vlabel('supply_chain', 'Workload');
SELECT create_vlabel('supply_chain', 'Cluster');
SELECT create_elabel('supply_chain', 'AFFECTS');
SELECT create_elabel('supply_chain', 'CONTAINS');
SELECT create_elabel('supply_chain', 'RUNS_IN');

DO $$
DECLARE
    label name;
BEGIN
    FOREACH label IN ARRAY ARRAY['Cve', 'Package', 'Artifact', 'Workload', 'Cluster', 'AFFECTS', 'CONTAINS', 'RUNS_IN'] LOOP
        EXECUTE format('COMMENT ON TABLE supply_chain.%I IS %L', label,
            'Graph label table (AGE): a projection of the relational tables, not evidence; '
            '`supply-chain graph rebuild` makes it again.');
    END LOOP;
    FOREACH label IN ARRAY ARRAY['AFFECTS', 'CONTAINS', 'RUNS_IN'] LOOP
        EXECUTE format('CREATE INDEX %I ON supply_chain.%I (start_id)', lower(label) || '_start', label);
        EXECUTE format('CREATE INDEX %I ON supply_chain.%I (end_id)', lower(label) || '_end', label);
    END LOOP;
END
$$;

-- One vertex per key, in the form in which the projection joins the relational tables.
CREATE UNIQUE INDEX cve_key ON supply_chain."Cve" ((properties ->> 'id'::text));
-- NOTE: hash indexes for a package, because an SBOM can hold a version of any length, and one that does
-- not fit a btree row would stop every update. One writer at a time keeps its key unique.
CREATE INDEX package_key ON supply_chain."Package" USING hash ((properties ->> 'name'::text));
CREATE UNIQUE INDEX artifact_key ON supply_chain."Artifact" ((properties ->> 'id'::text));
CREATE UNIQUE INDEX workload_key ON supply_chain."Workload" ((properties ->> 'cluster_id'::text),
    (properties ->> 'namespace'::text), (properties ->> 'kind'::text), (properties ->> 'name'::text));
CREATE UNIQUE INDEX cluster_key ON supply_chain."Cluster" ((properties ->> 'id'::text));
-- The expression that Cypher makes of `p.name`, so that `MATCH (p:Package) WHERE p.name = …` reads it.
CREATE INDEX package_name ON supply_chain."Package"
    USING hash (agtype_access_operator(properties, '"name"'::agtype));
-- An alias finds its vertices: `MATCH (c:Cve {aliases: ['GHSA-…']})`.
CREATE INDEX cve_properties ON supply_chain."Cve" USING gin (properties);

CREATE SCHEMA graph;
COMMENT ON SCHEMA graph IS 'Graph: the changes that wait for the AGE graph, and the state of the graph (Story 6.1).';

-- The outbox: each row names one artifact, one cluster or one workload of a cluster that changed.
CREATE TABLE graph.changes (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    -- NOTE: the wall clock, not `now()`: a long transaction must not look like a change that waits.
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    artifact_id uuid,
    cluster_id uuid,
    namespace text,
    workload_kind text,
    workload_name text,
    CHECK ((artifact_id IS NULL) <> (cluster_id IS NULL)),
    CHECK (num_nulls(namespace, workload_kind, workload_name) = 3
        OR (cluster_id IS NOT NULL AND num_nulls(namespace, workload_kind, workload_name) = 0))
);
COMMENT ON TABLE graph.changes IS 'Changes that wait for the graph projection: operational, not evidence.';

-- One row. Its lock lets one transaction at a time write the graph.
CREATE TABLE graph.state (
    only_row boolean PRIMARY KEY DEFAULT true CHECK (only_row),
    rebuilt_at timestamptz,
    checked_at timestamptz,
    -- Since when the scheduled check fails; NULL after a check that ran.
    check_failed_at timestamptz,
    -- The last number of differences that a check found; only a rebuild sets it to 0.
    differences bigint NOT NULL DEFAULT 0 CHECK (differences >= 0),
    -- When a check first found a difference since the last rebuild.
    differed_at timestamptz,
    CHECK ((differences = 0) = (differed_at IS NULL))
);
COMMENT ON TABLE graph.state IS 'State of the graph projection: operational, not evidence.';
INSERT INTO graph.state DEFAULT VALUES;

-- Records what a statement changed. Arguments: the columns of graph.changes, the columns of the table
-- that fill them, and the columns that the graph shows: an update of another column records nothing.
CREATE FUNCTION graph.record_change() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    source text := 'changed';
BEGIN
    IF TG_OP = 'UPDATE' THEN
        source := format('((SELECT %1$s, %2$s FROM before EXCEPT SELECT %1$s, %2$s FROM changed) UNION ALL '
            '(SELECT %1$s, %2$s FROM changed EXCEPT SELECT %1$s, %2$s FROM before)) AS differing',
            TG_ARGV[1], TG_ARGV[2]);
    END IF;
    EXECUTE format('INSERT INTO graph.changes (%s) SELECT DISTINCT %s FROM %s', TG_ARGV[0], TG_ARGV[1], source);
    RETURN NULL;
END
$$;

DO $$
DECLARE
    watched record;
    event text;
BEGIN
    FOR watched IN SELECT * FROM (VALUES
        ('inventory.artifacts', 'artifact_id', 'id',
            'digest, repository, artifact_type, removed_at, connection_id'),
        ('inventory.sbom_packages', 'artifact_id', 'artifact_id', 'name, version, package_type'),
        ('scan.findings', 'artifact_id', 'artifact_id',
            'vulnerability_id, aliases, package_name, package_version, package_type'),
        ('agentgw.containers', 'cluster_id, namespace, workload_kind, workload_name',
            'cluster_id, namespace, workload_kind, workload_name', 'id, digest, ended_at'),
        ('agentgw.clusters', 'cluster_id', 'id', 'name, revoked_at')
    ) AS w (source, target, key, shown) LOOP
        FOREACH event IN ARRAY ARRAY['INSERT', 'UPDATE', 'DELETE'] LOOP
            EXECUTE format('CREATE TRIGGER %I AFTER %s ON %s REFERENCING %s FOR EACH STATEMENT '
                'EXECUTE FUNCTION graph.record_change(%L, %L, %L)',
                'graph_' || lower(event), event, watched.source,
                CASE event WHEN 'INSERT' THEN 'NEW TABLE AS changed' WHEN 'DELETE' THEN 'OLD TABLE AS changed'
                    ELSE 'OLD TABLE AS before NEW TABLE AS changed' END,
                watched.target, watched.key, watched.shown);
        END LOOP;
    END LOOP;
END
$$;

-- Everything from before this migration; a change of a cluster covers its workloads.
INSERT INTO graph.changes (artifact_id) SELECT id FROM inventory.artifacts;
INSERT INTO graph.changes (cluster_id) SELECT id FROM agentgw.clusters;
