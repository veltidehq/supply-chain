-- The running inventory of `perf:blast-radius` (Story 6.7), in the tables that an agent report fills, so the triggers
-- fill the graph. psql variables: clusters, copies, tags. A second run changes nothing.
\set ON_ERROR_STOP on
BEGIN;
INSERT INTO agentgw.clusters (id, name, state, generation, created_by)
SELECT gen_random_uuid(), 'perf-' || lpad(n::text, 2, '0'), 'enrolled', 1, 'perf:blast-radius'
FROM generate_series(1, :clusters) AS n
ON CONFLICT (name) DO NOTHING;

INSERT INTO agentgw.heartbeats (cluster_id, last_heartbeat_at, transport)
SELECT id, now(), 'grpc' FROM agentgw.clusters WHERE created_by = 'perf:blast-radius'
ON CONFLICT (cluster_id) DO UPDATE SET last_heartbeat_at = EXCLUDED.last_heartbeat_at;

-- Cluster n runs tag n of each fleet repository (from the first tag again when the fleet has fewer tags).
INSERT INTO agentgw.containers (cluster_id, pod_uid, namespace, workload_kind, workload_name, pod, container, image,
    digest, unresolved)
SELECT c.id, app || '-' || copy, 'fleet', 'Deployment', app, app || '-' || copy, 'app',
    'fleet-registry:5000/' || a.repository || ':' || tag, a.digest, false
FROM (SELECT id, ((substr(name, 6)::int - 1) % :tags + 1)::text AS tag FROM agentgw.clusters
    WHERE created_by = 'perf:blast-radius') AS c
JOIN inventory.artifacts a ON a.tags @> ARRAY[c.tag] AND a.repository LIKE 'fleet/app-%'
    AND a.artifact_type = 'image' AND a.removed_at IS NULL AND a.connection_id IS NOT NULL
CROSS JOIN LATERAL (SELECT substr(a.repository, 7) AS app) AS named
CROSS JOIN generate_series(1, :copies) AS copy
ON CONFLICT DO NOTHING;

-- 50 containers of each cluster match nothing in the inventory.
INSERT INTO agentgw.containers (cluster_id, pod_uid, namespace, workload_kind, workload_name, pod, container, image,
    digest, unresolved)
SELECT id, 'other-' || n, 'other', 'Deployment', 'other-' || n, 'other-' || n, 'app', 'other.example/app-' || n || ':1',
    'sha256:' || encode(sha256(convert_to(name || ' other ' || n, 'UTF8')), 'hex'), false
FROM agentgw.clusters CROSS JOIN generate_series(1, 50) AS n
WHERE created_by = 'perf:blast-radius'
ON CONFLICT DO NOTHING;
COMMIT;
