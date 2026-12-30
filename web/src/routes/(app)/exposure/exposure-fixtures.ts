// Shared fixtures of the Exposure tests (exposure.test.ts, surfaces.test.ts, the lib tests): an answer about a vulnerability, a package or a fingerprint, and its rows.
import type { Answer } from '$lib/exposure/ask';
import type { FindingAt, SoftwareRow } from '$lib/exposure/answer';
import { placeKey } from '$lib/exposure/map';
import type { Neighbours, RunningCopy } from '$lib/exposure/neighbours';
import type { FindingGroup } from '$lib/issues/issues';

export const ID = '01930000-0000-7000-8000-0000000000e1';
export const DIGEST = `sha256:${'9f2c41ab'.repeat(8)}`;
export const CREATED = '2026-12-28T12:00:00Z';
export const CVE = 'CVE-2021-44228';
export const software = (n: number) => `01930000-0000-7000-8000-${String(n).padStart(12, '0')}`;

/** What the order of the server gives a finding: critical, and its group from the KEV and the severity. */
const placed = ({
	severity = 'critical',
	kev = false
}: Partial<Pick<FindingAt, 'severity' | 'kev'>>) => ({
	group: kev ? ('exploited' as const) : severity,
	severity,
	kev
});

export const at = (id: string, more: Partial<FindingAt> = {}): FindingAt => ({
	id,
	vulnerability_id: CVE,
	position: 1,
	status: 'untriaged',
	...placed(more),
	...more
});

/** Software `n` with log4j-core 2.17.0; deployed in one place with `copies`, or not. */
export function row(
	n: number,
	name: string,
	{
		copies = 0,
		findings = [at('f1')],
		...more
	}: Partial<SoftwareRow> & {
		copies?: number;
		findings?: FindingAt[];
	} = {}
): SoftwareRow {
	return {
		software: {
			id: software(n),
			name,
			version: '3.4.1',
			type: 'image',
			source: { kind: 'registry', connection_id: software(99), host: 'ghcr.io' },
			state: 'checked',
			deployment: copies
				? { copies, clusters: 1, cluster: 'prod-eu-west' }
				: { copies: 0, clusters: 0, last_deployed_at: '2026-12-16T12:00:00Z' }
		},
		digest: DIGEST,
		places: copies
			? [
					{
						cluster_id: software(77),
						cluster: 'prod-eu-west',
						namespace: 'payments',
						workload_kind: 'workload',
						workload_name: name,
						copies
					}
				]
			: [],
		packages: [
			{ package: { name: 'log4j-core', version: '2.17.0', type: 'java-archive' }, findings }
		],
		...more
	};
}

export const finding = (id: string, more: Partial<FindingGroup> = {}): FindingGroup => ({
	id,
	vulnerability_id: CVE,
	package: { name: 'log4j-core', version: '2.17.0', type: 'java-archive' },
	...placed({ kev: true, ...more }),
	places: 3,
	first_place: { name: 'payments-api', version: '3.4.1' },
	triage_status: 'untriaged',
	mixed: 0,
	own_decisions: 0,
	needs_attention: true,
	fix: { state: 'fixed', versions: ['2.17.2'] },
	sources: ['grype_db'],
	details: {
		aliases: [CVE],
		cvss: [
			{
				record: CVE,
				version: '3.1',
				vector: 'CVSS:3.1/AV:N',
				base_score: 9.8,
				retrieved_at: CREATED
			}
		]
	},
	...more
});

/** The copies of the first software of an answer, "payments-api-1" and on. */
export const copiesIn = ({ software: { items } }: Answer): RunningCopy[] =>
	(items[0]?.places ?? []).flatMap(({ copies, ...place }) =>
		Array.from({ length: copies }, (_, n) => ({
			...place,
			pod: `${place.workload_name}-${n + 1}`,
			container: 'app'
		}))
	);

/** The packages without a finding: "clean-1" and on, as many as its SBOM has beside those of the answer. */
export const cleanIn = ({ software: { items }, packages }: Answer): Neighbours['packages'] =>
	Array.from(
		{ length: Math.max(0, (items[0]?.software.package_count ?? 0) - packages.length) },
		(_, n) => ({ name: `clean-${n + 1}`, version: '1.0', type: 'npm' })
	);

/** A page of the neighbours of `answer`, with 25 from `from`. */
export function neighboursIn(answer: Answer, tier: 'packages' | 'copies', from = 0): Neighbours {
	const [packages, copies] = [cleanIn(answer), copiesIn(answer)];
	const { length: total } = tier === 'packages' ? packages : copies;
	const page = <T>(all: T[], of: string) => (of === tier ? all.slice(from, from + 25) : []);
	return {
		packages: page(packages, 'packages'),
		copies: page(copies, 'copies'),
		page: { total, ...(from + 25 < total ? { next_cursor: `${from + 25}` } : {}) },
		provenance: answer.provenance
	};
}

const NO_GROUPS = {
	exploited: 0,
	licence: 0,
	critical: 0,
	high: 0,
	medium: 0,
	low: 0,
	negligible: 0,
	unrated: 0
};

type More = {
	kind?: Answer['query']['kind'];
	rows?: SoftwareRow[];
	findings?: FindingGroup[];
	counts?: Partial<Answer['counts']>;
	/** The checked software of the 3,847 in scope. */
	checked?: number;
	caveats?: string[];
	answer?: Partial<Answer>;
};

/** A completed answer about `text` with `rows` and `findings`, whose counts follow from them unless given. */
export function answerTo(
	text: string,
	{
		kind = 'vulnerability',
		rows = [row(1, 'payments-api', { copies: 4 }), row(2, 'billing')],
		findings = [finding('f1')],
		counts = {},
		checked = 3_176,
		caveats = ['the graph is behind.'],
		answer = {}
	}: More = {}
): Answer {
	const deployed = rows.filter(({ places }) => places.length > 0).length;
	const groups = { ...NO_GROUPS };
	for (const { group } of findings) groups[group] += 1;
	return {
		id: ID,
		query: { text, kind, ids: kind === 'vulnerability' ? [CVE] : [] },
		status: 'completed',
		progress: { done: checked, total: checked },
		created_at: CREATED,
		completed_at: '2026-12-28T12:00:01Z',
		checked_at: '2026-12-28T11:21:30Z',
		counts: {
			software: rows.length,
			deployed,
			not_deployed: rows.length - deployed,
			places: new Set(rows.flatMap(({ places }) => places.map(placeKey))).size,
			copies: 4,
			packages: 1,
			vulnerabilities: new Set(findings.map((one) => one.vulnerability_id)).size,
			findings: findings.length,
			groups,
			...counts
		},
		...(kind === 'vulnerability'
			? { vulnerability: { id: CVE, aliases: [CVE], kev: true, details: { aliases: [CVE] } } }
			: {}),
		packages: [
			{
				package: { name: 'log4j-core', version: '2.17.0', type: 'java-archive' },
				software: rows.length,
				findings: findings.length
			}
		],
		findings: {
			items: findings.map((issue) => ({ issue, vendor_claims: [] })),
			page: { total: findings.length }
		},
		software: { items: rows, page: { total: counts.software ?? rows.length } },
		unmatched_places: [],
		provenance: {
			sources: [
				{ name: 'syft', version: '1.57.2', count: checked },
				{ name: 'grype_db', version: 'v6.1.9_2026-12-04T06:20:24Z', count: 1, current: false },
				{ name: 'grype_db', version: 'v6.1.11_2026-12-27T06:20:24Z', count: 9, current: true }
			],
			coverage: {
				in_scope: 3_847,
				sbomd: checked,
				scanned: checked,
				failed: 0,
				unsupported: 0,
				no_database: 0,
				waiting: 3_847 - checked
			},
			freshness: [],
			caveats
		},
		...answer
	};
}
