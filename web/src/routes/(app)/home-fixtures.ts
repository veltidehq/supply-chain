// Shared fixtures of the Home tests (home.test.ts, needs-attention.test.ts, all-clear.test.ts): posture and findings answers, and a server render.
import { QueryClient } from '@tanstack/svelte-query';
import type { Component } from 'svelte';
import { render } from 'svelte/server';
import type { User } from '$lib/auth/session';
import { text } from '$lib/design/rendered';
import {
	needsAttentionKey,
	type FindingCounts,
	type FindingGroup,
	type FindingList
} from '$lib/issues/issues';
import { placesKey, type PlaceReview } from '$lib/issues/places';
import { postureKey, type Posture } from '$lib/posture/posture';
import Harness from './query-harness.svelte';
import Home from './+page.svelte';

export const admin: User = { username: 'ada', role: 'admin' };
export const auditor: User = { username: 'ada', role: 'auditor' };
export const AS_OF = '2026-12-07T12:00:00Z';

type Coverage = Posture['provenance']['coverage'];

/** One connection's answer with `coverage` over zero counts, and `more` on top. */
export function answer(coverage: Partial<Coverage> = {}, more: Partial<Posture> = {}): Posture {
	const counts = {
		in_scope: 0,
		sbomd: 0,
		scanned: 0,
		failed: 0,
		unsupported: 0,
		no_database: 0,
		waiting: 0
	};
	return {
		as_of: AS_OF,
		connections: 1,
		last_checked_at: '2026-12-07T11:55:00Z',
		checking: { active: (coverage.waiting ?? 0) > 0 },
		gaps: [],
		issues_trend: [],
		provenance: {
			sources: [
				{ name: 'syft', version: '1.57.2', count: coverage.scanned ?? 0 },
				{ name: 'grype', version: '0.122.1', count: coverage.scanned ?? 0 }
			],
			coverage: { ...counts, ...coverage },
			freshness: [
				{ feed: 'vulnerability_db', as_of: '2026-12-07T11:19:00Z', stale: false },
				{ feed: 'sbom_index', as_of: '2026-12-07T11:22:00Z', stale: false }
			],
			caveats: []
		},
		...more
	};
}

/** The posture of an instance with no connection yet. */
export const NOTHING_CONNECTED: Posture = {
	as_of: '2026-12-07T12:00:00Z',
	connections: 0,
	checking: { active: false },
	gaps: [],
	issues_trend: [],
	provenance: {
		sources: [],
		coverage: {
			in_scope: 0,
			sbomd: 0,
			scanned: 0,
			failed: 0,
			unsupported: 0,
			no_database: 0,
			waiting: 0
		},
		freshness: [],
		caveats: []
	}
};

export const asPage = (component: unknown) => component as Component<{ data: unknown }>;

/** Zero counts with `more` on top. */
export function counts(more: Partial<FindingCounts> = {}): FindingCounts {
	return {
		groups: {
			exploited: 0,
			licence: 0,
			critical: 0,
			high: 0,
			medium: 0,
			low: 0,
			negligible: 0,
			unrated: 0
		},
		statuses: { untriaged: 0, not_affected: 0, mitigated: 0, accepted: 0, fix_planned: 0 },
		open: 0,
		reviewed: 0,
		decided: 0,
		needs_attention: 0,
		...more
	};
}

/** The counts beside the filters when no filter narrows them: those of `fleet`. */
export const matching = (fleet: FindingCounts): FindingList['page']['matching'] => ({
	groups: fleet.groups,
	kinds: {
		all: fleet.open,
		vulnerability: fleet.open - fleet.groups.licence,
		licence: fleet.groups.licence
	},
	statuses: fleet.statuses,
	decided: fleet.decided
});

/** One page answer of the findings call. */
export const page = (total: number, fleet: FindingCounts): FindingList['page'] => ({
	total,
	counts: fleet,
	matching: matching(fleet)
});

/** No issue found: the findings answer once everything checked is clean. */
export const NO_ISSUES: FindingList = { items: [], page: page(0, counts()) };

/** The three places of a finding: one deployed, one that ran and one that never did. */
export const PLACES: PlaceReview[] = [
	['billing', '2.0.0', { copies: 0, clusters: 0 }],
	['legacy-ftp', '1.0.0', { copies: 0, clusters: 0, last_deployed_at: '2026-11-25T12:00:00Z' }],
	['payments-api', '3.4.1', { copies: 4, clusters: 1, cluster: 'prod-eu-west' }]
].map(([name, version, deployment], at) => ({
	artifact_id: `01930000-0000-7000-8000-00000000000${at}`,
	name: name as string,
	version: version as string,
	digest: `sha256:${String(at).repeat(64)}`,
	triage_status: 'untriaged',
	deployment: deployment as PlaceReview['deployment']
}));

/** Server-renders `page` for `user` with `posture` and `findings` in the cache (none or null: a cold load). */
export function view(
	posture: Posture | undefined,
	user: User = admin,
	page: unknown = Home,
	findings: FindingList | null = NO_ISSUES,
	issue: string | null = null,
	places: PlaceReview[] = PLACES
): string {
	const client = new QueryClient();
	if (posture) client.setQueryData(postureKey, posture);
	if (posture && findings) client.setQueryData(needsAttentionKey, findings);
	for (const row of findings?.items ?? [])
		client.setQueryData(placesKey(row), places, { updatedAt: Date.parse(AS_OF) });
	return render(Harness, { props: { client, page: asPage(page), data: { user, issue } } }).body;
}

export const summary = (html: string) =>
	[...html.matchAll(/<p\b[^>]*data-summary[^>]*>([\s\S]*?)<\/p>/g)].map((match) => text(match[1]));
export const section = (html: string, marker: string) => {
	const start = html.indexOf(marker);
	return start < 0 ? '' : html.slice(html.lastIndexOf('<', start));
};

/** 6 of 8 pieces of software checked. */
export const checked = answer({ in_scope: 8, sbomd: 6, scanned: 6, waiting: 2 });
/** `checked` with every enrichment source loaded. */
export const enriched: Posture = {
	...checked,
	provenance: {
		...checked.provenance,
		freshness: [
			...checked.provenance.freshness,
			{ feed: 'kev', as_of: '2026-12-07T11:00:00Z', stale: false },
			{ feed: 'epss', as_of: '2026-12-07T11:00:00Z', stale: false },
			{ feed: 'cve_list', as_of: '2026-12-07T11:00:00Z', stale: false },
			{ feed: 'osv', as_of: '2026-12-07T11:00:00Z', stale: false }
		]
	}
};

/** A critical finding that needs attention, with `more` on top. */
export function issue(id: string, more: Partial<FindingGroup> = {}): FindingGroup {
	return {
		id,
		vulnerability_id: `CVE-2021-${id}`,
		package: { name: `pkg-${id}`, version: '2.17.0', type: 'java-archive' },
		group: more.kev ? 'exploited' : (more.severity ?? 'critical'),
		severity: 'critical',
		kev: false,
		places: 3,
		first_place: { name: 'payments-api', version: '3.4.1' },
		triage_status: 'untriaged',
		mixed: 0,
		own_decisions: 0,
		needs_attention: true,
		fix: { state: 'fixed', versions: ['2.17.1'] },
		sources: ['grype_db'],
		...more
	};
}

export const COUNTS = counts({
	groups: {
		exploited: 0,
		licence: 0,
		critical: 12,
		high: 3,
		medium: 0,
		low: 5,
		negligible: 0,
		unrated: 1
	},
	statuses: { untriaged: 21, not_affected: 0, mitigated: 0, accepted: 0, fix_planned: 0 },
	open: 21,
	needs_attention: 12
});
const log4j = issue('a', {
	package: { name: 'log4j-core', version: '2.17.0', type: 'java-archive' },
	vulnerability_id: 'CVE-2021-44228'
});
const ROWS = [log4j, ...'bcdefghij'.split('').map((id) => issue(id, { places: 1 }))];
/** The 10 rows of Home, log4j-core first, of 12 findings that need attention. */
export const LIST: FindingList = { items: ROWS, page: page(12, COUNTS) };

/** One `<section>` of the page, from its marker to its end. */
export const part = (html: string, marker: string) => {
	const found = section(html, marker);
	return found.slice(0, found.indexOf('</section>'));
};
export const rows = (html: string) =>
	[...html.matchAll(/<a [^>]*data-issue-row[^>]*>([\s\S]*?)<\/a>/g)].map((match) => match[0]);
