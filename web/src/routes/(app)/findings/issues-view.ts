// The Findings surface as rendered for its tests: a posture with software that waits, 210 findings in their groups, and the page with a list in its cache.
import { QueryClient } from '@tanstack/svelte-query';
import { render } from 'svelte/server';
import { issuesKey, parseFilters } from '$lib/issues/filters';
import { needsAttentionKey, type FindingGroup, type FindingList } from '$lib/issues/issues';
import { postureKey, type Posture } from '$lib/posture/posture';
import { admin, answer, asPage, counts, NO_ISSUES, page, section } from '../home-fixtures';
import Harness from '../query-harness.svelte';
import Issues from './+page.svelte';

export const checked = answer(
	{ in_scope: 8, sbomd: 6, scanned: 6, waiting: 2 },
	{
		gaps: [
			{
				kind: 'waiting',
				count: 2,
				source: { connection_id: 'c1', url: 'https://ghcr.io', count: 2 }
			}
		]
	}
);

export function issue(id: string, more: Partial<FindingGroup> = {}): FindingGroup {
	return {
		id,
		vulnerability_id: `CVE-2026-${id}`,
		package: { name: `pkg-${id}`, version: '1.0.0', type: 'npm' },
		group: more.kev ? 'exploited' : (more.severity ?? 'high'),
		severity: 'high',
		kev: false,
		places: 1,
		first_place: { name: 'payments-api', version: '3.4.1' },
		triage_status: 'untriaged',
		mixed: 0,
		own_decisions: 0,
		needs_attention: false,
		fix: { state: 'fixed', versions: ['1.0.1'] },
		sources: ['grype_db'],
		...more
	};
}

export const FLEET = counts({
	groups: {
		exploited: 1,
		licence: 0,
		critical: 0,
		high: 40,
		medium: 0,
		low: 169,
		negligible: 0,
		unrated: 0
	},
	statuses: { untriaged: 210, not_affected: 0, mitigated: 0, accepted: 0, fix_planned: 0 },
	open: 210,
	needs_attention: 3
});
export const ROWS = [
	issue('a', { severity: 'medium', kev: true, places: 14, sources: ['osv'] }),
	issue('h0', { sources: ['grype_db', 'osv'] }),
	...Array.from({ length: 23 }, (_, at) => issue(`h${at + 1}`))
];
export const LIST: FindingList = { items: ROWS, page: { ...page(210, FLEET), next_cursor: 'c2' } };
export const NONE: FindingList = { items: [], page: { ...NO_ISSUES.page, counts: FLEET } };

/** Findings at `?query`, with `list` as the answer of its filters; `more` adds to the cache. */
export function view(
	query = '',
	list: FindingList | undefined = LIST,
	posture: Posture = checked,
	more: (client: QueryClient) => void = () => {},
	user = admin
): string {
	const params = new URLSearchParams(query);
	const filters = parseFilters(params);
	const client = new QueryClient();
	client.setQueryData(postureKey, posture);
	client.setQueryData(needsAttentionKey, { ...LIST, items: [] });
	if (list) client.setQueryData(issuesKey(filters), list);
	more(client);
	const data = { user, filters, issue: params.get('issue') };
	return render(Harness, { props: { client, page: asPage(Issues), data } }).body;
}
export const rows = (html: string) =>
	[...html.matchAll(/<a [^>]*data-issue-row[^>]*>[\s\S]*?<\/a>/g)].map((match) => match[0]);
export const part = (html: string, marker: string, end: string) => {
	const found = section(html, marker);
	return found.slice(0, found.indexOf(end));
};
