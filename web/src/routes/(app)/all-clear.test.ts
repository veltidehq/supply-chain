// Story 2.10 (UX-DR22, UX-DR45): Home without a finding to show: All clear with its scope, nothing checked yet, and a findings call that fails first or later.
import { QueryClient } from '@tanstack/svelte-query';
import type { Component } from 'svelte';
import { render } from 'svelte/server';
import { expect, test, vi } from 'vitest';
import { text } from '$lib/design/rendered';
import { ApiError } from '$lib/envelope';
import { needsAttentionKey, type FindingList } from '$lib/issues/issues';
import { postureKey } from '$lib/posture/posture';
import { limeFills } from '$lib/theme/lime';
import {
	admin,
	answer,
	asPage,
	checked,
	counts,
	LIST,
	NO_ISSUES,
	page,
	rows,
	section,
	summary,
	view
} from './home-fixtures';
import Harness from './query-harness.svelte';
import AppLayout from './+layout.svelte';
import Home from './+page.svelte';

// The shell layout reads the route for the sidebar.
vi.mock('$app/state', () => ({ page: { url: new URL('http://localhost/') } }));

const error = new ApiError(500, 'Supply Chain cannot reach its database.', 'GET /x');

test('All clear: nothing needs you, scoped to what is checked; stats, severity line and a grey See open findings', () => {
	const clean: FindingList = {
		items: [],
		page: page(
			0,
			counts({
				groups: {
					exploited: 0,
					licence: 0,
					critical: 0,
					high: 2,
					medium: 0,
					low: 1,
					negligible: 0,
					unrated: 0
				},
				statuses: { untriaged: 3, not_affected: 0, mitigated: 0, accepted: 0, fix_planned: 0 },
				open: 3
			})
		)
	};
	const body = view(checked, admin, Home, clean);
	expect(summary(body)).toEqual(['Nothing needs you today.']);
	expect(body).not.toContain('data-needs-attention');
	const clear = section(body, 'data-all-clear');
	expect(text(clear)).toContain(
		'Nothing needs you today. That covers the 6 pieces of software we’ve checked; 2 are still waiting their turn.'
	);
	expect(text(clear)).toContain(
		'Need attention 0 Open 3 Checked 75% High 2 · Low 1 See open findings'
	);
	expect(clear).toMatch(
		/<a href="\/findings\?review=all" class="[^"]*bg-chip[^"]*">\s*See open findings/
	);
	expect(limeFills(body)).toBe(0);
	const all = answer({ in_scope: 6, sbomd: 6, scanned: 6 });
	expect(text(section(view(all, admin, Home, clean), 'data-all-clear'))).toContain(
		'That covers the 6 pieces of software we’ve checked. Need attention 0'
	);
});

test('before anything is checked, the Story 2.9 line stands and no finding count is claimed', () => {
	const body = view(answer({ in_scope: 4, waiting: 4 }), admin, Home, LIST);
	expect(summary(body)).toEqual(['0 of 4 pieces of software checked.']);
	expect(body).not.toMatch(/data-needs-attention|data-open-issues|data-all-clear|data-open-trend/);
});

test('a failed findings call shows the inline error with Try again and claims no finding', () => {
	const client = new QueryClient();
	client.setQueryData(postureKey, checked);
	client.setQueryDefaults(needsAttentionKey, { retryOnMount: false });
	client.getQueryCache().build(client, { queryKey: needsAttentionKey }).setState({
		status: 'error',
		error,
		fetchStatus: 'idle'
	});
	const body = render(Harness, {
		props: { client, page: asPage(Home), data: { user: admin, issue: null } }
	}).body;
	expect(body).toContain('role="alert"');
	expect(text(body)).toContain('Supply Chain cannot reach its database. Try again');
	expect(summary(body)).toEqual(['6 of 8 pieces of software checked.']);
	expect(body).not.toMatch(/data-needs-attention|data-open-issues|data-all-clear|data-open-trend/);
});

test('a failed refetch keeps the last answer: the rows, All clear and the badge stay', () => {
	const failedRefetch = (findings: FindingList) => {
		const client = new QueryClient();
		client.setQueryData(postureKey, checked);
		client.setQueryData(needsAttentionKey, findings);
		client
			.getQueryCache()
			.find({ queryKey: needsAttentionKey })
			?.setState({ status: 'error', error });
		const layout = AppLayout as unknown as Component<{ data: unknown; children: () => unknown }>;
		return render(Harness, {
			props: {
				client,
				page: asPage(Home),
				data: { user: admin, issue: null },
				layout,
				layoutData: { user: admin }
			}
		}).body;
	};
	const listed = failedRefetch(LIST);
	expect(rows(section(listed, 'data-needs-attention'))).toHaveLength(10);
	expect(listed).toContain('aria-label="Findings, 12 need attention"');
	expect(listed).toContain('data-badge');
	expect(listed).not.toContain('role="alert"');
	const clear = failedRefetch(NO_ISSUES);
	expect(summary(clear)).toEqual(['Nothing needs you today.']);
	expect(clear).toContain('data-all-clear');
	expect(text(section(clear, 'data-across-all'))).toContain('Open findings 0');
});
