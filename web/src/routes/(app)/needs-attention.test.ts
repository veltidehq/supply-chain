// Story 2.10 (FR12, UX-DR9, UX-DR22, UX-DR38, UX-DR45): Home's Needs attention rows, the Open findings summary, the selected
// issue's Overview and the Open findings trend.
import { QueryClient } from '@tanstack/svelte-query';
import { render } from 'svelte/server';
import { describe, expect, test } from 'vitest';
import { controls, text } from '$lib/design/rendered';
import { ApiError } from '$lib/envelope';
import { findingKey, needsAttentionKey, type FindingDetail } from '$lib/issues/issues';
import { postureKey } from '$lib/posture/posture';
import { limeFills } from '$lib/theme/lime';
import {
	admin,
	asPage,
	auditor,
	checked,
	COUNTS,
	enriched,
	issue,
	LIST as ROWS,
	part,
	PLACES,
	rows,
	section,
	summary,
	view
} from './home-fixtures';
import Harness from './query-harness.svelte';
import Home from './+page.svelte';

const log4j = {
	...ROWS.items[0],
	sentence: {
		text: 'Apache Log4j2 JNDI features do not protect against attacker-controlled LDAP endpoints.',
		source: 'grype_db' as const,
		retrieved_at: '2026-12-06T08:00:00Z'
	}
};
const LIST = { ...ROWS, items: [log4j, ...ROWS.items.slice(1)] };

describe('with findings that need attention', () => {
	test('the summary line counts what needs attention and what is not reviewed yet', () => {
		expect(summary(view(checked, admin, Home, LIST))).toEqual([
			'12 need attention today. 21 not reviewed yet.'
		]);
	});

	test('the first 10 rows: name and version, severity and where, places on the right; then "2 more"', () => {
		const list = section(view(checked, admin, Home, LIST), 'data-needs-attention');
		expect(text(list.split('<a ')[0])).toBe('Needs attention 12');
		const found = rows(list);
		expect(found).toHaveLength(10);
		expect(text(found[0])).toBe('log4j-core 2.17.0 Critical · payments-api 3.4.1 3 places');
		expect(text(found[1])).toBe('pkg-b 2.17.0 Critical · payments-api 3.4.1 1 place');
		expect(found[0]).toMatch(/^<a href="\/\?issue=a"/);
		// Until Epic 4 loads the exploited list, no row says Actively exploited.
		expect(text(list)).not.toContain('Actively exploited');
		expect(list).toMatch(
			/<a href="\/findings\?review=needs-attention"[^>]*data-more[^>]*>\s*2 more need attention/
		);
	});

	test('an exploited finding says "Actively exploited" in its row; a licence finding reads "Licences" with no severity marker', () => {
		const licence = issue('l', {
			group: 'licence',
			severity: undefined,
			vulnerability_id: 'GPL-3.0-only',
			package: { name: 'readline', version: '8.2', type: 'deb' },
			places: 2
		});
		const items = [issue('k', { kev: true, severity: 'medium' }), licence, issue('q')];
		const found = rows(
			section(view(checked, admin, Home, { ...LIST, items }, 'q'), 'data-needs-attention')
		);
		expect(found.map(text)).toEqual([
			'pkg-k 2.17.0 Medium · Actively exploited · payments-api 3.4.1 3 places',
			'readline 8.2 Licences · payments-api 3.4.1 2 places',
			'pkg-q 2.17.0 Critical · payments-api 3.4.1 3 places'
		]);
		expect(found[0]).toMatch(
			/<span class="[^"]*\bshrink-0\b[^"]*\btext-clay\b[^"]*" data-exploited="">[\s\S]*?lucide-activity[\s\S]*?Actively exploited<\/span>/
		);
		expect(found[1]).not.toMatch(/data-severity|Actively exploited/);
		expect(found[2]).toContain('data-severity="critical"');
		expect(found[2]).not.toMatch(/Actively exploited|lucide-activity/);
		// Selected, the marker turns sage-hi on the forest row, never clay.
		const [chosen] = rows(
			section(view(checked, admin, Home, { ...LIST, items }, 'k'), 'data-needs-attention')
		);
		const marker = chosen.match(/<span class="([^"]*)" data-exploited="">/)?.[1] ?? '';
		expect(marker).toMatch(/\btext-sage-hi\b/);
		expect(marker).not.toMatch(/\btext-clay\b/);
	});

	test('the first row is selected without ?issue= and with an unknown one; ?issue= selects its row', () => {
		const selectedRow = (issue: string | null) =>
			rows(view(checked, admin, Home, LIST, issue)).findIndex((row) =>
				row.includes('aria-current="true"')
			);
		expect(selectedRow(null)).toBe(0);
		expect(selectedRow('unknown')).toBe(0);
		expect(selectedRow('c')).toBe(2);
		const body = view(checked, admin, Home, LIST, 'c');
		expect(body.match(/aria-current="true"/g)).toHaveLength(1);
		expect(text(section(body, 'data-issue-overview'))).toContain('pkg-c 2.17.0');
	});

	test('?issue= opens the stacked detail with Back; without it the list stands alone', () => {
		expect(controls(view(checked, admin, Home, LIST, 'c'))).toContain('button:Back');
		expect(controls(view(checked, admin, Home, LIST))).not.toContain('button:Back');
	});

	test('below 1024px with no finding open, the detail column stacks under the list (DW-110)', () => {
		const detailTag = (body: string) => body.match(/<div [^>]*data-detail[^>]*>/)?.[0] ?? '';
		expect(detailTag(view(checked, admin, Home, LIST))).toMatch(/^<div /);
		expect(detailTag(view(checked, admin, Home, LIST))).not.toMatch(/\bmax-lg:hidden\b/);
	});

	test('Open findings: summary rows in order, hidden at 0 where allowed, then the review line, See all and Review all N', () => {
		const open = part(view(checked, admin, Home, LIST), 'data-open-issues');
		const groups = [...open.matchAll(/data-group="(\w+)"/g)].map((match) => match[1]);
		expect(groups).toEqual(['critical', 'high', 'medium', 'low', 'unrated']);
		expect(text(open)).toBe(
			'Open findings 21 Critical 12 High 3 Medium 0 Low 5 Not rated yet 1 21 not reviewed yet · 0 reviewed · See all Review all 12'
		);
		// Each row opens its group, over every status as its count is; See all opens every issue (Story 5.2).
		const links = [...open.matchAll(/<a href="([^"]*)"/g)].map((match) => match[1]);
		expect(links).toEqual([
			'/findings?review=all&amp;group=critical',
			'/findings?review=all&amp;group=high',
			'/findings?review=all&amp;group=medium',
			'/findings?review=all&amp;group=low',
			'/findings?review=all&amp;group=unrated',
			'/findings?review=all',
			'/findings?review=needs-attention'
		]);
		const exploited = view(checked, admin, Home, {
			...LIST,
			page: {
				...LIST.page,
				counts: { ...COUNTS, groups: { ...COUNTS.groups, exploited: 2, critical: 10 } }
			}
		});
		const [first, second] = part(exploited, 'data-open-issues').split('<li ').slice(1);
		expect([text(`<li ${first}`), text(`<li ${second}`)]).toEqual([
			'Actively exploited 2',
			'Critical 10'
		]);
		expect(first).toContain('href="/findings?review=all&amp;group=exploited"');
		expect(first).toMatch(/text-clay[^>]*>[\s\S]*lucide-activity/);
	});

	test('before a cluster agent reports, the Exposure cell calls nothing deployed or not', () => {
		const places = PLACES.map((place) => ({ ...place, deployment: undefined }));
		const cell = section(view(checked, admin, Home, LIST, null, places), 'data-exposure-cell');
		expect(text(cell)).toMatch(
			/^Exposure 3 pieces of software have it\. billing 2\.0\.0 legacy-ftp 1\.0\.0 payments-api 3\.4\.1 See all 3/
		);
		const many = Array.from({ length: 6 }, (_, at) => ({ ...PLACES[2], artifact_id: `p${at}` }));
		const cut = section(view(checked, admin, Home, LIST, null, many), 'data-exposure-cell');
		expect(text(cut)).toContain('2 more places');
	});

	test('the Overview: its tab and Exposure, the title, the sentence and its source, severity and the facts', () => {
		const overview = part(view(enriched, admin, Home, LIST), 'data-issue-overview');
		const tabs = [...overview.matchAll(/role="tab"[^>]*>([\s\S]*?)<\/button>/g)];
		expect(tabs.map((tab) => text(tab[1]))).toEqual(['Overview', 'Exposure 3']);
		expect(overview).toMatch(/role="tab"[^>]*aria-selected="true"/);
		expect(text(overview)).toBe(
			'Overview Exposure 3 log4j-core 2.17.0 ' +
				'Apache Log4j2 JNDI features do not protect against attacker-controlled LDAP endpoints. ' +
				'Vulnerability data · Grype DB · retrieved 6 Dec Critical ' +
				'Vulnerability CVE-2021-44228 Found in 3 pieces of software The fix Fixed in 2.17.1 ' +
				'Review status Not reviewed yet Review See exposure ' +
				'Exposure 3 pieces of software have it: 1 deployed, 2 not deployed. ' +
				'All 3 Deployed 1 Not deployed 2 ' +
				'payments-api 3.4.1 prod-eu-west · 4 copies billing 2.0.0 Never deployed ' +
				'legacy-ftp 1.0.0 Last deployed 12 days ago See all 3 on the map ' +
				'Technical details Vulnerability CVE-2021-44228 Found by Vulnerability data · Grype DB ' +
				'KEV not listed CVSS not recorded yet ' +
				'CVE record no CVE record OSV no OSV advisory EPSS no score'
		);
		expect(overview).not.toMatch(/data-kev-tag|Actively exploited/);
		expect(overview).toMatch(/<dd class="font-mono[^"]*">CVE-2021-44228<\/dd>/);
		expect(overview).not.toMatch(/How to fix|Details/);
		// Story 6.3: See exposure and the cell open the same question.
		expect(overview.match(/href="\/exposure\?q=log4j-core@2\.17\.0"/g)).toHaveLength(2);
		// No KEV or EPSS snapshot yet (air-gapped, before the first fetch): no check is claimed.
		const before = part(view(checked, admin, Home, LIST), 'data-issue-overview');
		expect(text(section(before, 'data-technical-details'))).toBe(
			'Technical details Vulnerability CVE-2021-44228 Found by Vulnerability data · Grype DB ' +
				'KEV no KEV data yet CVSS not recorded yet ' +
				'CVE record no CVE List data yet OSV no OSV data yet EPSS no EPSS data yet'
		);
		const quiet = section(view(checked, admin, Home, LIST, 'b'), 'data-issue-overview');
		expect(quiet).not.toContain('data-sentence');
		// Story 4.4 (Q2 precedence): the label names the source that gave the sentence.
		for (const [source, label] of [
			['cve_list', 'CVE record · CVE List · retrieved 12 Dec'],
			['osv', 'Open source advisory · OSV · retrieved 12 Dec']
		] as const) {
			const sentence = { text: 'A CNA sentence.', source, retrieved_at: '2026-12-12T01:00:00Z' };
			const items = [{ ...log4j, sentence }];
			const body = view(enriched, admin, Home, { ...LIST, items });
			const labelled = body.match(/<div[^>]*data-sentence[^>]*>([\s\S]*?)<\/div>/)?.[1] ?? '';
			expect(text(labelled)).toBe(`A CNA sentence. ${label}`);
		}
	});

	test('a KEV-listed finding: the pill with a grey KEV tag, and the technical details with every source (Story 4.3)', () => {
		const exploited = issue('x', {
			kev: true,
			vulnerability_id: 'CVE-2026-0042',
			details: {
				aliases: ['CVE-2026-0042', 'GHSA-hrxh-6v49-42gf'],
				kev: { added: '2026-12-01', version: '2026.12.10', retrieved_at: '2026-12-11T08:00:00Z' },
				epss: {
					value: 0.94358,
					vulnerability_id: 'CVE-2026-0042',
					version: '2026-12-11',
					retrieved_at: '2026-12-11T09:00:00Z'
				},
				cvss: [
					{
						record: 'CVE-2026-0042',
						source: 'nvd@nist.gov',
						version: '3.1',
						vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
						base_score: 9.8,
						retrieved_at: '2026-12-06T08:00:00Z'
					}
				],
				cna: {
					cve_id: 'CVE-2026-0042',
					assigner: 'GitHub_M',
					cvss: [
						{
							version: '3.1',
							vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H',
							base_score: 5.9
						}
					],
					version: '2026-12-12',
					retrieved_at: '2026-12-12T01:00:00Z'
				},
				osv: {
					id: 'GHSA-hrxh-6v49-42gf',
					severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H' }],
					version: '2026-12-10T08:15:30Z',
					retrieved_at: '2026-12-12T02:00:00Z'
				}
			}
		});
		const body = view(checked, admin, Home, { ...LIST, items: [exploited] }, 'x');
		const overview = part(body, 'data-issue-overview');
		expect(overview).toMatch(
			/rounded-pill bg-clay-wash[^"]*">[\s\S]*?lucide-activity[\s\S]*?Actively exploited<\/span>\s*<span class="[^"]*\bbg-chip\b[^"]*\bfont-mono\b[^"]*\btext-text-2\b[^"]*" data-kev-tag="">\s*KEV\s*<\/span>/
		);
		expect(text(section(overview, 'data-technical-details'))).toBe(
			'Technical details Vulnerability CVE-2026-0042 Aliases GHSA-hrxh-6v49-42gf ' +
				'Found by Vulnerability data · Grype DB ' +
				'KEV listed, added 2026-12-01 · KEV 2026.12.10 · retrieved 11 Dec ' +
				'CVSS 3.1 9.8 · CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H · CVE-2026-0042 · scored by nvd@nist.gov · Grype DB · retrieved 6 Dec ' +
				'CVE record CVE-2026-0042 · assigned by GitHub_M · CVE List · retrieved 12 Dec ' +
				'CVSS 3.1 5.9 · CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H · CVE-2026-0042 · scored by GitHub_M · CVE List · retrieved 12 Dec ' +
				'OSV GHSA-hrxh-6v49-42gf · OSV · retrieved 12 Dec ' +
				'OSV CVSS_V3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H · GHSA-hrxh-6v49-42gf · OSV · retrieved 12 Dec ' +
				'EPSS 0.94358 · CVE-2026-0042 · EPSS 2026-12-11 · retrieved 11 Dec'
		);
		// EPSS is only the raw value in the block: never a rating, tag, column or hover.
		expect(body.match(/0\.94358/g)).toHaveLength(1);
		expect(body.match(/EPSS/g)).toHaveLength(2);
		expect(body).not.toMatch(/title="[^"]*EPSS/);
	});

	test('the technical details say why the selected finding has its place, and nowhere else (Story 5.1)', () => {
		const words = '1 of 12 in Critical. Actively exploited findings have their own group above.';
		const detail: FindingDetail = {
			issue: log4j,
			order: {
				group: 'critical',
				position: 1,
				group_size: 12,
				inputs: [
					{
						input: 'severity',
						value: 'critical',
						source: 'grype_db',
						record: 'GHSA-jfh8-c2jp-5v3q',
						retrieved_at: '2026-12-06T08:00:00Z',
						words: 'Critical, from GHSA-jfh8-c2jp-5v3q'
					}
				],
				words
			},
			decisions: [],
			vendor_claims: [],
			checked_at: new Date(Date.now() - 38.5 * 60_000).toISOString()
		};
		const client = new QueryClient();
		client.setQueryData(postureKey, enriched);
		client.setQueryData(needsAttentionKey, LIST);
		client.setQueryData(findingKey(log4j), detail);
		const body = render(Harness, {
			props: { client, page: asPage(Home), data: { user: admin, issue: null } }
		}).body;
		const block = text(section(part(body, 'data-issue-overview'), 'data-technical-details'));
		expect(block).toContain(
			'Severity Critical, from GHSA-jfh8-c2jp-5v3q · Grype DB · retrieved 6 Dec'
		);
		expect(block.endsWith(`Order ${words} Checked 38 min ago`)).toBe(true);
		expect(text(body).split(words)).toHaveLength(2);
	});

	test('a failed read of the order says so in the technical details (Story 5.1)', () => {
		const client = new QueryClient();
		client.setQueryData(postureKey, enriched);
		client.setQueryData(needsAttentionKey, LIST);
		client.setQueryDefaults(findingKey(log4j), { retryOnMount: false });
		const error = new ApiError(
			404,
			'No finding in scope has this ID.',
			'GET /api/v1/findings/{id}'
		);
		client
			.getQueryCache()
			.build(client, { queryKey: findingKey(log4j) })
			.setState({ status: 'error', error, fetchStatus: 'idle' });
		const body = render(Harness, {
			props: { client, page: asPage(Home), data: { user: admin, issue: null } }
		}).body;
		const block = text(section(part(body, 'data-issue-overview'), 'data-technical-details'));
		expect(block.endsWith('Order could not be read')).toBe(true);
	});

	test('Across all software adds Open findings with the sparkline, its label and the delta chip', () => {
		const trend = [
			{ at: '2026-12-05T12:00:00Z', open: 24 },
			{ at: '2026-12-06T12:00:00Z', open: 30 },
			{ at: '2026-12-07T12:00:00Z', open: 21 }
		];
		const band = section(
			view({ ...checked, issues_trend: trend }, admin, Home, LIST),
			'data-open-trend'
		);
		expect(text(band.split('<svg')[0])).toBe('Open findings 21 3 fewer');
		expect(band).toContain('aria-label="Open findings went from 24 to 21 over 2 days"');
		expect(band).toContain('bg-forest-wash');
		const one = section(
			view({ ...checked, issues_trend: [trend[2]] }, admin, Home, LIST),
			'data-open-trend'
		);
		expect(one).not.toMatch(/<svg|fewer|more|No change/);
		expect(text(one).startsWith('Open findings 21')).toBe(true);
	});

	test('Review opens the finding with the Needs attention filter, Review all 12 the filter alone; it is the one lime action (Story 5.4)', () => {
		for (const role of ['analyst', 'admin'] as const) {
			const body = view(checked, { username: 'ada', role }, Home, LIST, 'c');
			const review = body.match(/<a [^>]*data-review(?:=""|[ >])[\s\S]*?<\/a>/)?.[0] ?? '';
			expect(text(review)).toBe('Review');
			expect(review).toContain('href="/findings?review=needs-attention&amp;issue=c"');
			expect(review).toContain('bg-chip');
			const all = body.match(/<a [^>]*data-review-all[\s\S]*?<\/a>/)?.[0] ?? '';
			expect(text(all)).toBe('Review all 12');
			expect(all).toContain('href="/findings?review=needs-attention"');
			expect(limeFills(all)).toBe(1);
			expect(limeFills(body)).toBe(1);
			expect(body).not.toMatch(/animate-|spinner/);
		}
	});

	test('an auditor gets neither Review nor Review all (Story 5.4)', () => {
		const body = view(checked, auditor, Home, LIST);
		expect(body).toContain('data-issue-overview');
		expect(body).not.toMatch(/data-review(?:-all)?[=" >]/);
		expect(limeFills(body)).toBe(0);
	});
});
