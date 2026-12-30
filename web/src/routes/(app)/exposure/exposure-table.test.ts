// Story 6.8 (AC 4, UX-DR34): the Table of a vulnerability and of a package: its findings and its packages under the software, one selection for Graph and Table, and what nobody knows.
import type { QueryClient } from '@tanstack/svelte-query';
import { describe, expect, test } from 'vitest';
import { text } from '$lib/design/rendered';
import { pageKey, type Answer } from '$lib/exposure/ask';
import { ids } from '$lib/exposure/map';
import { CLAIM } from '$lib/issues/vendor-claim-fixture';
import { section } from '../home-fixtures';
import { answerTo, at, CVE, finding, row, software } from './exposure-fixtures';
import { admin, failing, rows, softwarePart, view, type Url } from './exposure-view';

const PACKAGE = 'log4j-core@2.x';
const SHIM = { name: 'shim', version: '1.4', type: 'java-archive' };
const LOG4J = { name: 'log4j-core', version: '2.17.0', type: 'java-archive' };
const OTHER = 'CVE-2021-45046';
/** Two vulnerabilities in two packages; the second finding of the first one is reviewed at some places. */
const findings = [
	finding('f1', { severity: 'medium', triage_status: 'accepted' }),
	finding('f2', { package: SHIM, kev: false, mixed: 2, places: 14 }),
	finding('low', { severity: 'low', kev: false, vulnerability_id: OTHER })
];
const fleet = [
	row(1, 'payments-api', { copies: 4, findings: [at('f1'), at('low')] }),
	row(2, 'billing', { packages: [{ package: SHIM, findings: [at('f2')] }] })
];
const packages = [
	{ package: LOG4J, software: 1, findings: 2 },
	{ package: SHIM, software: 1, findings: 1 }
];
const answer = answerTo(PACKAGE, {
	kind: 'package',
	rows: fleet,
	findings,
	counts: { packages: 2 },
	answer: { packages }
});

const table = (of: Answer, url: Url = {}, seed?: (client: QueryClient) => void) =>
	view(of.query.text, of, { view: 'table', ...url }, admin, seed);
const part = (html: string, name: 'findings' | 'packages') => {
	const from = section(html, `data-table-${name}`);
	return from.slice(0, from.indexOf('</section>'));
};
const heading = (html: string) => text(html.match(/<h2[\s\S]*?<\/h2>/)?.[0] ?? '');
/** The text of each selected row, and the title of the inspector. */
const chosen = (html: string) =>
	[...html.matchAll(/<a [^>]*aria-current="true"[^>]*>([\s\S]*?)<\/a>/g)].map((one) =>
		text(one[1])
	);
const inspected = (html: string) => heading(section(html, 'data-inspector'));

describe('under the software', () => {
	const html = table(answer);

	test('the findings in the groups and order of Findings with their status, then the packages', () => {
		const below = part(html, 'findings');
		expect(heading(below)).toBe('Findings 3');
		const groups = below.match(/<tbody data-group[\s\S]*?<\/tbody>/g) ?? [];
		expect(groups.map((group) => text(group).split(' CVE')[0])).toEqual([
			'Actively exploited 1',
			'Critical 1',
			'Low 1'
		]);
		const [first, mixed, low] = rows(below);
		expect(first).toBe(`${CVE} log4j-core 2.17.0 Medium Actively exploited Risk accepted`);
		expect(mixed).toContain(`${CVE} shim 1.4 Critical No Mixed`);
		expect(low).toBe(`${OTHER} log4j-core 2.17.0 Low No Not reviewed yet`);
		const inside = part(html, 'packages');
		expect(heading(inside)).toBe('Packages 2');
		expect(rows(inside)).toEqual([
			'log4j-core 2.17.0 java-archive 2 1 Yes',
			'shim 1.4 java-archive 1 1 No'
		]);
		expect(html.indexOf('data-table-findings')).toBeLessThan(html.indexOf('data-table-packages'));
		expect(html.indexOf('data-table-packages')).toBeLessThan(html.indexOf('data-inspector'));
		// Each list has its own pages; the packages are all there.
		expect(html.match(/<nav[^>]*data-pager/g)).toHaveLength(2);
		expect(part(html, 'packages')).not.toContain('data-pager');
	});

	test.each([ids.package(LOG4J), ids.vulnerability(CVE), CVE])(
		'%s, as the centre of a map or typed, has both too',
		(q) => {
			const kind = q === ids.package(LOG4J) ? 'package' : 'vulnerability';
			const centred = answerTo(q, { kind, rows: fleet, findings, answer: { packages } });
			const centre = table(centred, { from: ['shim@1.4'] });
			expect(rows(part(centre, 'findings'))).toHaveLength(3);
			expect(rows(part(centre, 'packages'))).toHaveLength(2);
		}
	);

	test('it names each vulnerability and package that the map draws', () => {
		const map = view(PACKAGE, answer);
		const labels = [...map.matchAll(/aria-label="([^"]+), (?:Vulnerability|Package), /g)];
		expect(labels).toHaveLength(4);
		for (const [, name] of labels) expect(rows(html).join('\n')).toContain(name);
	});

	test('a question that runs, a place and a fingerprint have only their own table', () => {
		const running = structuredClone(answer);
		running.status = 'running';
		const place = answerTo('place:prod-eu-west/payments/workload/web', {
			kind: 'place',
			rows: [row(1, 'web', { copies: 1 })]
		});
		const digest = answerTo(fleet[0].digest, { kind: 'digest', rows: [fleet[0]] });
		for (const of of [running, place, digest])
			expect(table(of), of.query.text).not.toMatch(/data-table-(findings|packages)/);
	});
});

describe('one selection for Graph and Table', () => {
	const both = (of: Answer, url: Url, seed?: (client: QueryClient) => void) => table(of, url, seed);

	test('without a node the software is selected; a finding or a package takes its place', () => {
		expect(chosen(both(answer, {}))).toEqual(['payments-api']);
		const one = both(answer, { software: software(2), node: ids.package(SHIM) });
		expect(chosen(one)).toEqual(['shim 1.4']);
		expect(inspected(one)).toBe('shim 1.4');
		expect(text(section(one, 'data-inspector'))).toContain('Software with it billing 3.4.1');
	});

	test('the link of a finding has its vulnerability and which row it is; that of a package only itself', () => {
		const html = table(answer, { software: software(2) });
		const path = `/exposure?q=${PACKAGE}&amp;view=table`;
		expect(html).toContain(`href="${path}&amp;issue=f2&amp;node=vulnerability:${CVE}"`);
		expect(html).toContain(`href="${path}&amp;node=${ids.package(SHIM)}"`);
		const chosenOne = table(answer, { issue: 'f2', node: ids.vulnerability(CVE) });
		expect(chosenOne).toContain(`href="${path}&amp;software=${software(1)}"`);
	});

	test('the row of the issue, else the first that waits; the inspector is that of the vulnerability', () => {
		const node = ids.vulnerability(CVE);
		const of = (url: Url) => {
			const html = table(answer, url);
			expect(chosen(html)).toEqual([CVE]);
			expect(inspected(html)).toBe(CVE);
			const current = html.match(/<tr[^>]*bg-forest[\s\S]*?<\/tr>/)?.[0] ?? '';
			return text(current).split(' ')[1];
		};
		expect(of({ node, issue: 'f1' })).toBe('log4j-core');
		expect(of({ node, issue: 'f2' })).toBe('shim');
		expect(of({ node })).toBe('shim');
		// An issue of another vulnerability does not say which row it is.
		expect(of({ node, issue: 'low' })).toBe('shim');
	});

	test('Review and the vendor claims are those of the selected row; the count says what was read', () => {
		const more = structuredClone(answer);
		const claims = more.findings.items.find(({ issue }) => issue.id === 'f1');
		if (claims) claims.vendor_claims = [CLAIM];
		more.findings.page.next_cursor = '25';
		more.counts.findings = 40;
		const of = (issue: string) =>
			section(table(more, { node: ids.vulnerability(CVE), issue }), 'data-inspector');
		expect(of('f1')).toContain('href="/findings?review=all&amp;issue=f1"');
		expect(text(section(of('f1'), 'data-vendor-claims'))).toContain('ACME VEX');
		expect(of('f2')).toContain('href="/findings?issue=f2"');
		expect(of('f2')).not.toContain('data-vendor-claims');
		expect(text(section(of('f1'), 'data-partly'))).toContain(
			'From the first 3 of the 40 findings of this answer.'
		);
	});

	test('the inspector says nothing about a map that does not show', () => {
		for (const node of [ids.vulnerability(CVE), ids.package(LOG4J)]) {
			const html = table(answerTo(ids.package(LOG4J), { kind: 'package' }), { node });
			expect(html).not.toMatch(/data-map-selected|data-move-hint|data-show-only/);
			expect(inspected(html)).not.toBe('');
		}
	});
});

describe('40 findings', () => {
	const many = Array.from({ length: 40 }, (_, n) =>
		finding(`m${n + 1}`, { vulnerability_id: `CVE-2020-${1001 + n}` })
	);
	const cut = answerTo(PACKAGE, { kind: 'package', findings: many });
	cut.findings = {
		items: cut.findings.items.slice(0, 25),
		page: { total: 40, next_cursor: '25' }
	};
	const node = ids.vulnerability('CVE-2020-1030');
	const key = (select: string) => pageKey(cut.id, { select });

	test('25 rows and a pager of its own', () => {
		const below = part(table(cut), 'findings');
		expect(rows(below)).toHaveLength(25);
		expect(heading(below)).toBe('Findings 40');
		expect(text(section(below, 'data-pager'))).toMatch(/^1–25 of 40 · page 1 of 2/);
		expect(below).toContain('aria-label="Pages of findings"');
	});

	test('a selected one of a later page is listed and selected', () => {
		const found = answerTo(PACKAGE, { kind: 'package', rows: [], findings: [many[29]] });
		for (const [url, select] of [
			[{ node }, node],
			[{ node, issue: 'm30' }, 'finding:m30']
		] as const) {
			const html = table(cut, url, (client) => client.setQueryData(key(select), found));
			expect(chosen(html)).toEqual(['CVE-2020-1030']);
			expect(rows(part(html, 'findings'))).toHaveLength(26);
			expect(inspected(html)).toBe('CVE-2020-1030');
		}
	});

	test('when it cannot be read the software is selected; while it is read nothing is', () => {
		const html = table(cut, { node }, (client) => failing(client, key(node), new Error('no')));
		expect(chosen(html)).toEqual(['payments-api']);
		expect(inspected(html)).toBe('payments-api 3.4.1');
		const reading = table(cut, { node });
		expect(chosen(reading)).toEqual([]);
		expect(reading).not.toContain('data-inspector');
	});
});

describe('what nobody knows', () => {
	const bare = (state: 'checked' | 'waiting', more = {}) => {
		const one = row(1, 'app', { copies: 1, findings: [] });
		one.software.state = state;
		return answerTo(PACKAGE, { kind: 'package', rows: [one], findings: [], ...more });
	};
	/** The row, and what the inspector of the selected row says: never two answers on one page. */
	const packageRow = (of: Answer) => {
		const [row] = rows(part(table(of), 'packages'));
		const html = table(of, { node: ids.package(LOG4J) });
		const said = /Findings (No known findings|Not known yet) Software/.exec(
			text(section(html, 'data-inspector'))
		);
		expect(row).toContain(said?.[1] ?? 'nothing');
		return row;
	};

	test('no finding: the zero is that of the checked software', () => {
		const below = part(table(bare('checked')), 'findings');
		expect(text(below)).toBe('Findings 0 No known findings in the software that is checked.');
		expect(below).not.toMatch(/data-pager|<table/);
		expect(packageRow(bare('checked'))).toContain('No known findings 1 Yes');
	});

	test('software that is not checked, or not read, gives a package no zero', () => {
		expect(packageRow(bare('waiting'))).toContain('java-archive Not known yet 1 Yes');
		const unread = bare('checked');
		unread.packages[0].software = 30;
		expect(packageRow(unread)).toContain('java-archive Not known yet 30 Yes');
		// All software in scope is checked, so what was not read is checked too.
		unread.provenance.coverage.in_scope = unread.progress.total;
		expect(packageRow(unread)).toContain('No known findings 30 Yes');
	});

	test('a package that only undrawn software can run is not known yet; without an agent nothing is', () => {
		/** What follows the numbers. */
		const last = (words: string) => words.replace(/^.* \d+ /, '');
		const more = structuredClone(answer);
		more.counts.deployed = 30;
		expect(rows(part(table(more), 'packages')).map(last)).toEqual(['Yes', 'Not known yet']);
		const counts = { ...answer.counts, deployed: undefined };
		const unknown = rows(part(table({ ...answer, counts }), 'packages'));
		expect(unknown.map(last)).toEqual(['Not known', 'Not known']);
	});
});

test('the software table keeps its rows and its page', () => {
	expect(rows(softwarePart(table(answer)))).toHaveLength(2);
});
