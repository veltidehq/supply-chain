// The Table when the selected node of the map has no row in it (item 249, UX-DR34): no other row is selected in its place.
import type { QueryClient } from '@tanstack/svelte-query';
import { describe, expect, test } from 'vitest';
import { text } from '$lib/design/rendered';
import { pageKey, type Answer } from '$lib/exposure/ask';
import { ids } from '$lib/exposure/map';
import { section } from '../home-fixtures';
import { answerTo, at, copiesIn, CVE, DIGEST, finding, row, software } from './exposure-fixtures';
import { admin, chosen, inspected, view, type Url } from './exposure-view';

const PACKAGE = 'log4j-core@2.x';
const LOG4J = { name: 'log4j-core', version: '2.17.0', type: 'java-archive' };
const findings = [finding('f1'), finding('low', { severity: 'low', kev: false })];
const answer = answerTo(PACKAGE, { kind: 'package' });
const table = (of: Answer, url: Url = {}, seed?: (client: QueryClient) => void) =>
	view(of.query.text, of, { view: 'table', ...url }, admin, seed);

describe('a selected node of the map that has no row (item 249)', () => {
	const here = [at('f1'), at('low')];
	const own = row(1, 'payments-api', { copies: 4, findings: here });
	own.software.package_count = 30;
	const inside = answerTo(DIGEST, { kind: 'digest', rows: [own], findings: [findings[0]] });
	const [there] = own.places;
	const where = ids.place(there);
	const place = answerTo(where, { kind: 'place', rows: [own] });
	const copy = ids.copy(there, copiesIn(inside)[1]);

	test.each([
		['a package of a fingerprint', inside, ids.package(LOG4J), 'log4j-core 2.17.0'],
		['a place of a fingerprint', inside, where, 'prod-eu-west/payments'],
		['a copy of a fingerprint', inside, copy, '…2'],
		['the fingerprint itself', inside, ids.software(software(1)), 'payments-api 3.4.1'],
		['a copy of a place', place, copy, 'payments-api-2'],
		['the place itself', place, where, 'payments-api'],
		['a place of a package', answer, where, 'prod-eu-west/payments']
	])('%s: no row is selected, and the inspector is that of the node', (_, of, node, title) => {
		// The map leaves the last finding in the URL when another node is selected.
		const html = table(of, { node, issue: 'f1' });
		expect(chosen(html)).toEqual([]);
		expect(inspected(html)).toBe(title);
		expect(section(html, 'data-inspector')).not.toMatch(/data-review|data-map-selected/);
	});

	test('a roll-up is only on the map: no row, and no button that opens it', () => {
		// The map selects the group for a package that it does not draw, so the Table selects nothing either.
		for (const node of [ids.rest, 'package:npm/clean-30@1.0']) {
			const html = table(inside, { node });
			expect(chosen(html)).toEqual([]);
			expect(inspected(html)).toBe('payments-api 3.4.1');
			expect(html).not.toContain('data-open-more');
		}
		const cut = structuredClone(answer);
		cut.software.page = { total: 30, next_cursor: '25' };
		cut.counts.deployed = 30;
		const more = table(cut, { node: ids.more('deployed') });
		expect(chosen(more)).toEqual([]);
		expect(more).not.toContain('data-inspector');
	});

	test('a node that the answer does not have, and no node, give the first row', () => {
		for (const node of [undefined, 'place:other/payments/workload/web', 'copy:gone']) {
			expect(chosen(table(inside, { node })), node).toEqual([CVE]);
			expect(chosen(table(place, { node })), node).toEqual(['payments-api']);
		}
	});

	test('a place of a later page of software is read; while it is read nothing is selected', () => {
		const far = row(30, 'far', { copies: 1 });
		const cut = structuredClone(answer);
		cut.software.page = { total: 30, next_cursor: '25' };
		cut.counts.deployed = 30;
		const node = ids.place(far.places[0]);
		const reading = table(cut, { node });
		expect(chosen(reading)).toEqual([]);
		expect(reading).not.toContain('data-inspector');
		const found = answerTo(PACKAGE, { kind: 'package', rows: [far], findings: [] });
		const html = table(cut, { node }, (client) =>
			client.setQueryData(pageKey(cut.id, { select: node }), found)
		);
		expect(chosen(html)).toEqual([]);
		expect(text(section(html, 'data-inspector'))).toContain('far 3.4.1');
		expect(text(section(html, 'data-inspector'))).toContain(
			'Not all software of this answer was read'
		);
	});
});
