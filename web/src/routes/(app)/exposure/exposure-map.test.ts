// Story 6.4 (AC 1, 2, 4, UX-DR23, UX-DR34): the page of Exposure with its map: the selected node and its inspector, the legend, a fingerprint and the states without a map.
import { describe, expect, test } from 'vitest';
import { controls, text } from '$lib/design/rendered';
import { type Answer } from '$lib/exposure/ask';
import { ids } from '$lib/exposure/map';
import { CLAIM } from '$lib/issues/vendor-claim-fixture';
import { limeFills } from '$lib/theme/lime';
import { section } from '../home-fixtures';
import { answerTo, CVE, DIGEST, finding, row, software } from './exposure-fixtures';
import { admin, auditor, view, words } from './exposure-view';

describe('the map (Story 6.4)', () => {
	const answer = answerTo(CVE, { counts: { software: 14, deployed: 9, not_deployed: 5 } });
	const current = (html: string) =>
		[...html.matchAll(/<button [^>]*data-map-node="[^"]*"[^>]*>/g)]
			.map(([tag]) => tag)
			.filter((tag) => tag.includes('aria-current="true"'))
			.map((tag) => /aria-label="([^"]*)"/.exec(tag)?.[1]);
	const title = (html: string) =>
		text(section(html, 'data-inspector').match(/<h2[\s\S]*?<\/h2>/)?.[0] ?? '');

	test('its name is the answer and the selected node, and one node is selected', () => {
		const html = view(CVE, answer, { software: software(2) });
		expect(html.match(/role="application"[^>]*aria-label="([^"]*)"/)?.[1]).toBe(
			'14 pieces of software have it. 9 are deployed, 5 are not deployed. ' +
				'Selected: billing 3.4.1, Software, not deployed, Last deployed 12 days ago.'
		);
		expect(current(html)).toEqual([
			'billing 3.4.1, Software, not deployed, Last deployed 12 days ago'
		]);
		expect(title(html)).toBe('billing 3.4.1 Selected on the map');
		expect(words(html, 'data-map-note', '</p>')).toBe(
			'671 pieces of software haven’t been checked yet and aren’t on the map.'
		);
		expect(html).not.toMatch(/aria-roledescription|Edge from/);
		// The Table has no marker.
		expect(view(CVE, answer, { view: 'table' })).not.toContain('Selected on the map');
	});

	test('a node of the URL shows in the inspector; an unknown one leaves the software', () => {
		const show = (node: string, user = admin) => view(CVE, answer, { node }, user);
		const vulnerability = show(ids.vulnerability(CVE));
		expect(title(vulnerability)).toBe(`${CVE} Selected on the map`);
		expect(limeFills(vulnerability)).toBe(1);
		expect(section(vulnerability, 'data-inspector')).toContain('href="/findings?issue=f1"');
		expect(show(ids.vulnerability(CVE), auditor)).not.toContain('data-review');
		const entry = show(ids.package(answer.packages[0].package));
		expect(title(entry)).toBe('log4j-core 2.17.0 Selected on the map');
		expect(limeFills(entry)).toBe(0);
		const place = show(ids.place(answer.software.items[0].places[0]));
		expect(text(section(place, 'data-inspector'))).toContain(
			'Workload payments-api (workload) Copies 4 copies'
		);
		// Nine are deployed and one of them is drawn.
		expect(text(section(place, 'data-inspector'))).toContain('Only the software on the map');
		const more = show(ids.more('not_deployed'));
		expect(text(section(more, 'data-inspector'))).toContain('Show 4 more');
		expect(title(show('package:gone'))).toBe('payments-api 3.4.1 Selected on the map');
		// Nothing is open for it, so a narrow window shows the list.
		expect(controls(show('package:gone'))).not.toContain('button:Back');
		expect(controls(entry)).toContain('button:Back');
		// A row of the list replaces the node.
		expect(vulnerability).toContain(`href="/exposure?q=${CVE}&amp;software=${software(1)}"`);
	});

	test('a vulnerability in two versions: what waits, which one Review opens, and what vendors say', () => {
		const entry = (version: string) => ({ name: 'log4j-core', version, type: 'java-archive' });
		const findings = [
			finding('done', { package: entry('2.14.1'), triage_status: 'accepted' }),
			finding('waits', { package: entry('2.15.0') })
		];
		const both = answerTo('log4j-core@2.x', { kind: 'package', findings });
		both.findings.items[1].vendor_claims = [CLAIM];
		both.findings.page.next_cursor = '25';
		both.counts.findings = 40;
		const html = view('log4j-core@2.x', both, { node: ids.vulnerability(CVE) });
		const inspector = section(html, 'data-inspector');
		expect(text(inspector)).toContain('1 of 2 not reviewed yet');
		expect(text(inspector)).toContain('log4j-core 2.14.1 log4j-core 2.15.0');
		expect(inspector).toContain('href="/findings?issue=waits"');
		expect(text(section(inspector, 'data-vendor-claims'))).toContain('ACME VEX');
		expect(words(html, 'data-partly', '</p>')).toBe(
			'From the first 2 of the 40 findings of this answer.'
		);
	});

	test('a package counts the software with it that is not named', () => {
		const wide = answerTo(CVE, { counts: { software: 14, deployed: 9 } });
		wide.packages[0].software = 12;
		const html = view(CVE, wide, { node: ids.package(wide.packages[0].package) });
		expect(words(html, 'data-software-there', '</ul>')).toBe(
			'payments-api 3.4.1 billing 3.4.1 Not deployed 10 more'
		);
	});

	test('the legend: only what the map shows, and nothing deployed before an agent reports', () => {
		const legend = (one: Answer, q = CVE) => words(view(q, one), 'aria-label="Legend"', '</ul>');
		const counts = { deployed: undefined, not_deployed: undefined, places: undefined };
		const unknown = answerTo(CVE, { counts, rows: [row(1, 'app')] });
		expect(legend(unknown)).toBe('Selected The vulnerability, actively exploited');
		const two = [finding('a'), finding('b', { kev: false, vulnerability_id: 'CVE-2' })];
		expect(legend(answerTo('x@1', { kind: 'package', findings: two }), 'x@1')).toBe(
			'Deployed Not deployed Selected Vulnerability, actively exploited Vulnerability'
		);
		// A licence is no vulnerability: no clay on the map or in the legend.
		const licence = answerTo('x@1', {
			kind: 'package',
			findings: [finding('l', { group: 'licence' })]
		});
		expect(legend(licence, 'x@1')).toBe('Deployed Not deployed Selected');
		expect(section(view('x@1', licence), 'data-exposure-map')).not.toContain('fill-clay-wash');
	});

	test('a fingerprint: the centre is selected, no row of the list is, and Open software is lime', () => {
		const one = row(1, 'payments-api', { copies: 4 });
		one.software.package_count = 214;
		const inside = answerTo(DIGEST, { kind: 'digest', rows: [one] });
		const html = view(DIGEST, inside);
		expect(current(html)).toEqual([
			'payments-api 3.4.1, Software, Centre of the map, deployed, 4 copies'
		]);
		expect(section(html, 'data-exposure-list').split('data-exposure-map')[0]).not.toContain(
			'aria-current'
		);
		expect(text(section(html, 'data-inspector'))).toContain('Findings 1 open: 1 Critical');
		const open = html.match(/<a [^>]*data-open-software[^>]*>/)?.[0] ?? '';
		expect([limeFills(open), limeFills(html)]).toEqual([1, 1]);
		expect(words(html, 'data-map-note', '</p>')).toBe(
			'Showing the 1 package with findings. The other 213 have none and sit in one group; Packages in Software lists them all.'
		);
		expect(current(view(DIGEST, inside, { issue: 'f1' }))[0]).toMatch(/^CVE-2021-44228, /);
		const rest = view(DIGEST, inside, { node: ids.rest });
		expect(section(rest, 'data-inspector')).toContain(
			`href="/software?software=${software(1)}&amp;tab=packages"`
		);
	});

	test('a fingerprint that is not checked never says that its other packages have no findings', () => {
		const one = row(1, 'payments-api', { copies: 4 });
		Object.assign(one.software, { package_count: 214, state: 'failed' });
		const other = row(2, 'mirror/payments-api');
		const inside = answerTo(DIGEST, { kind: 'digest', rows: [one, other] });
		const html = view(DIGEST, inside, { node: ids.rest });
		// The map is of the first source, as the words are.
		expect(html.match(/data-map-tier="software"[^>]*>([^<]*)/)?.[1].trim()).toBe('payments-api');
		expect(html).not.toContain('data-map-note');
		expect(text(section(html, 'data-inspector'))).toContain('are unknown');
		expect(text(html)).not.toMatch(/have none|no known findings/i);
	});

	test('no map while the question runs, for a zero, or for a fingerprint that no software has', () => {
		const running = answerTo(CVE, { answer: { status: 'running', completed_at: undefined } });
		const zero = { rows: [], findings: [] };
		for (const html of [
			view(CVE, running),
			view(CVE, answerTo(CVE, zero)),
			view(DIGEST, answerTo(DIGEST, { kind: 'digest', ...zero }))
		])
			expect(html).not.toContain('data-exposure-map');
	});
});
