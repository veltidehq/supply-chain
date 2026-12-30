// Story 6.4 (AC 1, 2, 4, UX-DR23, UX-DR34): the page of Exposure with its map: the selected node and its inspector, the legend, a fingerprint and the states without a map.
import { describe, expect, test } from 'vitest';
import { controls, text } from '$lib/design/rendered';
import { ApiError } from '$lib/envelope';
import { pageKey, type Answer } from '$lib/exposure/ask';
import { ids } from '$lib/exposure/map';
import { neighboursQuery } from '$lib/exposure/neighbours';
import { CLAIM } from '$lib/issues/vendor-claim-fixture';
import { limeFills } from '$lib/theme/lime';
import { section } from '../home-fixtures';
import { answerTo, at, CVE, DIGEST, finding, row, software } from './exposure-fixtures';
import { admin, auditor, failing, view, words } from './exposure-view';

const answer = answerTo(CVE, { counts: { software: 14, deployed: 9, not_deployed: 5 } });
const current = (html: string) =>
	[...html.matchAll(/<button [^>]*data-map-node="[^"]*"[^>]*>/g)]
		.map(([tag]) => tag)
		.filter((tag) => tag.includes('aria-current="true"'))
		.map((tag) => /aria-label="([^"]*)"/.exec(tag)?.[1]);
const title = (html: string) =>
	text(section(html, 'data-inspector').match(/<h2[\s\S]*?<\/h2>/)?.[0] ?? '');

describe('the map (Story 6.4)', () => {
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

	test('an exploited vulnerability shows its own severity on the map, in its inspector and in that of its software (Story 6.9)', () => {
		const findings = [
			finding('m', { severity: 'medium' }),
			finding('h', { severity: 'high', kev: false, vulnerability_id: 'CVE-2020-9' })
		];
		const here = [
			at('h', { severity: 'high', position: 2, vulnerability_id: 'CVE-2020-9' }),
			at('m', { severity: 'medium', kev: true })
		];
		const both = answerTo('log4j-core@2.17.0', {
			kind: 'package',
			rows: [row(1, 'app', { copies: 1, findings: here })],
			findings
		});
		const show = (node?: string) => view('log4j-core@2.17.0', both, node ? { node } : {});
		const node = show(ids.vulnerability(CVE));
		const drawn = node
			.split('<div class="svelte-flow__node')
			.slice(1)
			.map((one) => text(`<i ${one}`));
		expect(drawn.find((one) => one.includes(CVE))).toMatch(/Medium\s+Actively exploited/);
		expect(text(section(node, 'data-inspector'))).toContain('Severity Medium Actively exploited');
		expect(words(show(), 'data-findings-here', '</ul>')).toBe(
			'Medium Actively exploited CVE-2021-44228 Not reviewed yet High CVE-2020-9 Not reviewed yet'
		);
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
			findings: [finding('l', { group: 'licence', severity: undefined, kev: false })]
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
		expect(text(section(html, 'data-inspector'))).toContain(
			'Findings 1 open: 1 Actively exploited (Critical)'
		);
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

describe('a moved map (Story 6.6, UX-DR18, UX-DR24)', () => {
	const one = row(1, 'acme/payments-api', { copies: 4 });
	one.software.package_count = 214;
	const SOFTWARE = `software:acme/payments-api@${DIGEST}`;
	const inside = answerTo(SOFTWARE, { kind: 'digest', rows: [one] });
	const from = ['log4j-core@2.17.0'];
	const moved = view(SOFTWARE, inside, { from });

	test('the trail: Back and each step lead to their map with the next node selected', () => {
		const trail = section(moved, 'data-map-trail').split('</nav>')[0];
		expect(moved).toMatch(/<nav aria-label="How you got here"/);
		const back = `/exposure?q=log4j-core@2.17.0&amp;node=${SOFTWARE}`;
		expect([...trail.matchAll(/href="([^"]*)"/g)].map(([, href]) => href)).toEqual([back, back]);
		expect(text(trail.match(/aria-current="location"[\s\S]*?<\/li>/)?.[0] ?? '')).toContain(
			'payments-api 3.4.1'
		);
		// The preferences are not read here, so the hint of the single key is absent.
		expect(words(moved, 'data-map-keys', '</p>')).toBe('↵ Move the map');
		expect(view(SOFTWARE, inside)).not.toContain('data-map-trail');
		const two = view(SOFTWARE, inside, { from: [CVE, 'package:npm/a@1'] });
		expect(two).toContain(
			`href="/exposure?q=package:npm/a@1&amp;from=${CVE}&amp;node=${SOFTWARE}"`
		);
		expect(two).toContain(`href="/exposure?q=${CVE}&amp;node=package:npm/a@1"`);
	});

	test('the trail stays above a table and above text that is no question', () => {
		expect(view(SOFTWARE, inside, { from, view: 'table' })).toContain('data-map-trail');
		const refused = new ApiError(422, 'No.', 'POST /x', 'invalid_identifier', {});
		expect(view('place:prod', refused, { from })).toContain('data-map-trail');
	});

	test('the node that the reader came from is marked, and the legend says so', () => {
		expect(words(moved, 'data-came-from', '</span></span>')).toContain('Came from here');
		expect(words(moved, 'aria-label="Legend"', '</ul>')).toContain('Came from');
		expect(view(SOFTWARE, inside)).not.toContain('data-came-from');
		const other = view(SOFTWARE, inside, { from: ['vulnerability:CVE-1'] });
		expect(other).not.toContain('data-came-from');
	});

	test('the inspector of a centred piece of software has one lime action', () => {
		const inspector = section(moved, 'data-inspector');
		expect(title(moved)).toBe('payments-api 3.4.1 Selected on the map');
		for (const part of [
			'Name acme/payments-api',
			'Runs in prod-eu-west/payments/acme/payments-api',
			'Copies 4',
			'Findings 1 open: 1 Actively exploited (Critical)',
			'Click any node to move the map to it. Enter does the same from the keyboard.',
			'How we know: Syft v1.57.2'
		])
			expect(text(inspector)).toContain(part);
		expect(limeFills(moved)).toBe(1);
		expect(limeFills(inspector.match(/<a [^>]*data-open-software[^>]*>/)?.[0] ?? '')).toBe(1);
		expect(inspector).toMatch(new RegExp(`href="/exposure\\?q=${SOFTWARE}"[^>]*data-show-only`));
		// Without a trail there is nothing to drop.
		expect(view(SOFTWARE, inside)).not.toContain('data-show-only');
	});

	test('a selected node of an answer: how it got it, the fix, the status, Review and Open software', () => {
		const html = view(CVE, answer);
		const inspector = section(html, 'data-inspector');
		for (const part of [
			'Name payments-api',
			'Fingerprint sha256:',
			'Runs in prod-eu-west',
			'How it got it log4j-core 2.17.0',
			'Update log4j-core to 2.17.2',
			'Not reviewed yet',
			'How we know: Syft v1.57.2'
		])
			expect(text(inspector)).toContain(part);
		expect(limeFills(inspector.match(/<a [^>]*data-review[^>]*>/)?.[0] ?? '')).toBe(1);
		expect(limeFills(html)).toBe(1);
		expect(html).not.toContain('data-move-hint');
	});

	test('the centre of a package, a vulnerability and a place is selected until the reader chooses', () => {
		const LOG4J = 'package:java-archive/log4j-core@2.17.0';
		const PLACE = ids.place(one.places[0]);
		for (const [q, kind, label] of [
			[LOG4J, 'package', /^log4j-core 2\.17\.0, .*Centre of the map/],
			[`vulnerability:${CVE}`, 'vulnerability', /^CVE-2021-44228, .*Centre of the map/],
			[PLACE, 'place', /^prod-eu-west\/.*Centre of the map/]
		] as const) {
			const at = answerTo(q, { kind, rows: kind === 'place' ? [one] : undefined });
			const html = view(q, at, { from });
			expect(current(html), q).toEqual([expect.stringMatching(label)]);
			const list = section(html, 'data-exposure-list').split('data-exposure-map')[0];
			expect(list, q).not.toContain('aria-current="true"');
			expect(section(html, 'data-inspector'), q).toContain('data-show-only');
			expect(limeFills(html), q).toBeLessThanOrEqual(1);
			const chosen = view(q, at, { from, software: software(1) });
			expect(current(chosen)[0], q).toMatch(/payments-api 3\.4\.1, Software/);
		}
	});

	test('a place where nothing runs has a sentence and no map', () => {
		const html = view(
			'place:a/b/c/d',
			answerTo('place:a/b/c/d', { kind: 'place', rows: [], findings: [] })
		);
		expect(text(html)).toContain('We know no software that runs there now.');
		expect(html).not.toMatch(/data-exposure-map|no (?:open|known) findings/i);
	});

	test('a row of a later page is selected on the map, in the list and in the table', () => {
		const far = row(40, 'far');
		const cut = answerTo(CVE, { counts: { software: 60, not_deployed: 59 } });
		cut.software.page = { total: 60, next_cursor: '25' };
		const picked = answerTo(CVE, { rows: [far] });
		for (const [url, select] of [
			[{ software: software(40) }, `software:${software(40)}`],
			[{ node: `software:far@${DIGEST}` }, `software:far@${DIGEST}`]
		] as const)
			for (const reading of ['graph', 'table'] as const) {
				const html = view(CVE, cut, { ...url, view: reading }, admin, (client) =>
					client.setQueryData(pageKey(cut.id, { select }), picked)
				);
				expect(title(html), `${select} ${reading}`).toMatch(/^far 3\.4\.1/);
				expect(html.match(/<a [^>]*aria-current="true"/g), reading).toHaveLength(1);
				if (reading === 'graph') expect(current(html)[0]).toMatch(/^far 3\.4\.1, Software/);
			}
	});

	test('a finding, a vulnerability and a place of a later page are selected too', () => {
		const far = finding('far', { vulnerability_id: 'CVE-2020-1' });
		const cut = answerTo(DIGEST, { kind: 'digest', rows: [one], counts: { findings: 30 } });
		cut.findings.page = { total: 30, next_cursor: '25' };
		const placed = row(40, 'far', { copies: 2 });
		const fleet = answerTo(CVE, { counts: { software: 60, deployed: 40, not_deployed: 20 } });
		fleet.software.page = { total: 60, next_cursor: '25' };
		const PLACE = ids.place(placed.places[0]);
		for (const [answer, url, select, picked, label] of [
			[cut, { issue: 'far' }, 'finding:far', { findings: [far] }, /^CVE-2020-1, /],
			[
				cut,
				{ node: 'vulnerability:CVE-2020-1' },
				'vulnerability:CVE-2020-1',
				{ findings: [far] },
				/^CVE-2020-1, /
			],
			[fleet, { node: PLACE }, PLACE, { rows: [placed] }, /\/far, Where it runs/]
		] as const) {
			const html = view(answer.query.text, answer, url, admin, (client) =>
				client.setQueryData(pageKey(answer.id, { select }), answerTo('x', { ...picked } as never))
			);
			expect(current(html), select).toEqual([expect.stringMatching(label)]);
		}
	});

	test('the name of the map says where the reader came from', () => {
		expect(moved.match(/role="application"[^>]*aria-label="([^"]*)"/)?.[1]).toContain(
			'You came from log4j-core. Selected: acme/payments-api 3.4.1'
		);
	});

	test('a package without a finding is in the software of the map, and the group has its caveat', () => {
		const clean = answerTo(SOFTWARE, {
			kind: 'digest',
			rows: [{ ...one, packages: [] }],
			findings: [],
			counts: { packages: 0 },
			answer: { packages: [] }
		});
		expect(words(view(SOFTWARE, clean), 'data-map-note', '</p>')).toBe(
			'None of the 214 packages has a known finding, so they sit in one group; Packages in Software lists them all.'
		);
		const LOG4J = ids.package(inside.packages[0].package);
		expect(words(view(SOFTWARE, inside, { node: LOG4J }), 'data-software-there', '</ul>')).toBe(
			'acme/payments-api 3.4.1'
		);
	});

	test('packages that cannot be read say so, and that their number is not exact', () => {
		const html = view(SOFTWARE, inside, { from }, admin, (client) => {
			const { queryKey } = neighboursQuery(inside, 'packages');
			client.removeQueries({ queryKey, exact: true });
			failing(client, queryKey, new Error('no'));
		});
		expect(html).toContain('data-exposure-map');
		expect(words(html, 'role="alert"', '</div>')).toContain(
			'The packages without a finding could not be read'
		);
	});

	test('copies that cannot be read leave one node for the place, and the error', () => {
		const html = view(SOFTWARE, inside, { from }, admin, (client) => {
			const { queryKey } = neighboursQuery(inside, 'copies');
			client.removeQueries({ queryKey, exact: true });
			failing(client, queryKey, new Error('no'));
		});
		expect(html).toContain('aria-label="4 copies, Copies');
		expect(words(html, 'role="alert"', '</div>')).toContain(
			'The names of the copies could not be read'
		);
	});
});
