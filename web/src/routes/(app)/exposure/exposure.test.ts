// Story 6.3 (AC 5 to 10, UX-DR23, UX-DR40): Exposure in each state: the answer in words with its list, table, inspector and caveats, the zero, the unknown ID, the fingerprint and the question that still runs.
import type { QueryClient } from '@tanstack/svelte-query';
import { describe, expect, test, vi } from 'vitest';
import { controls, text } from '$lib/design/rendered';
import { ApiError } from '$lib/envelope';
import { pageKey } from '$lib/exposure/ask';
import { limeFills } from '$lib/theme/lime';
import { section } from '../home-fixtures';
import { answerTo, at, CVE, DIGEST, finding, row, software } from './exposure-fixtures';
import {
	admin,
	auditor,
	caveats,
	failing,
	rows,
	said,
	softwarePart,
	view,
	words
} from './exposure-view';

describe('an answer', () => {
	const answer = answerTo(CVE, { counts: { software: 14, deployed: 9, not_deployed: 5 } });

	test('the words first, then the meta line, the split, the groups, the gap and every caveat', () => {
		const html = view(CVE, answer);
		expect(said(html)).toBe('14 pieces of software have it. 9 are deployed, 5 are not deployed.');
		expect(words(html, 'data-answer-meta', '</div>')).toBe(
			'Actively exploited KEV Critical CVSS 9.8 Answered 38 min ago'
		);
		expect(words(html, 'data-split', '</dl>')).toBe('Deployed 9 Not deployed 5');
		expect(html.match(/<h2[^>]*data-group[\s\S]*?<\/h2>/g)?.map(text)).toEqual([
			'Deployed 9',
			'Not deployed 5'
		]);
		expect(rows(html)).toEqual([
			'payments-api 3.4.1 prod-eu-west · 4 copies Critical',
			'billing 3.4.1 Last deployed 12 days ago Critical'
		]);
		const gap = words(html, 'data-gap-row', '</div>');
		expect(gap).toContain('Not checked yet 671');
		expect(gap).toContain('so we can’t say either way');
		expect(gap).toContain('They’re not on the map.');
		expect(gap).toContain('See them in Software');
		expect(caveats(html)).toContain(
			'671 pieces of software haven’t been checked yet and aren’t on the map. This answer covers the 3,176 we have checked.'
		);
		expect(caveats(html)).toContain('the graph is behind.');
		expect(html).toMatch(/aria-pressed="true"[^>]*>\s*Graph/);
		expect(text(html)).not.toMatch(/Blast radius|Armoury/);
	});

	test('the table has the same rows, sortable headers and what it does not list', () => {
		const html = view(CVE, answer, { view: 'table' });
		const table = softwarePart(html);
		const headers = [...table.matchAll(/<th scope="col"[^>]*>([\s\S]*?)<\/th>/g)];
		expect(headers.map((header) => text(header[1]))).toEqual([
			'Software',
			'Version',
			'Deployed?',
			'Where it runs',
			'Copies',
			'Severity',
			'Review'
		]);
		expect(headers.every((header) => header[1].includes('<button'))).toBe(true);
		expect(rows(table)).toEqual([
			'payments-api 3.4.1 Yes prod-eu-west/payments/payments-api 4 Critical Not reviewed yet',
			'billing 3.4.1 No Last deployed 12 days ago 0 Critical Not reviewed yet'
		]);
		expect(words(html, 'data-not-listed', '</p>')).toBe('671 not checked yet, not listed');
		expect(html).not.toContain('data-exposure-list');
		expect(html).not.toContain('data-exposure-map');
		expect(caveats(html)).toContain('aren’t listed.');
		expect(caveats(html)).toContain('the graph is behind.');
	});

	test('the selection is the same in both readings, and the links keep the question', () => {
		for (const reading of ['graph', 'table'] as const) {
			const html = view(CVE, answer, { view: reading, software: software(2) });
			const current = html.match(/<a [^>]*aria-current="true"[^>]*>/)?.[0] ?? '';
			const table = reading === 'table' ? '&amp;view=table' : '';
			expect(current).toContain(`href="/exposure?q=${CVE}${table}&amp;software=${software(2)}"`);
			expect(text(section(html, 'data-inspector'))).toMatch(/^billing 3\.4\.1/);
		}
		// One that this page does not have: the first row shows, but it is not the open one.
		const other = view(CVE, answer, { software: software(9) });
		expect(text(section(other, 'data-inspector'))).toMatch(/^payments-api 3\.4\.1/);
		expect(controls(other)).not.toContain('button:Back');
		expect(controls(view(CVE, answer, { software: software(2) }))).toContain('button:Back');
	});

	test('a page that ends before the not deployed software still names it with its count', () => {
		const rows = [row(1, 'payments-api', { copies: 4 })];
		const counts = { software: 60, deployed: 40, not_deployed: 20 };
		const html = view(CVE, answerTo(CVE, { rows, counts }));
		expect(html.match(/<h2[^>]*data-group[\s\S]*?<\/h2>/g)?.map(text)).toEqual([
			'Deployed 40',
			'Not deployed 20'
		]);
		expect(text(html)).toContain('They are on the next pages.');
	});

	test('the fix of a finding that is not on the first page has its own read', () => {
		const far = answerTo('log4j-core@2.x', {
			kind: 'package',
			rows: [row(1, 'app', { findings: [at('far')] })],
			findings: [finding('f1')]
		});
		const key = ['findings', 'detail', 'far', 'exposure'];
		const issue = finding('far', { fix: { state: 'fixed', versions: ['9.9'] } });
		const shows = (seed?: (client: QueryClient) => void) =>
			text(section(view('log4j-core@2.x', far, {}, admin, seed), 'data-what-to-do'));
		expect(shows((client) => client.setQueryData(key, { issue }))).toContain(
			'Update log4j-core to 9.9'
		);
		expect(shows((client) => failing(client, key, new Error('no')))).toContain(
			'The fix could not be read.'
		);
		expect(shows()).toContain('…');
	});

	test('Review opens the finding there in Findings; an auditor reads the same without it (AC 9)', () => {
		const html = view(CVE, answer);
		const inspector = section(html, 'data-inspector');
		expect(inspector).toContain(`href="/findings?issue=f1&amp;software=${software(1)}"`);
		expect(text(inspector)).toContain('How it got it log4j-core 2.17.0');
		expect(text(inspector)).toContain('Update log4j-core to 2.17.2');
		expect(limeFills(html)).toBe(1);
		const read = view(CVE, answer, {}, auditor);
		expect(read).not.toContain('data-review');
		expect(controls(read)).toContain('a:Open software');
		expect(said(read)).toBe(said(html));
		expect(limeFills(read)).toBe(0);
		// A reviewed finding opens with every status.
		const reviewed = row(1, 'app', { findings: [at('f1', { status: 'accepted' })] });
		expect(view(CVE, answerTo(CVE, { rows: [reviewed] }))).toContain(
			'href="/findings?review=all&amp;issue=f1'
		);
	});

	test('several findings: counts for each severity, and what waits at one piece of software', () => {
		const many = answerTo('log4j-core@2.x', {
			kind: 'package',
			rows: [
				row(1, 'app', { findings: [at('a'), at('b', { severity: 'low', status: 'accepted' })] }),
				row(2, 'bare', { findings: [] })
			],
			findings: [finding('a'), finding('b', { severity: 'low', kev: false })]
		});
		const html = view('log4j-core@2.x', many, { view: 'table' });
		expect(words(html, 'data-answer-meta', '</div>')).toBe(
			'Actively exploited 1 of 2 KEV Critical Low 1 Answered 38 min ago'
		);
		const several = answerTo('log4j-core@2.17.0', {
			kind: 'package',
			findings: [
				finding('h', { severity: 'high' }),
				finding('m', { severity: 'medium' }),
				finding('c', { kev: false })
			]
		});
		expect(text(section(view('log4j-core@2.17.0', several), 'data-answer-meta'))).toMatch(
			/^Actively exploited 2 of 3 KEV up to High Critical 1 Answered/
		);
		expect(rows(html)[0]).toContain('Critical 1 of 2 not reviewed yet');
		expect(rows(html)[1]).toContain('No known findings');
		const bare = view('log4j-core@2.x', many, { software: software(2) });
		expect(section(bare, 'data-inspector')).not.toContain('data-review');
		expect(text(section(bare, 'data-inspector'))).toContain('No known findings');
	});

	test('before an agent reports, nothing is called deployed or not', () => {
		const counts = { deployed: undefined, not_deployed: undefined, copies: undefined };
		const unknown = answerTo(CVE, { counts, rows: [row(1, 'app')] });
		const list = view(CVE, unknown);
		expect(said(list)).toContain('We don’t know where it runs');
		expect(list).not.toContain('data-split');
		expect(text(list)).not.toMatch(/Not deployed|Last deployed/);
		expect(rows(softwarePart(view(CVE, unknown, { view: 'table' })))).toEqual([
			'app 3.4.1 Not known Not known Not known Critical Not reviewed yet'
		]);
	});
});

test('a zero has its scope and the unchecked software one click away, and no list (AC 7)', () => {
	const html = view(CVE, answerTo(CVE, { rows: [], findings: [] }));
	expect(said(html)).toBe(
		'No software has it — across the 3,176 pieces of software we’ve checked (82%).'
	);
	expect(html).toMatch(/<a href="\/software"[^>]*>\s*See them in Software/);
	expect(html).not.toMatch(/data-exposure-list|data-inspector|data-split/);
	const nothing = view(CVE, answerTo(CVE, { rows: [], findings: [], checked: 0 }));
	expect(said(nothing)).toBe('We haven’t checked any software yet, so we can’t say if any has it.');
	expect(nothing).not.toContain('data-answer-meta');
});

describe('without an answer', () => {
	const refused = (code: string, details = {}) =>
		new ApiError(422, 'This is not a question that can be asked.', 'POST /x', code, details);

	test('an ID without data: the sentence, the age and the lime Check again; no zero (AC 6)', () => {
		vi.useFakeTimers({ now: new Date('2026-12-28T12:00:00Z'), toFake: ['Date'] });
		const html = view(
			'CVE-2026-0042',
			refused('no_vulnerability_record', {
				id: 'CVE-2026-0042',
				db_version: 'v6.1.11',
				freshness: [{ feed: 'vulnerability_db', as_of: '2026-12-28T11:19:00Z', stale: false }]
			})
		);
		vi.useRealTimers();
		expect(text(section(html, 'data-answer='))).toMatch(
			/^Supply Chain has no data for CVE-2026-0042 yet\. Vulnerability data updated 41 min ago\. Check again/
		);
		expect(limeFills(html)).toBe(1);
		expect(html).not.toMatch(/data-exposure-list|data-inspector|data-caveats|No software has it/);
		const none = view('CVE-2026-0042', refused('no_vulnerability_record', { db_version: null }));
		expect(text(section(none, 'data-answer='))).toContain('There is no vulnerability data yet');
	});

	test('text that is no question gives the server’s message without Try again', () => {
		const html = view('log4j', refused('invalid_identifier'));
		expect(text(section(html, 'data-answer='))).toBe('This is not a question that can be asked.');
		expect(controls(html)).toEqual(['button:Change the question: log4j ⌘K']);
	});

	test('a failure gives its reason and Try again, and no count', () => {
		const failed = answerTo(CVE, {
			answer: { status: 'failed', failure: 'The answer could not be read. Ask again.' }
		});
		const html = view(CVE, failed);
		expect(text(section(html, 'data-answer='))).toContain(
			'The answer could not be read. Ask again. Try again'
		);
		expect(html).not.toMatch(/data-exposure-list|data-inspector|pieces of software/);
	});

	test('no question asks for one with examples; a new one says what it does', () => {
		expect(text(section(view(''), 'data-answer='))).toBe(
			'Ask about a vulnerability, a package or a fingerprint. ' +
				'CVE-2026-23012 · log4j-core@2.17.0 · sha256:…'
		);
		expect(text(section(view(CVE), 'data-answer='))).toContain('Checking which software has it…');
	});
});

test('a question that still runs shows how far it is and its rows, with no count and no sort (AC 10)', () => {
	const running = answerTo(CVE, {
		answer: {
			status: 'running',
			completed_at: undefined,
			progress: { done: 1_204, total: 3_000 }
		}
	});
	const table = view(CVE, running, { view: 'table' });
	expect(said(table)).toBe('Checking — 1,204 of 3,000 pieces of software so far');
	expect(rows(table)).toHaveLength(2);
	const headers = [...table.matchAll(/<th scope="col"[^>]*>([\s\S]*?)<\/th>/g)];
	expect(headers).toHaveLength(7);
	expect(headers.some((header) => header[1].includes('<button'))).toBe(false);
	expect(table).not.toMatch(/data-answer-meta|data-split|data-pager|data-not-listed/);
	const groups = view(CVE, running).match(/<h2[^>]*data-group[\s\S]*?<\/h2>/g);
	expect(groups?.map(text)).toEqual(['Deployed', 'Not deployed']);
});

describe('a fingerprint (AC 8)', () => {
	const findings = [
		finding('c1'),
		finding('c2', { kev: false, vulnerability_id: 'CVE-2021-45046' }),
		finding('l1', { kev: false, severity: 'low', vulnerability_id: 'CVE-2020-1' })
	];
	const here = [at('c1', { status: 'accepted' }), at('c2'), at('l1')];
	const one = row(1, 'payments-api', { copies: 4, findings: here });
	const answer = answerTo(DIGEST, { kind: 'digest', rows: [one], findings });

	test('the table has its findings in their groups, each with its severity and the status there, and where it runs', () => {
		const html = view(DIGEST, answer, { view: 'table' });
		expect(said(html)).toContain(
			'payments-api 3.4.1 has 3 open findings. It runs in 1 place, with 4 copies.'
		);
		const groups = html.match(/<tbody data-group[\s\S]*?<\/tbody>/g) ?? [];
		expect(groups.map((group) => text(group).split(' CVE')[0])).toEqual([
			'Actively exploited 1',
			'Critical 1',
			'Low 1'
		]);
		expect(rows(html)).toEqual([
			'CVE-2021-44228 log4j-core 2.17.0 Critical Actively exploited Risk accepted',
			'CVE-2021-45046 log4j-core 2.17.0 Critical No Not reviewed yet',
			'CVE-2020-1 log4j-core 2.17.0 Low No Not reviewed yet'
		]);
		expect(words(html, 'data-places', '</section>')).toBe(
			'Where it runs 1 prod-eu-west/payments/payments-api · 4 copies ' +
				'payments-api-1, payments-api-2, payments-api-3, payments-api-4'
		);
	});

	test('the table has what the map has beside the findings: the packages and the names of the copies', () => {
		const wide = structuredClone(answer);
		wide.software.items[0].software.package_count = 214;
		const inside = words(
			view(DIGEST, wide, { view: 'table' }),
			'data-packages-inside',
			'</section>'
		);
		expect(inside).toBe('Packages 214 213 have no known findings. See Packages in Software');
		const place = 'place:prod-eu-west/payments/workload/wide';
		const many = answerTo(place, {
			kind: 'place',
			rows: [row(1, 'wide', { copies: 30 })],
			counts: { copies: 30 }
		});
		const there = words(view(place, many, { view: 'table' }), 'data-places', '</section>');
		expect(there).toMatch(/· 30 copies wide-1, wide-2, .*wide-25 and 5 more$/);
	});

	test('a selected finding shows in the inspector; Open software is the lime action', () => {
		const html = view(DIGEST, answer, { issue: 'l1' });
		const inspector = section(html, 'data-inspector');
		expect(text(inspector)).toContain('CVE-2020-1');
		expect(inspector).toContain(`/findings?issue=l1&amp;software=${software(1)}`);
		const open = inspector.match(/<a [^>]*data-open-software[^>]*>/)?.[0] ?? '';
		expect(limeFills(open)).toBe(1);
		expect(limeFills(html)).toBe(1);
	});

	test('an exploited finding shows its severity in the list, the inspector and the facts of the software (Story 6.9)', () => {
		const medium = [
			finding('m', { severity: 'medium' }),
			finding('low', { severity: 'low' }),
			finding('c', { kev: false })
		];
		const three = answerTo(DIGEST, { kind: 'digest', rows: [one], findings: medium });
		const html = view(DIGEST, three, { issue: 'm' });
		const headings = html.match(/<h2[^>]*data-group[\s\S]*?<\/h2>/g) ?? [];
		expect(headings.map(text)).toEqual(['Actively exploited 2', 'Critical 1']);
		expect(text(section(html, 'data-inspector'))).toContain('Severity Medium Actively exploited');
		expect(text(section(view(DIGEST, three), 'data-inspector'))).toContain(
			'3 open: 2 Actively exploited (up to Medium), 1 Critical'
		);
	});

	test('software that is not checked never says that it has no findings', () => {
		const waiting = row(1, 'app', { findings: [] });
		waiting.software.state = 'waiting';
		const unchecked = answerTo(DIGEST, { kind: 'digest', rows: [waiting], findings: [] });
		for (const reading of ['graph', 'table'] as const) {
			const html = view(DIGEST, unchecked, { view: reading });
			expect(said(html)).toContain('its findings are unknown, not absent');
			expect(text(html)).toContain('Not checked yet');
			expect(text(html)).not.toMatch(/No findings|no open findings/);
		}
	});

	test('one that no software has: the sentence and its places, and no zero findings', () => {
		const [place] = one.places;
		const unmatched = { ...place, workload_name: 'cache' };
		const html = view(
			DIGEST,
			answerTo(DIGEST, {
				kind: 'digest',
				rows: [],
				findings: [],
				answer: { unmatched_places: [place, unmatched] }
			})
		);
		expect(said(html)).toContain('It runs in 2 places, but we can’t match it to any source');
		expect(words(html, 'data-places', '</section>')).toContain('prod-eu-west/payments/cache');
		expect(html).not.toMatch(/data-inspector|data-exposure-list|No findings/);
	});
});

test('a page key names the answer, the order and the cursor', () => {
	const order = { by: 'copies', descending: true } as const;
	const keys = [{}, { order }, { software: 'c' }, { order, software: 'c' }].map((page) =>
		JSON.stringify(pageKey('id', page))
	);
	expect(new Set(keys).size).toBe(4);
});
