// Story 6.3 (AC 1, 5, 6, 7, 8, UX-DR23, UX-DR40): what an answer says in words; nothing reads as a zero without a scope.
import { describe, expect, test } from 'vitest';
import { ApiError } from '$lib/envelope';
import { emphasis } from '$lib/messages/exposure';
import {
	answerTo,
	at,
	CREATED,
	CVE,
	DIGEST,
	finding,
	row
} from '../../routes/(app)/exposure/exposure-fixtures';
import {
	answeredWords,
	deployedWords,
	exploitedSeverity,
	findingsAt,
	groupsOf,
	noSeverityWords,
	onlyScore,
	reviewAt,
	sentences,
	spokenWords,
	shown,
	sourceWords,
	toReview,
	unchecked,
	whereCell,
	whereLine,
	worst
} from './answer';
import type { Answer } from './ask';
import { questionWords, subject } from './question-words';

const GHSA = 'GHSA-jfh8-c2jp-5v3q';
const NOW = Date.parse(CREATED);
const words = (answer: Parameters<typeof sentences>[0]) =>
	sentences(answer).join(' ').replaceAll('**', '');
const UNKNOWN_WHERE = 'We don’t know where it runs: no cluster agent has reported yet.';
const unreported = { deployed: undefined, not_deployed: undefined, copies: undefined };

describe('the question and its subject', () => {
	test('an alias shows as typed, then the key ID; the key ID shows one time (N4)', () => {
		const answer = answerTo(GHSA);
		expect(questionWords(GHSA, answer)).toBe(`Where are we exposed to ${GHSA}?`);
		expect(subject(GHSA, answer)).toEqual({ main: GHSA, id: CVE });
		expect(subject('cve-2021-44228', answer)).toEqual({ main: 'cve-2021-44228', id: undefined });
		expect(subject(GHSA)).toEqual({ main: GHSA, id: undefined });
	});

	test('a package by its name; its one vulnerability beside it', () => {
		const q = 'log4j-core@2.17.0';
		const answer = answerTo(q, { kind: 'package' });
		expect(questionWords(q)).toBe('Where are we exposed to log4j-core?');
		expect(subject(q, answer)).toEqual({ main: 'log4j-core 2.17.0', id: CVE });
		const two = answerTo(q, { kind: 'package', findings: [finding('a'), finding('b')] });
		expect(subject(q, two).id).toBeUndefined();
	});

	test('a fingerprint by its software, else by its start', () => {
		expect(questionWords(DIGEST)).toBe('What is in sha256:9f2c41ab9f2c…, and where does it run?');
		const answer = answerTo(DIGEST, { kind: 'digest' });
		expect(questionWords(DIGEST, answer)).toBe(
			'What is in payments-api 3.4.1, and where does it run?'
		);
		expect(subject(DIGEST, answer)).toEqual({
			main: 'payments-api 3.4.1',
			mono: 'sha256:9f2c41ab9f2c…'
		});
	});
});

describe('the answer in words', () => {
	test.each([
		[14, 9, '14 pieces of software have it. 9 are deployed, 5 are not deployed.'],
		[14, 13, '14 pieces of software have it. 13 are deployed, 1 is not deployed.'],
		[2, 2, '2 pieces of software have it. All are deployed.'],
		[2, 0, '2 pieces of software have it. None is deployed.'],
		[1, 1, '1 piece of software has it. It is deployed.'],
		[1, 0, '1 piece of software has it. It is not deployed.'],
		[3_000, undefined, `3,000 pieces of software have it. ${UNKNOWN_WHERE}`]
	])('%i pieces of software, %s deployed', (software, deployed, expected) => {
		const counts = { ...unreported, software, deployed };
		expect(words(answerTo(CVE, { counts }))).toBe(expected);
	});

	test('a zero names what was checked, and why for a package', () => {
		const zero = 'No software has it — across the 3,176 pieces of software we’ve checked (82%).';
		expect(words(answerTo(CVE, { rows: [], findings: [] }))).toBe(zero);
		const why = (caveat: string) =>
			words(answerTo('x@1', { kind: 'package', rows: [], findings: [], caveats: [caveat] }));
		expect(why('No software in scope has a package with this name.')).toBe(
			`${zero} No software has a package with this name. Check the spelling.`
		);
		expect(
			why('Software in scope has this package only in other versions: 2.14.1, 2.17.1 and 3 more.')
		).toBe(
			`${zero} Your software has this package only in other versions: 2.14.1, 2.17.1 and 3 more.`
		);
		expect(why('Another caveat.')).toBe(zero);
	});

	test('a zero about an advisory says that it does not cover the vulnerabilities that it names', () => {
		const caveats = [
			'The records about ELSA-1 name vulnerabilities that this answer does not cover: CVE-1, CVE-2. Other software can have them, so ask about each one too.'
		];
		expect(words(answerTo('ELSA-1', { rows: [], findings: [], caveats }))).toMatch(
			/^No software has it — .* But this ID names other vulnerabilities, which this answer does not cover\. See them below\.$/
		);
		expect(words(answerTo('ELSA-1', { caveats }))).not.toContain('But this ID');
	});

	test('a fingerprint: its findings, where it runs, the packages, the other sources', () => {
		const findings = [finding('a'), finding('b', { severity: 'low', kev: false })];
		const one = row(1, 'payments-api', { copies: 4 });
		const answer = answerTo(DIGEST, { kind: 'digest', rows: [one], findings });
		expect(words(answer)).toBe(
			'payments-api 3.4.1 has 2 open findings. It runs in 1 place, with 4 copies. ' +
				'The findings come from 1 package: log4j-core 2.17.0.'
		);
		const both = answerTo(DIGEST, { kind: 'digest', rows: [one, row(2, 'mirror')], findings });
		expect(words(both)).toContain('The same fingerprint is also in mirror 3.4.1 (ghcr.io).');
		const clean = answerTo(DIGEST, { kind: 'digest', rows: [row(1, 'app')], findings: [] });
		expect(words(clean)).toBe('app 3.4.1 has no open findings. It is not deployed.');
	});

	test('a fingerprint that is not checked has unknown findings, not none', () => {
		const waiting = row(1, 'app');
		waiting.software.state = 'waiting';
		const answer = answerTo(DIGEST, {
			kind: 'digest',
			rows: [waiting],
			findings: [],
			counts: unreported
		});
		expect(words(answer)).toBe(
			`app 3.4.1 isn’t checked, so its findings are unknown, not absent. ${UNKNOWN_WHERE}`
		);
	});

	test('a fingerprint that no software has: whether it runs all the same', () => {
		const none: Parameters<typeof answerTo>[1] = {
			kind: 'digest',
			rows: [],
			findings: [],
			checked: 3_847
		};
		const unknown =
			'No software we know has this fingerprint — across the 3,847 pieces of software in your sources.';
		const [place] = row(1, 'web', { copies: 1 }).places;
		const running = answerTo(DIGEST, { ...none, answer: { unmatched_places: [place, place] } });
		expect(words(running)).toBe(
			`${unknown} It runs in 2 places, but we can’t match it to any source, so its findings are unknown, not absent.`
		);
		expect(words(answerTo(DIGEST, none))).toBe(`${unknown} No connected cluster runs it now.`);
		expect(words(answerTo(DIGEST, { ...none, counts: unreported }))).toBe(
			`${unknown} ${UNKNOWN_WHERE}`
		);
	});
});

describe('the state of a question', () => {
	const none = { data: undefined, error: null };
	const refused = (code: string, details = {}) =>
		new ApiError(422, 'The reason.', 'POST /x', code, details);

	test('no question, one that is asked, and one that is not a question', () => {
		expect(shown('', none, NOW)).toEqual({ kind: 'none' });
		expect(shown(CVE, none, NOW)).toEqual({ kind: 'asking' });
		expect(shown('x', { error: refused('invalid_identifier') }, NOW)).toEqual({
			kind: 'not-a-question',
			reason: 'The reason.'
		});
	});

	test('an ID without data names the age of the data, or that there is none', () => {
		const details = {
			id: 'CVE-2026-0042',
			db_version: 'v6.1.11',
			freshness: [{ feed: 'vulnerability_db', as_of: '2026-12-28T11:19:00Z', stale: false }]
		};
		const error = refused('no_vulnerability_record', details);
		const unknown = { kind: 'unknown', id: 'CVE-2026-0042', updated: '41 min ago' };
		expect(shown('cve-2026-0042', { error }, NOW)).toEqual(unknown);
		// Found while the question ran: the partial answer goes.
		const running = answerTo(CVE, { answer: { status: 'running' } });
		expect(shown(CVE, { data: running, error }, NOW)).toEqual(unknown);
		const without = refused('no_vulnerability_record', { ...details, db_version: null });
		expect(shown(CVE, { error: without }, NOW)).toMatchObject({ updated: undefined });
	});

	test('a failure shows its reason and no answer; a completed answer stays when a later read fails', () => {
		const failed = answerTo(CVE, { answer: { status: 'failed', failure: 'Ask again.' } });
		expect(shown(CVE, { data: failed, error: null }, NOW)).toEqual({
			kind: 'failed',
			reason: 'Ask again.'
		});
		const error = new TypeError('Failed to fetch');
		expect(shown(CVE, { error }, NOW)).toMatchObject({ kind: 'failed' });
		const data = answerTo(CVE);
		expect(shown(CVE, { data, error }, NOW)).toEqual({ kind: 'answer', answer: data });
	});

	test('nothing checked is no zero', () => {
		const data = answerTo(CVE, { rows: [], findings: [], checked: 0 });
		expect(shown(CVE, { data, error: null }, NOW).kind).toBe('nothing-checked');
		// What runs at a place is known without a source.
		const there = 'place:prod/shop/Deployment/web';
		const place = answerTo(there, { kind: 'place', rows: [], findings: [], checked: 0 });
		expect(shown(there, { data: place, error: null }, NOW).kind).toBe('answer');
	});
});

test('the meta line is of the whole answer', () => {
	const one = answerTo(CVE);
	expect(groupsOf(one)).toEqual([{ group: 'exploited', count: 1 }]);
	expect(exploitedSeverity(one)).toBe('critical');
	expect(onlyScore(one)).toBe(9.8);
	expect(answeredWords(one)).toBe('Answered 38 min ago');
	expect(sourceWords(one)).toBe(
		'How we know: Syft v1.57.2 · Grype DB v6.1.11 (27 Dec) · checked 38 min ago'
	);
	expect(unchecked(one)).toBe(671);
	const two = answerTo(CVE, {
		findings: [finding('a'), finding('b', { severity: 'low', kev: false })]
	});
	expect(groupsOf(two)).toEqual([
		{ group: 'exploited', count: 1 },
		{ group: 'low', count: 1 }
	]);
	expect(onlyScore(two)).toBeUndefined();
	const nobody = answerTo(CVE, { findings: [finding('a', { kev: false })] });
	expect(exploitedSeverity(nobody)).toBeUndefined();
	const never = answerTo(CVE, { answer: { checked_at: undefined } });
	expect(answeredWords(never)).toBeUndefined();
});

describe('the cells of a row', () => {
	const many = row(1, 'app', {
		copies: 2,
		findings: [
			at('a', { severity: 'low', position: 3, status: 'accepted' }),
			at('b', { severity: 'high', position: 2 }),
			at('c', { severity: 'medium', kev: true, status: 'mitigated' })
		]
	});

	test('the findings have the order of the answer, not that of their packages', () => {
		expect(findingsAt(many).map(({ id }) => id)).toEqual(['c', 'b', 'a']);
		const [entry] = many.packages;
		const split = [entry.findings.slice(0, 2), entry.findings.slice(2)];
		const two = { ...many, packages: split.map((findings) => ({ ...entry, findings })) };
		expect(findingsAt(two).map(({ id }) => id)).toEqual(['c', 'b', 'a']);
	});

	test('the worst severity of all, how much waits, and the finding that Review opens', () => {
		expect(worst(many)).toBe('high');
		expect(reviewAt(many)).toEqual({ words: '1 of 3 not reviewed yet' });
		expect(toReview(many)?.id).toBe('b');
		const same = row(1, 'app', { findings: [at('a'), at('b')] });
		expect(reviewAt(same)).toEqual({ status: 'untriaged' });
		const reviewed = row(1, 'app', {
			findings: [at('a', { status: 'accepted' }), at('b', { status: 'mitigated' })]
		});
		expect(reviewAt(reviewed)).toEqual({ words: 'All 2 reviewed' });
		expect(toReview(reviewed)?.id).toBe('a');
	});

	test('software without a finding: none that we know of, only when it is checked', () => {
		const bare = row(1, 'app', { findings: [] });
		expect([worst(bare), reviewAt(bare), toReview(bare)]).toEqual([
			undefined,
			undefined,
			undefined
		]);
		expect(noSeverityWords(bare)).toBe('No known findings');
		bare.software.state = 'failed';
		expect(noSeverityWords(bare)).toBe('Couldn’t check');
		const licence = at('l', { group: 'licence', severity: undefined });
		const only = row(1, 'app', { findings: [licence] });
		expect([worst(only), noSeverityWords(only)]).toEqual([undefined, 'Licences']);
	});

	test('where it runs, and not known before an agent reports', () => {
		expect(whereLine(many, true, NOW)).toBe('prod-eu-west · 2 copies');
		expect(whereCell(many, true, NOW)).toBe('prod-eu-west/payments/app');
		const [place] = many.places;
		expect(whereCell({ ...many, places: [place, place, place] }, true, NOW)).toBe(
			'prod-eu-west/payments/app and 2 more'
		);
		const stopped = row(2, 'old');
		expect(whereLine(stopped, true, NOW)).toBe('Last deployed 12 days ago');
		expect([deployedWords(many, true), deployedWords(stopped, true)]).toEqual(['Yes', 'No']);
		expect([
			deployedWords(many, false),
			whereCell(many, false, NOW),
			whereLine(many, false, NOW)
		]).toEqual(['Not known', 'Not known', 'We don’t know where it runs']);
	});
});

test('the shell reads out each new state one time, without numbers that still grow', () => {
	const answer = answerTo('CVE-2021-44228');
	expect(spokenWords({ kind: 'answer', answer })).toBe(
		'2 pieces of software have it. 1 is deployed, 1 is not deployed.'
	);
	expect(spokenWords({ kind: 'running', answer })).toBe('Checking which software has it…');
	expect(spokenWords({ kind: 'unknown', id: 'CVE-1', updated: '41 min ago' })).toBe(
		'Supply Chain has no data for CVE-1 yet. Vulnerability data updated 41 min ago.'
	);
	// An alert reads out the others.
	expect(spokenWords({ kind: 'failed', reason: 'No.' })).toBeUndefined();
});

test('the numbers of a sentence stand out', () => {
	expect(emphasis('**14** pieces have it.')).toEqual([
		{ text: '14', strong: true },
		{ text: ' pieces have it.', strong: false }
	]);
});

describe('the forms of a node (Story 6.6)', () => {
	const PLACE = 'place:prod-eu-west/payments/workload/payments-api';

	test('the question and its subject have the words of the node, not its form', () => {
		const words = (q: string, answer?: Answer) => [
			questionWords(q, answer),
			subject(q, answer).main
		];
		expect(words(PLACE)).toEqual([
			'What runs in prod-eu-west/payments/payments-api?',
			'prod-eu-west/payments/payments-api'
		]);
		expect(words(`vulnerability:${CVE}`)).toEqual([`Where are we exposed to ${CVE}?`, CVE]);
		expect(words('package:npm/@acme/x@1.0')).toEqual([
			'Where are we exposed to @acme/x?',
			'@acme/x 1.0'
		]);
		expect(words('package:deb/x@')[1]).toBe('x');
		// Only the answer says where a version with an `@` starts.
		const split = answerTo('package:npm/x@file:a@b', { kind: 'package' });
		split.packages[0].package = { name: 'x', version: 'file:a@b', type: 'npm' };
		expect(words('package:npm/x@file:a@b', split)[1]).toBe('x file:a@b');
		const software = `software:acme/api@${DIGEST}`;
		const inside = answerTo(software, { kind: 'digest', rows: [row(1, 'acme/api')] });
		expect(words(software, inside)[0]).toBe('What is in acme/api 3.4.1, and where does it run?');
	});

	test('a place: what runs there, its findings, and never a zero that nobody knows', () => {
		const there = (more: Parameters<typeof answerTo>[1]) =>
			sentences(answerTo(PLACE, { kind: 'place', ...more }))
				.join(' ')
				.replaceAll('**', '');
		const one = [row(1, 'payments-api', { copies: 4 })];
		expect(there({ rows: one, findings: [finding('a'), finding('b')] })).toBe(
			'1 piece of software runs there, with 4 copies. It has 2 open findings.'
		);
		expect(there({ rows: one, findings: [] })).toContain('It has no open findings.');
		const caveats = ['app is not checked yet, so its findings are not known.'];
		expect(there({ rows: one, findings: [], caveats })).toContain('unknown, not absent');
		expect(there({ rows: one, caveats })).toContain(
			'It has 1 open finding. Not all of it is checked, so there can be more.'
		);
		expect(there({ rows: [], findings: [] })).toBe('We know no software that runs there now.');
		expect(there({ rows: [], findings: [], counts: { copies: undefined } })).toContain(
			'We don’t know where it runs'
		);
	});
});
