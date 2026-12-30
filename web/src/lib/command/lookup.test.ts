// Story 6.3 (AC 3, 4): what ⌘K asks the server for a typed text, and the rows that its answers give.
import { expect, test, vi } from 'vitest';
import type { FindingList } from '$lib/issues/issues';
import type { ArtifactList } from '$lib/software/software';
import { DIGEST, finding, row } from '../../routes/(app)/exposure/exposure-fixtures';
import { foundFor, lookupOf } from './lookup';
import type { Action } from './registry';
import { search } from './search';

const SHA1 = `sha1:${'ab'.repeat(20)}`;
const GHSA = 'GHSA-jfh8-c2jp-5v3q';
const FINDINGS = {
	items: [finding('f1'), finding('f2', { kev: false, severity: 'low' })],
	page: { total: 37 }
} as FindingList;
const SOFTWARE = {
	items: [row(1, 'payments-api', { copies: 4 }).software],
	page: { total: 1 }
} as ArtifactList;
const go = vi.fn();
const found = (text: string, answers: Parameters<typeof foundFor>[1] = {}) =>
	foundFor(lookupOf(text), answers, 0, go);
const labels = (items: { label: string }[]) => items.map(({ label }) => label);

test.each([
	['', {}],
	['l', {}],
	[' l ', {}],
	['lo', { question: undefined, findings: 'lo' }],
	[' log4j ', { question: undefined, findings: 'log4j' }],
	['CVE-2021-44228', { question: 'CVE-2021-44228', findings: 'CVE-2021-44228' }],
	[GHSA, { question: GHSA, findings: GHSA }],
	['log4j-core@2.17.0', { question: 'log4j-core@2.17.0', findings: 'log4j-core@2.17.0' }],
	// A fingerprint does not search the findings.
	[`app@${DIGEST.toUpperCase()}`, { question: DIGEST, digest: DIGEST }],
	// The form of a node keeps its name; only an image is found by its digest.
	[`software:acme/api@${DIGEST}`, { question: `software:acme/api@${DIGEST}`, digest: DIGEST }],
	[`software:left-pad@${SHA1}`, { question: `software:left-pad@${SHA1}` }]
])('%j asks for %j', (text, expected) => {
	expect(lookupOf(text)).toEqual(expected);
});

test('a complete question has its Exposure result at once, and late findings come after it', () => {
	expect(labels(found(GHSA))).toEqual([`Where are we exposed to ${GHSA}?`]);
	const rows = found('log4j-core@2.17.0', { findings: FINDINGS });
	const shown = search([], 'log4j-core@2.17.0', rows);
	expect(shown.map(({ group }) => group)).toEqual(['exposure', 'issues']);
	rows[0].run();
	expect(go).toHaveBeenLastCalledWith('/exposure', '?q=log4j-core@2.17.0');
});

test('a fingerprint has its answer first, then its software; the answer takes the name when it is known', () => {
	expect(labels(found(DIGEST))).toEqual([
		'What is in sha256:9f2c41ab9f2c…, and where does it run?'
	]);
	const rows = found(DIGEST, { software: SOFTWARE });
	expect(labels(rows)).toEqual([
		'What is in payments-api 3.4.1, and where does it run?',
		'payments-api 3.4.1'
	]);
	// The same row, so that it keeps the highlight.
	expect(rows[0].id).toBe(found(DIGEST)[0].id);
	expect(rows[1].aside).toEqual({ words: 'prod-eu-west · 4 copies' });
	rows[1].run();
	expect(go).toHaveBeenLastCalledWith('/software', `?software=${SOFTWARE.items[0].id}`);
});

test('a part of a name gives its findings with their marker, then Exposure for the package of the first', () => {
	const rows = found('log4j', { findings: FINDINGS });
	expect(labels(rows)).toEqual([
		'log4j-core 2.17.0',
		'log4j-core 2.17.0',
		'Where are we exposed to log4j-core?'
	]);
	expect(rows[0].aside).toEqual({ severity: 'critical', id: 'CVE-2021-44228', exploited: true });
	rows[0].run();
	// Every status, so that a reviewed one opens too.
	expect(go).toHaveBeenLastCalledWith('/findings', '?review=all&issue=f1');
	rows[2].run();
	expect(go).toHaveBeenLastCalledWith('/exposure', '?q=log4j-core@2.17.0');
	expect(found('log4j')).toEqual([]);
	expect(found('zzz', { findings: { ...FINDINGS, items: [] } })).toEqual([]);
});

test('findings rank after the actions that start with the text; one found by an alias has no underline', () => {
	const action = (label: string): Action => ({ id: label, label, group: 'actions', run: () => {} });
	const rows = found('log4j', { findings: FINDINGS });
	const shown = search([action('Go to log4j'), action('Catalog4j')], 'log4j', rows);
	expect(shown.map(({ group }) => group)).toEqual(['actions', 'issues', 'exposure']);
	expect(shown[1].items[0].range).toEqual([0, 5]);
	const byAlias = search([], 'jfh8', found('jfh8', { findings: FINDINGS }));
	expect(byAlias[0].items[0].range).toBeNull();
});
