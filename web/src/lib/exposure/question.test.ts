// Stories 6.3 (AC 3, 5) and 6.10 (AC 1): the URL grammar of Exposure and the form that ⌘K sees in a typed text.
import { readFileSync } from 'node:fs';
import { expect, test } from 'vitest';
import {
	digestIn,
	formOf,
	packageIn,
	parseExposure,
	questionQuery,
	shortDigest,
	stateQuery
} from './question';

/** The test of the server reads the same IDs, so that both have one rule. */
const samples = JSON.parse(
	readFileSync(
		new URL(
			'../../../../control-plane/src/blastradius/question/vulnerability-ids.json',
			import.meta.url
		),
		'utf8'
	)
) as { accepted: string[]; refused: string[] };

const CVE = 'CVE-2021-44228';
const DIGEST = `sha256:${'9f2c41ab'.repeat(8)}`;

test.each([
	['CVE-2021-44228', 'vulnerability'],
	[' cve-2021-44228 ', 'vulnerability'],
	['GHSA-jfh8-c2jp-5v3q', 'vulnerability'],
	['ELSA-2021-5206', 'vulnerability'],
	['RHSA-2021:5206', 'vulnerability'],
	['elsa-2021-5206', 'vulnerability'],
	['openSUSE-SU-2021:3999-1', 'vulnerability'],
	['CGA-xwgq-hfcm-rjpv', 'vulnerability'],
	['log4j-core@2.17.0', 'package'],
	['log4j-core@2.x', 'package'],
	['@acme/log4j@2.17.0', 'package'],
	['musl@v1.2.5', 'package'],
	['stdlib@go1.22.3', 'package'],
	['guava@r09', 'package'],
	[DIGEST, 'fingerprint'],
	[`ghcr.io/acme/app@${DIGEST.toUpperCase().replace('SHA', 'sha')}`, 'fingerprint'],
	// Not complete, or no question: only a search.
	['CVE-2021', undefined],
	['CVE-2021-442', undefined],
	['GHSA-jfh8-c2jp', undefined],
	['log4j', undefined],
	['log4j-core', undefined],
	['log4j-2.17.0', undefined],
	['log4j-core@', undefined],
	['@acme/log4j', undefined],
	['sha256:9f2c', undefined],
	['log4j core@2.17', undefined]
])('%s has the form %s', (text, form) => {
	expect(formOf(text)).toBe(form);
});

test.each(samples.accepted)('⌘K offers the Exposure result of %s', (id) => {
	expect(formOf(id)).toBe('vulnerability');
});

test.each(samples.refused)('⌘K only searches for %s', (text) => {
	expect(formOf(text)).toBeUndefined();
});

test('⌘K offers a question up to the length that the server reads', () => {
	const of = (length: number) => `ELSA-${'1'.repeat(length - 5)}`;
	expect(formOf(of(300))).toBe('vulnerability');
	expect(formOf(of(301))).toBeUndefined();
});

test('the URL holds the question, the reading and the selection, and reads back', () => {
	const states = [
		{ q: 'log4j-core@2.17.0', view: 'graph' },
		{ q: '@acme/log4j@2.17.0', view: 'table', software: 'a b' },
		{ q: DIGEST, view: 'table', issue: 'f1' },
		{ q: 'a&b=c#d@1+2', view: 'graph' },
		{ q: CVE, view: 'graph', software: 'a', node: 'package:npm/@acme/a@1' },
		{ q: `software:acme/app@${DIGEST}`, view: 'graph', from: ['a&b=c@1+2', CVE] }
	] as const;
	for (const state of states) {
		const read = parseExposure(
			new URL(`http://localhost/exposure${stateQuery(state)}`).searchParams
		);
		expect(read).toEqual({
			software: undefined,
			issue: undefined,
			node: undefined,
			from: [],
			...state
		});
	}
	expect(questionQuery('log4j-core@2.17.0')).toBe('?q=log4j-core@2.17.0');
	expect(questionQuery('@acme/log4j@2.17.0')).toBe('?q=@acme/log4j@2.17.0');
	expect(stateQuery({ q: '', view: 'table' })).toBe('');
	expect(parseExposure(new URLSearchParams('q=+&view=list'))).toMatchObject({
		q: '',
		view: 'graph'
	});
});

test('the link of a moved map is readable, and holds the last 8 steps', () => {
	expect(
		stateQuery({ q: `software:acme/app@${DIGEST}`, view: 'graph', from: ['log4j-core@2.17.0'] })
	).toBe(`?q=software:acme/app@${DIGEST}&from=log4j-core@2.17.0`);
	const from = Array.from({ length: 9 }, (_, n) => `a@${n}`);
	const query = stateQuery({ q: CVE, view: 'graph', from });
	expect(query).not.toContain('a@0');
	expect(parseExposure(new URLSearchParams(query)).from).toEqual(from.slice(1));
	const long = [...from.map((step) => `from=${step}`), 'from=+'].join('&');
	expect(parseExposure(new URLSearchParams(`q=x&${long}`)).from).toEqual(from.slice(1));
});

test('the parts of a question', () => {
	const sha1 = `sha1:${'ab'.repeat(20)}`;
	expect(digestIn(`software:@acme/x@${sha1}`)).toBe(sha1);
	expect(digestIn(`x@${sha1}`)).toBeUndefined();
	expect(packageIn('package:npm/@acme/x@1.0')).toEqual({ name: '@acme/x', version: '1.0' });
	expect(packageIn('package:deb/x@')).toEqual({ name: 'x', version: '' });
	expect(packageIn('place:a@b/c/d/e')).toBeUndefined();
	expect(packageIn('@acme/log4j@2.17.0')).toEqual({ name: '@acme/log4j', version: '2.17.0' });
	expect(packageIn('CVE-2021-44228')).toBeUndefined();
	expect(packageIn(`app@${DIGEST}`)).toBeUndefined();
	expect(digestIn(`app@${DIGEST.toUpperCase()}`)).toBe(DIGEST);
	expect(shortDigest(DIGEST)).toBe('sha256:9f2c41ab9f2c…');
});
