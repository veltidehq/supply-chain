// Story 6.6 (AC 2, 3): the exact forms of a node, what a click asks, which node a step names, and the words of a step.
import { describe, expect, test } from 'vitest';
import {
	answerTo,
	at,
	CVE,
	DIGEST,
	finding,
	row
} from '../../routes/(app)/exposure/exposure-fixtures';
import {
	formIn,
	isAbout,
	isLater,
	namesFinding,
	namesPackage,
	names,
	questionOf,
	stepWords
} from './centre';
import { draw } from './drawing';
import { ids, type ExposureMap, type MapNode } from './map';
import { firstRows } from './map-rows';

const SOFTWARE = `software:acme/payments-api@${DIGEST}`;
const LOG4J = 'package:java-archive/log4j-core@2.17.0';
const PLACE = 'place:prod-eu-west/payments/workload/acme/payments-api';

const mapOf = (answer = answerTo(CVE), step?: string): ExposureMap =>
	draw({ answer, near: {}, now: 0, step: step ? { text: step } : undefined }, firstRows(answer))
		.map;
const nodeIn = (map: ExposureMap, id: string): MapNode => {
	const found = map.nodes.find((node) => node.id === id);
	if (!found) throw new Error(`no ${id}`);
	return found;
};

test.each([
	[SOFTWARE, { kind: 'software', name: 'acme/payments-api', digest: DIGEST }],
	['package:npm/@acme/x@1.0', { kind: 'package', type: 'npm', text: '@acme/x@1.0' }],
	['package:deb/x@', { kind: 'package', type: 'deb', text: 'x@' }],
	[`vulnerability:${CVE}`, { kind: 'vulnerability', id: CVE }],
	[
		'place:eu/prod/shop/Deployment/web',
		{
			kind: 'place',
			cluster: 'eu/prod',
			namespace: 'shop',
			workloadKind: 'Deployment',
			workload: 'web'
		}
	],
	['place:prod', undefined],
	['package:npm/@acme', undefined],
	['software:app@1.0', undefined],
	['log4j-core@2.17.0', undefined],
	[DIGEST, undefined]
])('%s has the form of its node', (text, form) => {
	expect(formIn(text)).toEqual(form);
});

test('a click asks the node, and a roll-up, text and a licence ask nothing', () => {
	const map = mapOf(answerTo(CVE, { rows: [row(1, 'acme/payments-api', { copies: 4 })] }));
	const asked = map.nodes.map(questionOf);
	expect(asked).toEqual([
		`vulnerability:${CVE}`,
		LOG4J,
		SOFTWARE,
		'place:prod-eu-west/payments/workload/acme/payments-api'
	]);
	const licence = answerTo('x@1', {
		kind: 'package',
		findings: [finding('l', { group: 'licence', severity: undefined, kev: false })]
	});
	expect(questionOf(mapOf(licence).nodes[0])).toBeUndefined();
	const cut = mapOf(answerTo(CVE, { counts: { software: 60, not_deployed: 59 } }));
	expect(questionOf(nodeIn(cut, ids.more('not_deployed')))).toBeUndefined();
});

test('the node that the answer is about does not ask again', () => {
	const about = (answer: ReturnType<typeof answerTo>) =>
		mapOf(answer)
			.nodes.filter((node) => isAbout(answer, node))
			.map(({ id }) => id);
	expect(about(answerTo(CVE))).toEqual([ids.vulnerability(CVE)]);
	expect(about(answerTo('log4j-core@2.17.0', { kind: 'package' }))).toEqual([LOG4J]);
	const two = answerTo('log4j-core@2.x', { kind: 'package' });
	two.packages.push({
		package: { name: 'b', version: '1', type: 'npm' },
		software: 1,
		findings: 0
	});
	expect(about(two)).toEqual([]);
	const inside = answerTo(DIGEST, { kind: 'digest' });
	expect(about(inside)).toEqual([ids.software(inside.software.items[0].software.id)]);
	const [first] = answerTo(CVE).software.items;
	const place = ids.place(first.places[0]);
	const there = answerTo(place, { kind: 'place', rows: [first] });
	expect(about(there)).toEqual([place, ids.copies(first.places[0])]);
});

describe('what a step names', () => {
	const entry = (version: string, type = 'java-archive', name = 'log4j-core') => ({
		name,
		version,
		type
	});
	test.each([
		[LOG4J, entry('2.17.0'), true],
		[LOG4J, entry('2.17.0', 'npm'), false],
		[LOG4J, entry('v2.17.0'), false],
		['Log4j-Core@2.17.0', entry('2.17.0', 'npm'), true],
		['log4j-core@v2.17.0', entry('2.17.0'), true],
		['log4j-core@2.17.0', entry('1:2.17.0'), true],
		['log4j-core@2.17.x', entry('2.17.1'), true],
		['log4j-core@2.17.x', entry('2.171'), false],
		[CVE, entry('2.17.0'), false]
	])('%s and a package %o', (text, one, expected) => {
		expect(namesPackage(text, one)).toBe(expected);
	});

	test('a vulnerability by any of its IDs, and no other node', () => {
		const one = finding('f', { details: { aliases: [CVE, 'GHSA-jfh8-c2jp-5v3q'] } });
		for (const text of [CVE, 'cve-2021-44228', 'vulnerability:GHSA-jfh8-c2jp-5v3q'])
			expect(namesFinding(text, one), text).toBe(true);
		for (const text of ['CVE-2021-1', LOG4J, DIGEST, SOFTWARE])
			expect(namesFinding(text, one), text).toBe(false);
	});

	test('one node is marked, and never one that the answer does not have', () => {
		const answer = answerTo(CVE);
		const marked = (step: string) => {
			const map = mapOf(answer, step);
			const nodes = map.nodes.filter(({ cameFrom }) => cameFrom);
			expect(nodes.map(({ id }) => id)).toEqual(map.cameFrom ? [map.cameFrom] : []);
			return map.cameFrom;
		};
		expect(marked('log4j-core@2.17.0')).toBe(LOG4J);
		expect(marked(LOG4J)).toBe(LOG4J);
		const [first] = answer.software.items;
		expect(marked(ids.place(first.places[0]))).toBe(ids.place(first.places[0]));
		// Both pieces of software have the digest: the first gets it.
		expect(marked(DIGEST)).toBe(ids.software(first.software.id));
		expect(marked('package:npm/gone@1')).toBeUndefined();
		expect(marked(SOFTWARE)).toBeUndefined();
		expect(nodeIn(mapOf(answer, LOG4J), LOG4J).label).toMatch(/, Came from here$/);
	});

	test('on a piece of software, a package without a finding marks the group of the others', () => {
		const one = row(1, 'payments-api', { copies: 1, findings: [at('f1')] });
		one.software.package_count = 214;
		const inside = answerTo(DIGEST, { kind: 'digest', rows: [one] });
		expect(mapOf(inside, 'package:npm/left-pad@1.0').cameFrom).toBe(ids.rest);
		expect(mapOf(inside, LOG4J).cameFrom).toBe(LOG4J);
		// Back from it selects the group too, and not the centre.
		const back = (node: string) =>
			draw({ answer: inside, near: {}, now: 0, node: { text: node } }, firstRows(inside))
				.selectedId;
		expect(back('package:npm/left-pad@1.0')).toBe(ids.rest);
		expect(back(LOG4J)).toBe(LOG4J);
		expect(mapOf(inside, 'vulnerability:CVE-1').cameFrom).toBeUndefined();
	});
});

test('only a node that a later page can have is asked for', () => {
	const cut = answerTo(CVE);
	cut.software.page.next_cursor = '25';
	cut.findings.page.next_cursor = '25';
	const [first] = cut.software.items;
	expect(isLater(cut, SOFTWARE)).toBe(true);
	expect(isLater(cut, `software:payments-api@${DIGEST}`)).toBe(false);
	expect(isLater(cut, ids.place(first.places[0]))).toBe(false);
	expect(isLater(cut, PLACE)).toBe(true);
	expect(isLater(cut, 'vulnerability:CVE-1')).toBe(true);
	expect(isLater(cut, CVE)).toBe(false);
	// An answer has all of its packages.
	expect(isLater(cut, 'package:npm/x@1')).toBe(false);
	expect(isLater(answerTo(CVE), SOFTWARE)).toBe(false);
});

test('a step has its version while its answer is known, else what its text says', () => {
	const answer = answerTo(SOFTWARE, { kind: 'digest', rows: [row(1, 'acme/payments-api')] });
	expect(stepWords(SOFTWARE, answer)).toEqual({ name: 'payments-api', version: '3.4.1' });
	expect(stepWords(SOFTWARE)).toEqual({ name: 'payments-api', version: 'sha256:9f2c41…' });
	expect(stepWords(DIGEST)).toEqual({ name: 'sha256:9f2c41…' });
	expect(stepWords('log4j-core@2.17.0')).toEqual({ name: 'log4j-core', version: '2.17.0' });
	expect(stepWords(LOG4J)).toMatchObject({ name: 'log4j-core', version: '2.17.0' });
	expect(stepWords(`vulnerability:${CVE}`)).toEqual({ name: CVE });
	expect(stepWords('place:prod/shop/Deployment/web')).toEqual({ name: 'prod/shop/web' });
	expect(
		names(DIGEST, nodeIn(mapOf(answer), ids.software(answer.software.items[0].software.id)))
	).toBe(true);
});

test('a typed step names a package as the server does: Python names in any form, a range without the epoch', () => {
	const of = (name: string, version: string, type = 'rpm') => ({ name, version, type });
	for (const [text, one, expected] of [
		['typing_extensions@4.1', of('typing-extensions', '4.1', 'python'), true],
		['zope.interface@5.0', of('zope-interface', '5.0', 'python'), true],
		['typing_extensions@4.1', of('typing-extensions', '4.1', 'npm'), false],
		['openssl@1:3.x', of('openssl', '1:3.0.7'), true],
		['openssl@3.x', of('openssl', '1:3.0.7'), true],
		['openssl@1.x', of('openssl', '1:3.0.7'), false]
	] as const)
		expect(namesPackage(text, one), `${text} ${one.name} ${one.type}`).toBe(expected);
});

test('the node that the reader came from is drawn and marked, also when it is of a later page', () => {
	const cut = answerTo(CVE, { counts: { software: 60, not_deployed: 59 } });
	cut.software.page = { total: 60, next_cursor: '25' };
	const text = `software:far@${DIGEST}`;
	const marked = (found?: ReturnType<typeof answerTo>) =>
		draw({ answer: cut, near: {}, now: 0, step: { text, found } }, firstRows(cut)).map.nodes.filter(
			({ cameFrom }) => cameFrom
		);
	expect(marked(answerTo(CVE, { rows: [row(40, 'far')] })).map(({ name }) => name)).toEqual([
		'far'
	]);
	// The read failed: the map is there without the marker.
	expect(marked()).toEqual([]);
});
