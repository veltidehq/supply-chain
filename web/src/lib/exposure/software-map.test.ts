// Story 6.4 (AC 2, 3): the map of a fingerprint around its software: what is in it on the left, where it runs and its copies on the right.
import { describe, expect, test } from 'vitest';
import {
	answerTo,
	at,
	CREATED,
	DIGEST,
	finding,
	row,
	software
} from '../../routes/(app)/exposure/exposure-fixtures';
import type { SoftwareRow } from './answer';
import type { Drawn } from './answer-map';
import { ids, isStop, type ExposureMap } from './map';
import { layoutOf } from './map-layout';
import { firstRows } from './map-rows';
import { softwareMap } from './software-map';

const NETTY = { name: 'netty-codec', version: '4.1.94', type: 'java-archive' };
const FINDINGS = [
	finding('c1'),
	finding('l1', { severity: 'low', kev: false, vulnerability_id: 'CVE-2020-1', package: NETTY })
];
const PACKAGES = [
	{ package: FINDINGS[0].package, software: 1, findings: 1 },
	{ package: NETTY, software: 1, findings: 1 }
];

function draw(one: SoftwareRow, { findings = FINDINGS, packages = PACKAGES, counts = {} } = {}) {
	const answer = answerTo(DIGEST, {
		kind: 'digest',
		rows: [one],
		findings,
		counts,
		answer: { packages }
	});
	return softwareMap(answer, one, firstRows(answer), Date.parse(CREATED));
}
function payments(copies = 4, count: number | undefined = 214): SoftwareRow {
	const one = row(1, 'payments-api', { copies, findings: [at('c1')] });
	return { ...one, software: { ...one.software, package_count: count } };
}
const node = (map: ExposureMap, id: string) => map.nodes.find((one) => one.id === id);
const CENTRE = ids.software(software(1));

test('five tiers with counts; the packages without a finding are one group', () => {
	const map = draw(payments());
	expect(map.tiers.map(({ label }) => label)).toEqual([
		'Vulnerabilities · 2',
		'Packages · 214',
		'payments-api',
		'Where it runs · 1',
		'Copies · 4'
	]);
	expect(node(map, ids.rest)).toMatchObject({
		name: '212 more packages',
		label: '212 more packages, Package, No known findings'
	});
	expect(node(map, CENTRE)?.label).toBe(
		'payments-api 3.4.1, Software, Centre of the map, deployed, 4 copies'
	);
	expect(map.nodes.find(({ tier }) => tier === 'copies')?.name).toBe('4 copies');
	expect(map.edges.some(({ dashed }) => dashed)).toBe(false);
	// Two vulnerabilities, two packages and the group, one place, its copies.
	expect(map.edges).toHaveLength(7);
});

test('the centre is in the middle of the map', () => {
	const map = draw(payments());
	const layout = layoutOf(map, 812, 1_000);
	const centre = layout.placed.find(({ node: { id } }) => id === CENTRE);
	expect(centre?.cx).toBe(406);
	// What it contains is on the left, where it runs and its copies on the right.
	const across = (tier: string) => layout.placed.find(({ node }) => node.tier === tier)?.cx ?? NaN;
	const order = ['vulnerability', 'package', 'software', 'place', 'copies'].map(across);
	expect(order).toEqual([...order].sort((a, b) => a - b));
	expect(new Set(order).size).toBe(5);
	const ys = layout.placed.filter(({ node: { tier } }) => tier === 'package').map(({ cy }) => cy);
	expect(centre?.cy).toBe((ys[0] + ys[ys.length - 1]) / 2);
	expect(layout.placed.find(({ node: { tier } }) => tier === 'place')?.cy).toBe(centre?.cy);
});

describe('states', () => {
	test('not deployed: every line is dashed, and the place says when it last ran', () => {
		const map = draw(payments(0));
		expect(map.edges.every(({ dashed }) => dashed)).toBe(true);
		expect(node(map, ids.last(software(1)))?.name).toBe('Last deployed 12 days ago');
		expect(map.tiers.slice(3).map(({ label }) => label)).toEqual(['Where it runs', 'Copies']);
	});

	test('no agent: nothing is called deployed or not', () => {
		const counts = { deployed: undefined, not_deployed: undefined, places: undefined };
		const map = draw(payments(0), { counts });
		expect(map.edges.some(({ dashed }) => dashed)).toBe(false);
		expect(map.nodes.filter((one) => !isStop(one)).map(({ name }) => name)).toEqual([
			'We don’t know where it runs'
		]);
	});

	test('not checked: its state, and never "No known findings"', () => {
		const one = payments();
		one.software.state = 'waiting';
		const map = draw(one, { findings: [], packages: [] });
		expect(node(map, ids.rest)).toMatchObject({
			name: '214 packages',
			facts: [{ text: 'Not checked yet' }]
		});
		expect(node(map, CENTRE)?.label).toContain('Not checked yet');
		expect(JSON.stringify(map)).not.toContain('No known findings');
		expect(map.tiers[0].label).toBe('Vulnerabilities');
	});

	test('without a stored package list there is no group and no count', () => {
		const one = payments();
		delete one.software.package_count;
		const map = draw(one);
		expect(node(map, ids.rest)).toBeUndefined();
		expect(map.tiers[1].label).toBe('Packages');
	});
});

test('each tier rolls up above 25', () => {
	const packages = Array.from({ length: 30 }, (_, n) => ({
		package: { name: `p-${n}`, version: '1', type: 'npm' },
		software: 1,
		findings: 1
	}));
	const findings = packages
		.slice(0, 25)
		.map((one, n) => finding(`f${n}`, { vulnerability_id: `CVE-${n}`, package: one.package }));
	const one = payments();
	one.places = Array.from({ length: 27 }, (_, n) => ({ ...one.places[0], workload_name: `w${n}` }));
	const map = draw(one, { findings, packages, counts: { vulnerabilities: 31 } });
	expect(node(map, ids.more('vulnerabilities'))?.name).toBe('6 more');
	expect(node(map, ids.more('packages'))?.name).toBe('5 more');
	expect(node(map, ids.more('places'))?.name).toBe('2 more places');
	expect(node(map, ids.rest)?.name).toBe('184 more packages');
	expect(map.tiers[3].label).toBe('Where it runs · 27');
});

describe('the neighbours (Story 6.6)', () => {
	const copy = (pod: string, more = {}) => ({
		...payments().places[0],
		pod,
		container: 'app',
		...more
	});
	const drawWith = (one: SoftwareRow, more: Partial<Drawn>) => {
		const answer = answerTo(DIGEST, { kind: 'digest', rows: [one], findings: [FINDINGS[0]] });
		return softwareMap(answer, one, { ...firstRows(answer), ...more }, Date.parse(CREATED));
	};
	const pods = ['payments-api-7c9f', 'payments-api-4b21', 'payments-api-e08d', 'other'];
	const names = (map: ExposureMap) =>
		map.nodes.filter(({ tier }) => tier === 'copies').map(({ name }) => name);

	test('each copy has its name, of which the end tells it apart', () => {
		const map = drawWith(payments(), { copies: pods.map((pod) => copy(pod)) });
		expect(names(map)).toEqual(['…7c9f', '…4b21', '…e08d', 'other']);
		expect(map.rows).toBe(4);
		expect(map.nodes.find(({ name }) => name === '…7c9f')?.label).toBe(
			'payments-api-7c9f, Copies, app, prod-eu-west/payments/payments-api, deployed'
		);
		// The place stands in the middle of its copies.
		expect(map.nodes.find(({ tier }) => tier === 'place')?.row).toBe(1.5);
	});

	test('one node for each place: with more than 25 copies, and when not all names are read', () => {
		const many = Array.from({ length: 25 }, (_, n) => copy(`p-${n}`));
		expect(names(drawWith(payments(40), { copies: many }))).toEqual(['40 copies']);
		expect(names(drawWith(payments(), { copies: [copy(pods[0])] }))).toEqual(['4 copies']);
	});

	test('the exact number of packages wins over that of the SBOM, and opened ones leave the group', () => {
		const clean = [{ name: 'left-pad', version: '1.0', type: 'npm' }];
		const map = drawWith(payments(4, 300), { clean, cleanTotal: 212 });
		expect(map.tiers[1].label).toBe('Packages · 213');
		expect(node(map, ids.rest)?.name).toBe('211 more packages');
		expect(node(map, ids.package(clean[0]))?.facts).toEqual([{ text: 'No known findings' }]);
		expect(node(drawWith(payments(4, 1), { clean, cleanTotal: 1 }), ids.rest)).toBeUndefined();
	});

	test('a package whose finding is gone since the answer is on the map one time, with its finding', () => {
		// `drawWith` answers with log4j-core, which has a finding.
		const [entry] = answerTo(DIGEST, { kind: 'digest' }).packages;
		const map = drawWith(payments(4, 300), { clean: [entry.package], cleanTotal: 212 });
		const same = map.nodes.filter(({ id }) => id === ids.package(entry.package));
		expect(same).toHaveLength(1);
		expect(same[0].facts).not.toEqual([{ text: 'No known findings' }]);
	});
});
