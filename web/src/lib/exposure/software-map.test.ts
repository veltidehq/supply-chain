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
import { ids, isStop, type ExposureMap } from './map';
import { layoutOf } from './map-layout';
import { firstRows } from './map-rows';
import { softwareMap } from './software-map';

const NETTY = { name: 'netty-codec', version: '4.1.94', type: 'java-archive' };
const FINDINGS = [
	finding('c1'),
	finding('l1', { group: 'low', kev: false, vulnerability_id: 'CVE-2020-1', package: NETTY })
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
