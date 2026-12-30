// Story 6.4 (AC 1, 3): the map of an answer: its tiers and counts, the Not deployed band, the lines, the selected path and what a tier leaves out.
import { describe, expect, test } from 'vitest';
import {
	answerTo,
	at,
	CREATED,
	CVE,
	finding,
	row,
	software
} from '../../routes/(app)/exposure/exposure-fixtures';
import type { SoftwareRow } from './answer';
import { answerMap } from './answer-map';
import type { Answer } from './ask';
import { ids, pathOf, type ExposureMap } from './map';
import { firstRows } from './map-rows';

const NOW = Date.parse(CREATED);
const draw = (answer: Answer, more = {}) =>
	answerMap(answer, { ...firstRows(answer), ...more }, NOW);
const fleet = (deployed: number, not: number): SoftwareRow[] =>
	Array.from({ length: deployed + not }, (_, n) =>
		row(n + 1, `app-${n + 1}`, { copies: n < deployed ? 2 : 0 })
	);
const node = (map: ExposureMap, id: string) => map.nodes.find((one) => one.id === id);
const names = (map: ExposureMap, tier: string) =>
	map.nodes.filter((one) => one.tier === tier).map(({ name }) => name);
const edge = (map: ExposureMap, from: string, to: string) =>
	map.edges.find((one) => one.from === from && one.to === to);
const LOG4J = 'package:java-archive/log4j-core@2.17.0';
const VULNERABILITY = ids.vulnerability(CVE);
const app = (n: number) => ids.software(software(n));
const place = (over: object = {}) => ({ ...row(1, 'web', { copies: 1 }).places[0], ...over });

test('14 pieces of software, 9 deployed: four tiers with counts and the band under the rule', () => {
	const map = draw(answerTo(CVE, { rows: fleet(9, 5) }));
	expect(map.tiers.map(({ label }) => label)).toEqual([
		'Vulnerability · 1',
		'Package · 1',
		'Software · 14',
		'Where it runs · 9'
	]);
	expect(map.rule).toBe(9);
	expect(map.rows).toBe(14);
	const drawn = map.nodes.filter(({ tier }) => tier === 'software');
	expect(drawn.map(({ row, deployed }) => deployed === (row ?? 0) < 9)).not.toContain(false);
	expect(edge(map, LOG4J, app(1))?.dashed).toBe(false);
	expect(edge(map, LOG4J, app(10))?.dashed).toBe(true);
	expect(edge(map, app(10), ids.last(software(10)))?.dashed).toBe(true);
	expect(edge(map, VULNERABILITY, LOG4J)?.dashed).toBe(false);
	expect(node(map, ids.last(software(10)))?.name).toBe('Last deployed 12 days ago');
	expect(node(map, LOG4J)?.facts).toEqual([{ text: 'in 14' }]);
	expect(node(map, app(1))?.label).toBe('app-1 3.4.1, Software, deployed, 2 copies');
	expect(node(map, app(10))?.label).toBe(
		'app-10 3.4.1, Software, not deployed, Last deployed 12 days ago'
	);
	expect(node(map, VULNERABILITY)?.label).toBe(
		`${CVE}, Vulnerability, Critical, actively exploited, CVSS 9.8`
	);
});

test('a node shows the last part of a name; its label has all of it', () => {
	const map = draw(answerTo(CVE, { rows: [row(1, 'acme/team/payments-api', { copies: 1 })] }));
	expect(node(map, app(1))).toMatchObject({
		name: 'payments-api',
		version: '3.4.1',
		label: 'acme/team/payments-api 3.4.1, Software, deployed, 1 copy'
	});
});

test('the selected path leads to the node from the left, and on from it to the right', () => {
	const map = draw(answerTo(CVE, { rows: fleet(2, 1) }));
	const path = (id: string) => [...pathOf(map, id)].sort();
	const [first] = map.edges.filter(({ from }) => from === app(1));
	expect(path(app(1))).toEqual(
		[`${VULNERABILITY} ${LOG4J}`, `${LOG4J} ${app(1)}`, first.id].sort()
	);
	expect(path(VULNERABILITY)).toHaveLength(map.edges.length);
	expect(pathOf(map, undefined).size).toBe(0);
});

describe('a centre (Story 6.6)', () => {
	const centred = (answer: Answer, about: 'package' | 'vulnerability') =>
		answerMap(answer, firstRows(answer), NOW, about);

	test('a package is in the middle, with the software and the places on its right', () => {
		const map = centred(answerTo(LOG4J, { kind: 'package', rows: fleet(2, 1) }), 'package');
		expect(map.shape).toBe('package');
		expect(map.tiers.map(({ label }) => label)).toEqual([
			'Vulnerabilities · 1',
			'log4j-core',
			'Software · 3',
			'Where it runs · 2'
		]);
		expect(node(map, LOG4J)).toMatchObject({
			centre: true,
			facts: [{ text: 'Centre of the map' }, { text: 'in 3' }]
		});
		expect(map.rule).toBe(2);
		expect(map.nodes.filter(({ centre }) => centre)).toHaveLength(1);
	});

	test('a vulnerability keeps the four tiers, and the one of the key ID is the centre', () => {
		const findings = [finding('a', { vulnerability_id: 'CVE-1' }), finding('f1')];
		const map = centred(answerTo(CVE, { rows: fleet(1, 1), findings }), 'vulnerability');
		expect(map.shape).toBe('answer');
		expect(node(map, VULNERABILITY)?.centre).toBe(true);
		expect(node(map, ids.vulnerability('CVE-1'))?.centre).toBeUndefined();
		expect(node(map, VULNERABILITY)?.label).toMatch(/, Centre of the map$/);
	});

	test('the heavier path goes from the node that the reader came from through the centre', () => {
		const map = centred(answerTo(LOG4J, { kind: 'package', rows: fleet(2, 1) }), 'package');
		const path = (cameFrom?: string) => [...pathOf({ ...map, cameFrom }, LOG4J)].sort();
		expect(path()).toHaveLength(map.edges.length);
		// On its right: only the line to it, and what follows it.
		const [run] = map.edges.filter(({ from }) => from === app(1));
		expect(path(app(1))).toEqual([`${LOG4J} ${app(1)}`, run.id].sort());
		expect(path(run.to)).toEqual([`${LOG4J} ${app(1)}`, run.id].sort());
		// On its left: what leads to it, and everything after it.
		expect(path(VULNERABILITY)).toHaveLength(map.edges.length);
		// Another selected node keeps its own path.
		expect(pathOf({ ...map, cameFrom: app(1) }, app(2))).toEqual(pathOf(map, app(2)));
	});

	test('a node that must be there is drawn beyond the limit of its tier', () => {
		const answer = answerTo('openssl@3.x', { kind: 'package', rows: fleet(1, 0) });
		answer.packages = Array.from({ length: 40 }, (_, n) => ({
			package: { name: 'openssl', version: `3.0.${n}`, type: 'deb' },
			software: 1,
			findings: 0
		}));
		answer.counts.packages = 40;
		const last = ids.package(answer.packages[39].package);
		expect(node(draw(answer), last)).toBeUndefined();
		expect(node(draw(answer, { must: new Set([last]) }), last)).toBeDefined();
	});
});

describe('what a tier leaves out', () => {
	const cut = (deployed: number, not: number) => {
		const all = fleet(deployed, not);
		const counts = { software: all.length, deployed, not_deployed: not, places: deployed };
		const answer = answerTo(CVE, { rows: all.slice(0, 25), counts });
		answer.packages[0].software = all.length;
		return draw(answer);
	};

	test('60 pieces of software, 3 deployed: 35 more in the Not deployed band', () => {
		const map = cut(3, 57);
		expect(node(map, ids.more('not_deployed'))).toMatchObject({
			name: '35 more',
			label: '35 more, Software, not deployed'
		});
		expect(node(map, ids.more('deployed'))).toBeUndefined();
		expect(names(map, 'software')).toHaveLength(26);
	});

	test('40 deployed, 20 not: a roll-up in each band, and one for the places', () => {
		const map = cut(40, 20);
		const [above, below] = [node(map, ids.more('deployed')), node(map, ids.more('not_deployed'))];
		expect([above?.name, below?.name]).toEqual(['15 more', '20 more']);
		expect(above?.row).toBeLessThan(map.rule ?? 0);
		expect(below?.row).toBeGreaterThanOrEqual(map.rule ?? Infinity);
		// All of it has the package, so both lines are true.
		expect(edge(map, LOG4J, ids.more('deployed'))?.dashed).toBe(false);
		expect(edge(map, ids.more('deployed'), ids.more('places'))).toBeDefined();
		expect(node(map, ids.more('places'))?.label).toBe('15 more places, Where it runs, deployed');
		// Software that is not drawn can run there too, so the node gives no number of copies.
		const [first] = map.nodes.filter(({ subject }) => subject.kind === 'place');
		expect([first.facts, first.label]).toEqual([
			[{ text: 'app-1' }],
			'prod-eu-west/payments/app-1, Where it runs, deployed'
		]);
	});

	test('a line into a band that is not drawn stands only when the numbers prove it', () => {
		const answer = answerTo(CVE, {
			rows: fleet(40, 20).slice(0, 25),
			counts: { software: 60, deployed: 40, not_deployed: 20 }
		});
		answer.packages[0].software = 30;
		const map = draw(answer);
		expect(edge(map, LOG4J, ids.more('deployed'))).toBeUndefined();
		expect(edge(map, LOG4J, ids.more('not_deployed'))).toBeUndefined();
	});

	test('30 places at one software: each software keeps its first place, and the rest rolls up', () => {
		const many = row(1, 'web', { copies: 1 });
		many.places = Array.from({ length: 30 }, (_, n) => place({ workload_name: `w${n}` }));
		const map = draw(answerTo(CVE, { rows: [many, row(2, 'api', { copies: 1 })] }));
		expect(node(map, ids.more('places'))?.name).toBe('6 more places');
		expect(names(map, 'place')).toHaveLength(26);
		expect(edge(map, app(2), ids.place(row(2, 'api', { copies: 1 }).places[0]))).toBeDefined();
		expect(edge(map, app(1), ids.more('places'))).toBeDefined();
		expect(map.tiers[3].label).toBe('Where it runs · 31');
	});

	test('packages: those of drawn software come first, and a vulnerability of a hidden one keeps a line', () => {
		const answer = answerTo(CVE, { counts: { packages: 31 } });
		const extra = (n: number) => ({
			package: { name: `a-${n}`, version: '1', type: 'npm' },
			software: 1,
			findings: 1
		});
		answer.packages = [...Array.from({ length: 30 }, (_, n) => extra(n)), ...answer.packages];
		const hidden = finding('h', { vulnerability_id: 'CVE-1', package: extra(29).package });
		const map = draw(answer, { findings: [finding('f1'), hidden] });
		expect(names(map, 'package')[0]).toBe('log4j-core');
		expect(node(map, ids.more('packages'))?.name).toBe('6 more');
		expect(edge(map, ids.vulnerability('CVE-1'), ids.more('packages'))).toBeDefined();
	});
});

test('two pieces of software in one workload: one node, two lines, and the copies of both', () => {
	const [one, two] = [row(1, 'web', { copies: 2 }), row(2, 'proxy', { copies: 3 })];
	two.places = [{ ...one.places[0], copies: 3 }];
	const shared = ids.place(one.places[0]);
	const copies = (rows: SoftwareRow[]) => node(draw(answerTo(CVE, { rows })), shared)?.facts;
	const map = draw(answerTo(CVE, { rows: [one, two] }));
	expect(names(map, 'place')).toHaveLength(1);
	expect(map.edges.filter(({ to }) => to === shared)).toHaveLength(2);
	// The same fingerprint is the same containers; another one has its own.
	expect(copies([one, { ...two, places: one.places }])).toEqual([{ text: 'web · 2 copies' }]);
	expect(copies([one, { ...two, digest: 'sha256:other' }])).toEqual([{ text: 'web · 5 copies' }]);
});

test('before an agent reports there is no band and no place', () => {
	const counts = { deployed: undefined, not_deployed: undefined, places: undefined };
	const map = draw(answerTo(CVE, { rows: fleet(0, 2), counts }));
	expect(map.rule).toBeUndefined();
	expect(names(map, 'place')).toEqual(['We don’t know where it runs']);
	expect(map.tiers[3].label).toBe('Where it runs');
	expect(map.edges.some(({ dashed }) => dashed)).toBe(false);
	expect(node(map, app(1))?.label).toBe('app-1 3.4.1, Software, We don’t know where it runs');
	expect(JSON.stringify(map)).not.toMatch(/deployed"?:(?:true|false)|not deployed/i);
});

test('before an agent reports a roll-up says that nobody knows where it runs', () => {
	const counts = { software: 60, deployed: undefined, not_deployed: undefined, places: undefined };
	const map = draw(answerTo(CVE, { rows: fleet(0, 25), counts }));
	expect(node(map, ids.more('not_deployed'))).toMatchObject({
		label: '35 more, Software, We don’t know where it runs',
		facts: []
	});
	expect(node(map, LOG4J)?.label).toMatch(/, We don’t know where it runs$/);
});

describe('packages and vulnerabilities', () => {
	const versions = (count: number) =>
		Array.from({ length: count }, (_, n) => ({
			package: { name: 'openssl', version: `3.0.${n}`, type: 'deb' },
			software: 1,
			findings: 1
		}));

	test('one CVE in 40 versions has a line to each package, although 25 findings are read', () => {
		const packages = versions(40);
		const answer = answerTo(CVE, {
			rows: [
				row(1, 'app', { packages: [{ package: packages[39].package, findings: [at('f39')] }] })
			],
			findings: packages.slice(0, 25).map((one, n) => finding(`f${n}`, { package: one.package })),
			counts: { packages: 40, findings: 40, vulnerabilities: 1 },
			answer: { packages }
		});
		const map = draw(answer, { packages: 50 });
		expect(map.edges.filter(({ from }) => from === VULNERABILITY)).toHaveLength(40);
		// With a second vulnerability, the drawn software still says which one it has.
		answer.counts.vulnerabilities = 2;
		const two = draw(answer, { packages: 50 });
		expect(edge(two, VULNERABILITY, ids.package(packages[39].package))).toBeDefined();
		expect(two.edges.filter(({ from }) => from === VULNERABILITY)).toHaveLength(26);
	});

	test('software that comes later moves no drawn package out', () => {
		const packages = versions(30);
		const rows = packages.map((one, n) =>
			row(n + 1, `app-${n}`, { packages: [{ package: one.package, findings: [at(`f${n}`)] }] })
		);
		const answer = answerTo(CVE, { rows, counts: { packages: 30 }, answer: { packages } });
		const drawn = (software: SoftwareRow[]) => names(draw(answer, { software }), 'package').length;
		const has = (map: ExposureMap, n: number) => node(map, ids.package(packages[n].package));
		const [last, others] = [rows[29], rows.slice(0, 29)];
		expect(drawn([last, ...others])).toBe(26);
		expect(has(draw(answer, { software: [last] }), 29)).toBeDefined();
		expect(has(draw(answer, { software: [last, ...others] }), 29)).toBeDefined();
	});

	test('the score of a vulnerability goes with its severity', () => {
		const cvss = (base_score: number) => ({
			details: { aliases: [CVE], cvss: [{ ...finding('x').details!.cvss![0], base_score }] }
		});
		const findings = [finding('l', { severity: 'low', ...cvss(3.1) }), finding('c', cvss(9.1))];
		const [one] = draw(answerTo(CVE, { findings })).nodes;
		expect([one.severity, one.facts]).toEqual(['critical', [{ text: 'CVSS 9.1' }]]);
	});

	test('a package without a finding says so only when all drawn software is checked', () => {
		const bare = [row(1, 'app', { findings: [] }), row(2, 'other', { findings: [] })];
		const answer = answerTo('log4j-core@2.17.0', { kind: 'package', rows: bare, findings: [] });
		const map = draw(answer);
		expect(names(map, 'vulnerability')).toEqual([]);
		expect(map.tiers[0].label).toBe('Vulnerability');
		expect(node(map, LOG4J)?.facts).toEqual([{ text: 'in 2 · No known findings' }]);
		bare[1].software.state = 'waiting';
		expect(node(draw(answer), LOG4J)?.facts).toEqual([{ text: 'in 2' }]);
	});

	test('one CVE on three versions is one vulnerability and three packages', () => {
		const versions = ['2.14.1', '2.15.0', '2.16.0'].map((version) => ({
			name: 'log4j-core',
			version,
			type: 'java-archive'
		}));
		const rows = versions.map((one, n) =>
			row(n + 1, `app-${n}`, {
				copies: n === 0 ? 1 : 0,
				packages: [{ package: one, findings: [at(`f${n}`)] }]
			})
		);
		const findings = versions.map((one, n) => finding(`f${n}`, { package: one }));
		const answer = answerTo('log4j-core@2.x', {
			kind: 'package',
			rows,
			findings,
			counts: { packages: 3 },
			answer: { packages: versions.map((one) => ({ package: one, software: 1, findings: 1 })) }
		});
		const map = draw(answer);
		expect(names(map, 'vulnerability')).toEqual([CVE]);
		expect(names(map, 'package')).toHaveLength(3);
		// Only the first version runs; while deployed software is not drawn, nobody knows.
		const lines = (one: ExposureMap) =>
			one.edges.filter(({ from }) => from === VULNERABILITY).map(({ dashed }) => dashed);
		expect(lines(map)).toEqual([false, true, true]);
		expect(node(map, ids.package(versions[1]))?.label).toMatch(/, not deployed$/);
		answer.counts.deployed = 2;
		const cut = draw(answer);
		expect(lines(cut)).toEqual([false, false, false]);
		// The two of the software that does not run can be in the software that is not drawn (Story 6.8).
		const states = versions.map((one) => node(cut, ids.package(one))?.label.split(', ').at(-1));
		const undecided = 'Not known yet if it is deployed';
		expect(states).toEqual(['deployed', undecided, undecided]);
	});
});
