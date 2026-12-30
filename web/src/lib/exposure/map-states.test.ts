// Story 6.10 (AC 3): the state in the accessible name of each node, on the maps of a vulnerability, a package, a piece of software and a place, before and after a cluster agent reports.
import { describe, expect, test } from 'vitest';
import {
	answerTo,
	at,
	CREATED,
	CVE,
	DIGEST,
	finding,
	neighboursIn,
	row
} from '../../routes/(app)/exposure/exposure-fixtures';
import type { SoftwareRow } from './answer';
import type { Answer } from './ask';
import { draw } from './drawing';
import { ids, isStop, type MapNode } from './map';
import { firstRows } from './map-rows';
import type { Neighbours } from './neighbours';

const UNKNOWN = 'We don’t know where it runs';
const STATES = ['deployed', 'not deployed', 'Not known yet if it is deployed', UNKNOWN];
const SEVERITIES = ['Critical', 'High', 'Medium', 'Low', 'Negligible', 'Not rated yet', 'Licences'];

const LOG4J = { name: 'log4j-core', version: '2.17.0', type: 'java-archive' };
const PACKAGES = [
	{ package: LOG4J, software: 60, findings: 1 },
	...Array.from({ length: 29 }, (_, n) => ({
		package: { name: 'openssl', version: `3.0.${n}`, type: 'deb' },
		software: 1,
		findings: 1
	}))
];
const FINDINGS = [
	finding('f1'),
	finding('f2', { vulnerability_id: 'CVE-2021-45046', severity: 'low', kev: false }),
	finding('f3', { vulnerability_id: 'GPL-3.0', severity: undefined, group: 'licence', kev: false })
];
const NO_AGENT = {
	deployed: undefined,
	not_deployed: undefined,
	places: undefined,
	copies: undefined
};

/** 60 pieces of software of which 25 are read, 40 of all deployed; more vulnerabilities, packages and places than are drawn. */
function fleet(text: string, kind: 'vulnerability' | 'package', known: boolean): Answer {
	const rows = Array.from({ length: 25 }, (_, n) =>
		row(n + 1, `app-${n + 1}`, {
			copies: known && n < 20 ? 2 : 0,
			packages: [{ package: LOG4J, findings: [at('f1')] }]
		})
	);
	return answerTo(text, {
		kind,
		rows,
		findings: FINDINGS,
		counts: {
			software: 60,
			packages: 30,
			vulnerabilities: 40,
			...(known ? { deployed: 40, not_deployed: 20, places: 40 } : NO_AGENT)
		},
		answer: { packages: PACKAGES }
	});
}

/** One piece of software with `places`, more packages than are drawn, and packages without a finding. */
function one(places: number, known: boolean): Answer {
	const software: SoftwareRow = row(1, 'payments-api', { copies: places && 2 });
	software.places = Array.from({ length: places }, (_, n) => ({
		...software.places[0],
		workload_name: `payments-api-${n}`
	}));
	software.software.package_count = 214;
	return answerTo(DIGEST, {
		kind: 'digest',
		rows: [software],
		findings: FINDINGS,
		counts: { packages: 30, vulnerabilities: 40, ...(known ? {} : NO_AGENT) },
		answer: { packages: PACKAGES }
	});
}

/** A workload with 40 copies and 30 pieces of software, of which 25 are read. */
function workload(): Answer {
	const [place] = row(1, 'web', { copies: 40 }).places;
	const rows = Array.from({ length: 25 }, (_, n) =>
		row(n + 1, `web-${n + 1}`, { copies: 1, places: [place] })
	);
	const counts = { software: 30, copies: 40, places: 1 };
	return answerTo(ids.place(place), { kind: 'place', rows, counts });
}

function nodesOf(answer: Answer, near: { packages?: Neighbours; copies?: Neighbours } = {}) {
	const clean = [{ name: 'left-pad', version: '1.0', type: 'npm' }];
	const rows = { ...firstRows(answer), clean };
	return draw({ answer, near, now: Date.parse(CREATED) }, rows).map.nodes;
}

const isGroup = ({ subject }: MapNode): boolean =>
	subject.kind === 'rest' ||
	(subject.kind === 'more' && ['vulnerabilities', 'packages'].includes(subject.opens));
const statesIn = ({ label }: MapNode, of: string[]) =>
	label.split(', ').filter((part) => of.includes(part));
/** "software: deployed", for each kind of node and each roll-up. */
const read = (nodes: MapNode[]) =>
	new Set(
		nodes
			.filter(isStop)
			.map((node) =>
				[
					node.subject.kind === 'more' ? `more ${node.subject.opens}` : node.subject.kind,
					statesIn(node, node.subject.kind === 'vulnerability' ? SEVERITIES : STATES).join(' + ')
				].join(': ')
			)
	);

const [KNOWN, BEFORE] = [true, false];
const software = one(30, KNOWN);
const small = one(1, KNOWN);
const place = workload();
const FOUND = ['vulnerability: Critical', 'vulnerability: Low', 'vulnerability: Licences'];
const GROUPS = ['more vulnerabilities: ', 'more packages: '];

const maps: [string, MapNode[], string[]][] = [
	...(['vulnerability', 'package'] as const).flatMap((kind): [string, MapNode[], string[]][] => {
		const text = kind === 'vulnerability' ? CVE : 'log4j-core@2.17.0';
		return [
			[
				`a ${kind}, after an agent`,
				nodesOf(fleet(text, kind, KNOWN)),
				[
					...FOUND,
					...GROUPS,
					'package: deployed',
					'package: Not known yet if it is deployed',
					'software: deployed',
					'software: not deployed',
					'more deployed: deployed',
					'more not_deployed: not deployed',
					'place: deployed',
					'more places: deployed'
				]
			],
			[
				`a ${kind}, before an agent`,
				nodesOf(fleet(text, kind, BEFORE)),
				[
					...FOUND,
					...GROUPS,
					`package: ${UNKNOWN}`,
					`software: ${UNKNOWN}`,
					`more not_deployed: ${UNKNOWN}`
				]
			]
		];
	}),
	[
		'a piece of software in 30 places',
		nodesOf(software),
		[
			...FOUND,
			...GROUPS,
			'package: deployed',
			'rest: ',
			'software: deployed',
			'place: deployed',
			'copies: deployed',
			'more places: deployed'
		]
	],
	[
		'a piece of software with its copies by name',
		nodesOf(small, { copies: neighboursIn(small, 'copies') }),
		[
			...FOUND,
			...GROUPS,
			'package: deployed',
			'rest: ',
			'software: deployed',
			'place: deployed',
			'copy: deployed'
		]
	],
	[
		'a piece of software that is not deployed',
		nodesOf(one(0, KNOWN)),
		[...FOUND, ...GROUPS, 'package: not deployed', 'rest: ', 'software: not deployed']
	],
	[
		'a piece of software, before an agent',
		nodesOf(one(0, BEFORE)),
		[...FOUND, ...GROUPS, `package: ${UNKNOWN}`, 'rest: ', `software: ${UNKNOWN}`]
	],
	[
		'a place',
		nodesOf(place, { copies: neighboursIn(place, 'copies') }),
		[
			'software: deployed',
			'more deployed: deployed',
			'place: deployed',
			'copy: deployed',
			'more copies: deployed'
		]
	]
];

describe('each node says its state', () => {
	test.each(maps)('the map of %s', (_, nodes, expected) => {
		expect([...read(nodes)].sort()).toEqual([...expected].sort());
		for (const node of nodes.filter((one) => isStop(one) && !isGroup(one))) {
			const of = node.subject.kind === 'vulnerability' ? SEVERITIES : STATES;
			expect(statesIn(node, of), node.label).toHaveLength(1);
		}
	});

	test('a package without a finding says it too', () => {
		const label = (known: boolean) =>
			nodesOf(one(known ? 1 : 0, known)).find(({ name }) => name === 'left-pad')?.label;
		expect(label(KNOWN)).toBe('left-pad 1.0, Package, No known findings, deployed');
		expect(label(BEFORE)).toBe(`left-pad 1.0, Package, No known findings, ${UNKNOWN}`);
	});

	test('a place, before an agent: nobody knows what runs there, so only a text says so', () => {
		const answer = answerTo('place:prod/shop/Deployment/web', {
			kind: 'place',
			rows: [],
			findings: [],
			counts: { packages: 0, ...NO_AGENT },
			answer: { packages: [] }
		});
		const nodes = nodesOf(answer);
		expect(nodes.map(({ label }) => label)).toEqual([UNKNOWN]);
		expect(nodes.some(isStop)).toBe(false);
	});
});
