// Story 6.6 (AC 2, 4): the map of a place around its workload: the software there on the left, its copies by name on the right.
import { expect, test } from 'vitest';
import {
	answerTo,
	copiesIn,
	neighboursIn,
	row
} from '../../routes/(app)/exposure/exposure-fixtures';
import { draw } from './drawing';
import { ids, type ExposureMap } from './map';
import { layoutOf } from './map-layout';
import { firstRows, opened } from './map-rows';

const web = row(1, 'web', { copies: 30 });
const proxy = { ...row(2, 'proxy', { copies: 1 }), digest: 'sha256:other', places: web.places };
const [place] = web.places;
const answer = answerTo(ids.place(place), {
	kind: 'place',
	rows: [web, proxy],
	counts: { copies: 30, places: 1 }
});
const near = { copies: neighboursIn(answer, 'copies') };
const names = (map: ExposureMap, tier: string) =>
	map.nodes.filter((one) => one.tier === tier).map(({ name }) => name);

test('the workload is the centre; 25 copies have their names and the others roll up', async () => {
	const first = draw({ answer, near, now: 0 }, firstRows(answer));
	expect(first.map.tiers.map(({ label }) => label)).toEqual(['Software · 2', 'web', 'Copies · 30']);
	expect(names(first.map, 'software')).toEqual(['web', 'proxy']);
	expect(names(first.map, 'copies')).toHaveLength(26);
	expect(names(first.map, 'copies').at(-1)).toBe('5 more');
	expect(first.selectedId).toBe(ids.place(place));
	expect(first.map.nodes.find(({ centre }) => centre)?.label).toBe(
		'prod-eu-west/payments/web, Where it runs, Centre of the map, deployed, 30 copies'
	);
	const more = await opened(
		answer,
		first.rows,
		'copies',
		() => Promise.reject(new Error('no page of the answer')),
		0,
		(tier, cursor) => Promise.resolve(neighboursIn(answer, tier, Number(cursor)))
	);
	const all = names(draw({ answer, near, now: 0 }, more).map, 'copies');
	expect(all).toEqual(copiesIn(answer).map(({ pod }) => pod));
});

test('without the names there is one node with their number', () => {
	const { map } = draw({ answer, near: {}, now: 0 }, firstRows(answer));
	expect(names(map, 'copies')).toEqual(['30 copies']);
});

test('the software is on the left of the centre, and the copies on the right', () => {
	const { map } = draw({ answer, near, now: 0 }, firstRows(answer));
	const { placed, columns } = layoutOf(map, 812, 800);
	expect(columns).toEqual({ software: 100, place: 406, copies: 530 });
	const software = placed.filter(({ node }) => node.tier === 'software');
	const centre = placed.find(({ node }) => node.centre);
	expect(centre?.cx).toBe(406);
	// The words of the software end before those of the centre.
	for (const one of software) expect(one.x + one.width).toBeLessThanOrEqual((centre?.x ?? 0) + 17);
	const middle = software.reduce((sum, one) => sum + one.cy, 0) / software.length;
	expect(middle).toBeCloseTo(centre?.cy ?? 0);
});

test('what is drawn a second time keeps its rows, so that the page can hold them', () => {
	const step = { text: 'log4j-core@2.17.0' };
	const first = draw({ answer, near, step, now: 0 }, firstRows(answer));
	expect(draw({ answer, near, step, now: 0 }, first.rows).rows).toBe(first.rows);
});
