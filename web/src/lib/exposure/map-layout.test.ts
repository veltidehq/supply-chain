// Story 6.4 (AC 1, 3, 4): where the nodes stand, the first screen of a tall map, the zoom, the view of a focused node and the arrow keys.
import { describe, expect, test } from 'vitest';
import {
	answerTo,
	CREATED,
	CVE,
	row,
	software
} from '../../routes/(app)/exposure/exposure-fixtures';
import { answerMap } from './answer-map';
import { ids } from './map';
import {
	edgePath,
	firstView,
	firstZoom,
	fit,
	layoutOf,
	neighbour,
	paneHeight,
	reveal,
	spread,
	ZOOM,
	zoomBy
} from './map-layout';
import { firstRows } from './map-rows';

function map(deployed: number, not: number) {
	const rows = Array.from({ length: deployed + not }, (_, n) =>
		row(n + 1, `app-${n + 1}`, { copies: n < deployed ? 1 : 0 })
	);
	const answer = answerTo(CVE, { rows });
	return answerMap(answer, firstRows(answer), Date.parse(CREATED));
}
const LOG4J = 'package:java-archive/log4j-core@2.17.0';
const app = (n: number) => ids.software(software(n));

describe('spread', () => {
	test('moves as little as keeps the gap, around the middle of what is too close', () => {
		expect(spread([100, 100, 100], 50, 0, 500)).toEqual([50, 100, 150]);
		expect(spread([10, 300], 50, 0, 500)).toEqual([10, 300]);
	});
	test('stays inside when it fits, and starts at the top when it does not', () => {
		expect(spread([0, 0], 50, 0, 500)).toEqual([0, 50]);
		expect(spread([500, 500], 50, 0, 500)).toEqual([450, 500]);
		expect(spread([100, 100, 100, 100], 50, 0, 100)).toEqual([25, 75, 125, 175]);
		expect(spread([0, 0, 0, 0], 50, 0, 100)).toEqual([0, 50, 100, 150]);
	});
});

describe('the layout', () => {
	test('the columns of the mock, wider when there is room', () => {
		expect(layoutOf(map(2, 1), 600, 900).columns).toEqual({
			vulnerability: 36,
			package: 248,
			software: 448,
			place: 624
		});
		expect(layoutOf(map(2, 1), 1_624, 900).columns.package).toBe(496);
	});

	test('no two nodes of a tier overlap, and the rule stands between the bands', () => {
		const layout = layoutOf(map(9, 5), 812, 900);
		for (const tier of ['software', 'place'] as const) {
			const boxes = layout.placed.filter(({ node }) => node.tier === tier);
			boxes.slice(1).forEach((one, at) => {
				expect(one.y).toBeGreaterThanOrEqual(boxes[at].y + boxes[at].height);
			});
		}
		const at = (n: number) => layout.placed.find(({ node }) => node.id === app(n))?.cy ?? 0;
		expect(layout.rule).toBeGreaterThan(at(9));
		expect(layout.rule).toBeLessThan(at(10));
	});

	test('the vulnerability and the package of a tall map are in its first screen', () => {
		const layout = layoutOf(map(20, 5), 812, 800);
		const pane = paneHeight(layout, 812, 800);
		expect(pane).toBe(560);
		expect(layout.height).toBeGreaterThan(2 * pane);
		for (const { node, y, height } of layout.placed)
			if (node.tier === 'vulnerability' || node.tier === 'package')
				expect(y + height).toBeLessThanOrEqual(pane);
	});

	test('the pane is as high as the map, and at most 70% of the window', () => {
		const small = layoutOf(map(2, 0), 812, 900);
		expect(paneHeight(small, 812, 900)).toBe(Math.round(small.height));
		expect(paneHeight(layoutOf(map(20, 0), 812, 500), 812, 500)).toBe(350);
	});
});

test('a line is level under the words of its node, then a curve', () => {
	expect(edgePath({ x: 36, y: 10 }, { x: 248, y: 90 })).toBe('m36 10h156c28 0 28 80 56 80');
});

describe('the view', () => {
	const pane = { width: 800, height: 400 };
	test('the first zoom shrinks to the width, but not below 0.8', () => {
		expect(firstZoom(1_000)).toBe(1);
		expect(firstZoom(730.8)).toBeCloseTo(0.9);
		expect(firstZoom(300)).toBe(0.8);
	});
	test('+ and − keep the middle where it is and stop at their limits', () => {
		const view = zoomBy({ x: 0, y: 0, zoom: 1 }, 2, pane);
		expect(view).toEqual({ x: -400, y: -200, zoom: 2 });
		expect(zoomBy(view, 2, pane)).toEqual(view);
		expect(zoomBy(view, 0.001, pane).zoom).toBe(ZOOM.min);
	});
	test('Fit shows the whole map', () => {
		expect(fit({ width: 800, height: 1_600 }, pane)).toEqual({ x: 300, y: 0, zoom: 0.25 });
		expect(fit({ width: 400, height: 200 }, pane)).toEqual({ x: 200, y: 100, zoom: 1 });
		// Also one that − does not reach; − then leaves it there.
		const small = fit({ width: 800, height: 4_000 }, pane);
		expect(small.zoom).toBe(0.1);
		expect(zoomBy(small, 0.5, pane).zoom).toBe(0.1);
	});
	test('a node out of sight comes into view, and one in sight moves nothing', () => {
		const layout = layoutOf(map(20, 0), 812, 800);
		const view = firstView(812);
		const [first, last] = [app(1), app(20)].map((id) =>
			layout.placed.find(({ node }) => node.id === id)!
		);
		expect(reveal(view, first, { width: 812, height: 560 })).toBe(view);
		const moved = reveal(view, last, { width: 812, height: 560 });
		expect(moved.x).toBe(0);
		expect((last.y + last.height) * moved.zoom + moved.y).toBeCloseTo(556);
	});
});

test('↑ and ↓ stay in the tier, ← and → follow a line, and text is no stop', () => {
	const one = map(2, 1);
	const layout = layoutOf(one, 812, 900);
	const go = (id: string, key: string) => neighbour(layout, one, id, key);
	expect(go(app(1), 'ArrowDown')).toBe(app(2));
	expect(go(app(3), 'ArrowDown')).toBeUndefined();
	expect(go(app(2), 'ArrowUp')).toBe(app(1));
	expect(go(app(1), 'ArrowLeft')).toBe(LOG4J);
	expect(go(LOG4J, 'ArrowLeft')).toBe(ids.vulnerability(CVE));
	expect(go(app(1), 'ArrowRight')).toMatch(/^place:/);
	expect(go(app(3), 'ArrowRight')).toBeUndefined();
	expect(go(LOG4J, 'ArrowRight')).toMatch(/^software:/);
	expect(go(app(1), 'Home')).toBeUndefined();
});

test('a centre has room for its ring and its words, and a vulnerability stays in the first column', () => {
	const rows = [row(1, 'app', { copies: 1 })];
	const answer = answerTo(CVE, { rows });
	const about = (of: 'package' | 'vulnerability') =>
		layoutOf(answerMap(answer, firstRows(answer), Date.parse(CREATED), of), 812, 900);
	const centre = (of: 'package' | 'vulnerability') =>
		about(of).placed.find(({ node }) => node.centre);
	expect(about('package').columns).toEqual({
		vulnerability: 36,
		package: 406,
		software: 516,
		place: 676
	});
	expect(centre('package')?.cx).toBe(406);
	expect(about('vulnerability').columns).toEqual(layoutOf(map(1, 0), 812, 900).columns);
	const first = centre('vulnerability');
	expect(first?.cx).toBe(36);
	expect(first?.x).toBeGreaterThanOrEqual(0);
	for (const of of ['package', 'vulnerability'] as const) {
		const one = centre(of);
		expect(one && one.y >= 0 && one.y + one.height <= about(of).height).toBe(true);
	}
});
