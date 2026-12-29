// Where the nodes of the Exposure map stand, and its zoom and keys (UX-DR23, UX-DR34). Pure: pixels of the map at zoom 1, and a viewport over them.
import { isStop, TIERS, type ExposureMap, type MapNode, type Shape, type Tier } from './map';

export type Viewport = { x: number; y: number; zoom: number };
export type Size = { width: number; height: number };
export type Placed = {
	node: MapNode;
	/** The middle of its circle. */
	cx: number;
	cy: number;
	/** Its box. */
	x: number;
	y: number;
	width: number;
	height: number;
};
export type Layout = Size & {
	/** Tier by tier, each from top to bottom: the order of `Tab`. */
	placed: Placed[];
	columns: Partial<Record<Tier, number>>;
	/** The height of the "Not deployed" rule. */
	rule?: number;
};

export const MAP_WIDTH = 812;
type Columns = Partial<Record<Tier, number>>;
/** The centre of a map is in the middle of it; a vulnerability stays first in the four tiers. */
const COLUMNS: Record<Shape, Columns> = {
	answer: { vulnerability: 36, package: 248, software: 448, place: 624 },
	software: { vulnerability: 36, package: 198, software: 406, place: 516, copies: 724 },
	package: { vulnerability: 36, package: 406, software: 516, place: 676 },
	place: { software: 100, place: 406, copies: 530 }
};
const ROW = 56;
/** A vulnerability has three lines under its name. */
const TALL = 92;
/** The room of the "Not deployed" rule and its words. */
const BAND = 28;
const HALF = ROW / 2;
/** From a circle to the left edge of its box. */
const LEFT = 18;
const BOX = 48;
export const CENTRE_RING = 28;

const MAX_PANE = 560;
const MAX_PART = 0.7;
/** The first zoom is never below this. */
const FIRST = 0.8;
export const ZOOM = { min: 0.2, max: 2, step: 1.25 } as const;

const clamp = (value: number, low: number, high: number) => Math.min(high, Math.max(low, value));
const mean = (values: number[]) => values.reduce((sum, one) => sum + one, 0) / values.length;

/** `targets`, in their order, moved as little as gives each `gap` to the next one, and inside `low` to `high` when they fit there. */
export function spread(targets: number[], gap: number, low: number, high: number): number[] {
	// Without the gaps this is the closest order that never falls: neighbours that do become one block.
	const blocks: { sum: number; count: number }[] = [];
	targets.forEach((target, at) => {
		blocks.push({ sum: target - at * gap, count: 1 });
		for (;;) {
			const [a, b] = blocks.slice(-2);
			if (!b || a.sum / a.count <= b.sum / b.count) break;
			blocks.splice(-2, 2, { sum: a.sum + b.sum, count: a.count + b.count });
		}
	});
	const last = targets.length - 1;
	const fits = low + last * gap <= high;
	return blocks
		.flatMap(({ sum, count }) => Array<number>(count).fill(sum / count))
		.map((value, at) => {
			const y = Math.max(value + at * gap, low + at * gap);
			return fits ? Math.min(y, high - (last - at) * gap) : y;
		});
}

/** The width that the map has in a pane, and the zoom that shows it first. */
export const firstZoom = (pane: number): number => clamp(pane / MAP_WIDTH, FIRST, 1);

/** The highest pane in a window. */
const paneLimit = (window: number): number => Math.min(MAX_PANE, window * MAX_PART);

export function layoutOf(map: ExposureMap, pane: number, window: number): Layout {
	const width = Math.max(MAP_WIDTH, pane);
	const wider = width / MAP_WIDTH;
	const columns = Object.fromEntries(
		Object.entries(COLUMNS[map.shape]).map(([tier, x]) => [tier, x * wider])
	) as Columns;
	const centred = map.shape !== 'answer';

	const tierOf = (tier: Tier) => map.nodes.filter((node) => node.tier === tier);
	const gapOf = (tier: Tier) => {
		const [centre, ...others] = tierOf(tier).toSorted((a, b) => +!a.centre - +!b.centre);
		if (centre?.centre && others.length > 0) return 2 * halfOf(centre);
		return tier === 'vulnerability' ? TALL : ROW;
	};
	const band = map.rule === undefined ? 0 : BAND;
	const rows = map.rows * ROW + band;
	const free = TIERS.map((tier) => ({
		tier,
		nodes: tierOf(tier).filter(({ row }) => row === undefined)
	}));
	const tallest = free.map(({ tier, nodes }) => {
		const centre = nodes.find((node) => node.centre);
		return Math.max(centre ? 2 * halfOf(centre) : 0, nodes.length * gapOf(tier));
	});
	const height = Math.max(rows, ...tallest);
	const screen = Math.min(height, paneLimit(window) / firstZoom(pane));
	const middle = screen / 2;
	const from = centred ? Math.max(0, middle - rows / 2) : 0;

	const at = new Map<string, number>();
	for (const { id, row } of map.nodes)
		if (row !== undefined) {
			const under = map.rule !== undefined && row >= map.rule ? BAND : 0;
			at.set(id, from + row * ROW + HALF + under);
		}
	// A tier follows the one on its right, so the last one comes first.
	for (const { tier, nodes } of free.toReversed()) {
		if (nodes.length === 0) continue;
		const target = (node: MapNode): number => {
			if (node.centre) return middle;
			const to = map.edges.filter((edge) => edge.from === node.id);
			const reached = to.flatMap((edge) => at.get(edge.to) ?? []);
			if (reached.length === 0) return middle;
			// What a tall map reaches comes into the first screen; the tiers after it are there already.
			const placed = tier === 'package' && !centred;
			return placed ? mean(reached) * (screen / height) : mean(reached);
		};
		const end = (node: MapNode) =>
			Number(node.subject.kind === 'more') + 2 * Number(node.subject.kind === 'rest');
		const sorted = nodes
			.map((node) => ({ node, target: target(node) }))
			.sort((a, b) => end(a.node) - end(b.node) || a.target - b.target);
		const gap = gapOf(tier);
		const low = HALF;
		const high = screen - (gap - HALF);
		const ys = spread(
			sorted.map((one) => one.target),
			gap,
			low,
			high
		);
		sorted.forEach(({ node }, index) => at.set(node.id, ys[index]));
	}

	/** Where the words of a tier end: before the next one, or before the words of the centre. */
	const nextColumn = (tier: Tier): number => {
		const next = TIERS.slice(TIERS.indexOf(tier) + 1).find((one) => columns[one] !== undefined);
		const x = (next && columns[next]) ?? width + 10;
		return centred && next === map.shape ? x - CENTRE_WIDTH / 2 + 12 : x;
	};
	const placed = map.nodes
		.map((node) =>
			box(node, columns[node.tier] ?? 0, at.get(node.id) ?? HALF, nextColumn(node.tier))
		)
		.sort((a, b) => TIERS.indexOf(a.node.tier) - TIERS.indexOf(b.node.tier) || a.cy - b.cy);
	const bottom = Math.max(height, ...placed.map((one) => one.y + one.height + 4));
	return {
		width,
		height: bottom,
		placed,
		columns,
		rule: map.rule === undefined ? undefined : from + map.rule * ROW + BAND - 6
	};
}

/** The centre has its ring above its middle and its words below. */
const CENTRE_UP = 32;
const CENTRE_WIDTH = 130;
const CENTRED_HALF = 100;
/** A vulnerability has more lines of facts. */
const TALL_HALF = 134;
const halfOf = (centre: MapNode): number => (isTall(centre) ? TALL_HALF : CENTRED_HALF);

function box(node: MapNode, cx: number, cy: number, next: number): Placed {
	// In the first column there is no room on both sides of its middle.
	if (node.centre && isTall(node))
		return {
			node,
			cx,
			cy,
			x: cx - CENTRE_UP,
			y: cy - CENTRE_UP,
			width: next - cx + LEFT,
			height: CENTRE_UP + TALL_HALF - 8
		};
	if (node.centre)
		return {
			node,
			cx,
			cy,
			x: cx - CENTRE_WIDTH / 2,
			y: cy - CENTRE_UP,
			width: CENTRE_WIDTH,
			height: CENTRE_UP + CENTRED_HALF - 8
		};
	const up = BOX / 2;
	const height = node.tier === 'vulnerability' && isTall(node) ? TALL - 8 : BOX;
	return { node, cx, cy, x: cx - LEFT, y: cy - up, width: next - cx + 4, height };
}
const isTall = ({ subject }: MapNode): boolean => subject.kind === 'vulnerability';

export const px = (value: number): string => `${value}px`;

/** The path of an edge: level under the words of its node, then a soft curve into the next tier. */
export function edgePath(from: { x: number; y: number }, to: { x: number; y: number }): string {
	const bend = to.x - Math.min(56, (to.x - from.x) * 0.28);
	const [across, down] = [to.x - bend, to.y - from.y];
	return `m${from.x} ${from.y}h${bend - from.x}c${across / 2} 0 ${across / 2} ${down} ${across} ${down}`;
}

/** The pane is as high as the map at its first zoom, up to its limit. */
export const paneHeight = (layout: Layout, pane: number, window: number): number =>
	Math.round(Math.min(layout.height * firstZoom(pane), paneLimit(window)));

/** The map from its top left corner. */
export const firstView = (pane: number): Viewport => ({ x: 0, y: 0, zoom: firstZoom(pane) });

/** Zooms around the middle of the pane. */
export function zoomBy(view: Viewport, factor: number, pane: Size): Viewport {
	// Fit can show a tall map smaller than `−` does.
	const zoom = clamp(view.zoom * factor, Math.min(ZOOM.min, view.zoom), ZOOM.max);
	const by = zoom / view.zoom;
	const [x, y] = [pane.width / 2, pane.height / 2];
	return { x: x - (x - view.x) * by, y: y - (y - view.y) * by, zoom };
}

/** The whole map, in the middle of the pane. */
export function fit(layout: Size, pane: Size): Viewport {
	const zoom = Math.min(1, pane.width / layout.width, pane.height / layout.height);
	return {
		x: Math.max(0, (pane.width - layout.width * zoom) / 2),
		y: Math.max(0, (pane.height - layout.height * zoom) / 2),
		zoom
	};
}

/** Room for the focus ring. */
const MARGIN = 4;

/** Moves the view as little as shows the whole node; the same view when it does already. */
export function reveal(view: Viewport, one: Placed, pane: Size): Viewport {
	const shift = (offset: number, start: number, size: number, room: number) => {
		const low = MARGIN - start * view.zoom;
		const high = room - MARGIN - (start + size) * view.zoom;
		// A node that is larger than the pane shows its start.
		return low > high ? low : clamp(offset, low, high);
	};
	const x = shift(view.x, one.x, one.width, pane.width);
	const y = shift(view.y, one.y, one.height, pane.height);
	return x === view.x && y === view.y ? view : { ...view, x, y };
}

/** The node that an arrow key goes to: ↑ and ↓ stay in the tier, ← and → follow an edge to the closest one. */
export function neighbour(
	layout: Layout,
	map: ExposureMap,
	id: string,
	key: string
): string | undefined {
	const stops = layout.placed.filter(({ node }) => isStop(node));
	const here = stops.find(({ node }) => node.id === id);
	if (!here) return undefined;
	if (key === 'ArrowUp' || key === 'ArrowDown') {
		const tier = stops.filter(({ node }) => node.tier === here.node.tier);
		return tier[tier.indexOf(here) + (key === 'ArrowDown' ? 1 : -1)]?.node.id;
	}
	if (key !== 'ArrowLeft' && key !== 'ArrowRight') return undefined;
	const linked = new Set(
		map.edges.flatMap(({ from, to }) =>
			key === 'ArrowRight' ? (from === id ? [to] : []) : to === id ? [from] : []
		)
	);
	return stops
		.filter(({ node }) => linked.has(node.id))
		.sort((a, b) => Math.abs(a.cy - here.cy) - Math.abs(b.cy - here.cy))[0]?.node.id;
}
