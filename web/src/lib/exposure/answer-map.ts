// The map of an answer about a vulnerability or a package (UX-DR23, UX-DR24): Vulnerability, Package, Software and Where it runs, with the Not deployed band under them; a package or a vulnerability can be its centre. Every number is of the whole answer.
import { exposure } from '$lib/messages/exposure';
import { exposureMap } from '$lib/messages/exposure-map';
import type { FindingGroup } from '$lib/issues/issues';
import { isDeployed, reported, type SoftwareRow } from './answer';
import type { Answer } from './ask';
import {
	edgeList,
	ids,
	labelOf,
	packageKey,
	placeKey,
	type AnswerPackage,
	type ExposureMap,
	type MapNode
} from './map';
import {
	lastNode,
	moreNode,
	packageNode,
	placeNode,
	softwareNode,
	unknownPlaces,
	vulnerabilityNodes
} from './map-nodes';
import type { RunningCopy } from './neighbours';

/** What the map draws of an answer: the rows that were read, and how much of the lists that it has in full. */
export type Drawn = {
	software: SoftwareRow[];
	findings: FindingGroup[];
	packages: number;
	places: number;
	/** The IDs of nodes that are drawn first: the selected one, and the one that the reader came from. */
	must?: ReadonlySet<string>;
	/** The packages without a finding that the reader opened, and how many there are. */
	clean?: AnswerPackage['package'][];
	cleanTotal?: number;
	/** The copies by name that were read, and how many there are. */
	copies?: RunningCopy[];
	copiesTotal?: number;
};

/** Whether a package is in deployed software of `read`; undefined before an agent reported, and while deployed software that was not read decides it. */
export function packageRuns(answer: Answer, read: SoftwareRow[]) {
	const known = reported(answer);
	const runs = read.filter(isDeployed);
	const all = runs.length >= (answer.counts.deployed ?? 0);
	return (one: AnswerPackage['package']): boolean | undefined => {
		if (!known) return undefined;
		const key = packageKey(one);
		if (runs.some((row) => row.packages.some((other) => packageKey(other.package) === key)))
			return true;
		return all ? false : undefined;
	};
}

/** `centred`: the answer is about one node of the map, which is its centre. */
export function answerMap(
	answer: Answer,
	drawn: Drawn,
	now: number,
	centred?: 'package' | 'vulnerability'
): ExposureMap {
	const { counts } = answer;
	const known = reported(answer);
	const runs = known ? drawn.software.filter(isDeployed) : [];
	const rest = known ? drawn.software.filter((row) => !isDeployed(row)) : drawn.software;
	const deployed = known ? (counts.deployed ?? 0) : 0;
	const hiddenRuns = Math.max(0, deployed - runs.length);
	const hiddenRest = Math.max(0, counts.software - deployed - rest.length);
	const edges = edgeList();
	const nodes: MapNode[] = [];

	const contains = (key: string) => (row: SoftwareRow) =>
		row.packages.some((one) => packageKey(one.package) === key);
	const running = packageRuns(answer, drawn.software);

	// The packages of drawn software come first, in its order: software that comes later moves none of them out.
	const byKey = new Map(answer.packages.map((one) => [packageKey(one.package), one]));
	const inDrawn = new Set(
		drawn.software.flatMap((row) => row.packages.map((one) => packageKey(one.package)))
	);
	const first = answer.packages.filter((one) => drawn.must?.has(ids.package(one.package)));
	const ordered = [
		...new Set([
			...first,
			...[...inDrawn].flatMap((key) => byKey.get(key) ?? []),
			...answer.packages
		])
	];
	const packages = ordered.slice(0, drawn.packages);
	const shownPackages = new Set(packages.map((one) => packageKey(one.package)));
	const hiddenPackages = Math.max(0, counts.packages - packages.length);

	const vulnerabilities = vulnerabilityNodes(drawn.findings);
	nodes.push(...vulnerabilities);
	const hiddenVulnerabilities = counts.vulnerabilities - vulnerabilities.length;
	if (hiddenVulnerabilities > 0) nodes.push(moreNode('vulnerabilities', hiddenVulnerabilities));
	const affects = (vulnerability: string, entry: AnswerPackage['package']) => {
		const key = packageKey(entry);
		const to = shownPackages.has(key) ? ids.package(entry) : ids.more('packages');
		if (shownPackages.has(key) || hiddenPackages > 0)
			edges.add(ids.vulnerability(vulnerability), to, running(entry) === false);
	};
	for (const one of drawn.findings) affects(one.vulnerability_id, one.package);
	// One vulnerability can have more findings than are read: the software and the packages name the others.
	const shownVulnerabilities = new Set(drawn.findings.map((one) => one.vulnerability_id));
	for (const { package: entry, findings } of drawn.software.flatMap((row) => row.packages))
		for (const { vulnerability_id: id } of findings)
			if (shownVulnerabilities.has(id)) affects(id, entry);
	if (counts.vulnerabilities === 1)
		for (const { package: entry, findings } of ordered)
			if (findings > 0) for (const id of shownVulnerabilities) affects(id, entry);

	const allChecked = drawn.software.every((row) => row.software.state === 'checked');
	for (const entry of packages) {
		const runs = running(entry.package);
		const none = entry.findings === 0 && allChecked ? [exposure.noFindings] : [];
		nodes.push(
			packageNode(
				entry,
				[exposureMap.inSoftware(entry.software), ...none],
				[
					exposureMap.inSoftwareLabel(entry.software),
					...none,
					...(known ? [] : [exposure.whereUnknown]),
					...(known && runs === undefined ? [exposureMap.undecided] : [])
				],
				runs
			)
		);
	}
	if (hiddenPackages > 0) nodes.push(moreNode('packages', hiddenPackages));

	const { shown: places, hidden: hiddenPlaces } = placesOf(
		runs,
		drawn.places,
		known ? (counts.places ?? 0) : 0,
		drawn.must
	);

	let row = 0;
	const placed = new Set<string>();
	const software = (one: SoftwareRow, at: number) => {
		nodes.push(softwareNode(one, at, known, now));
		for (const { package: entry } of one.packages) {
			const from = shownPackages.has(packageKey(entry)) ? ids.package(entry) : ids.more('packages');
			edges.add(from, ids.software(one.software.id), known && !isDeployed(one));
		}
	};
	for (const one of runs) {
		const own = one.places.filter((place) => {
			const key = placeKey(place);
			return places.has(key) && !placed.has(key) && placed.add(key);
		});
		const height = Math.max(1, own.length);
		software(one, row + (height - 1) / 2);
		own.forEach((place, at) => {
			nodes.push(placeNode(place, copiesAt(runs, placeKey(place)), row + at, hiddenRuns === 0));
		});
		for (const place of one.places) {
			const to = places.has(placeKey(place)) ? ids.place(place) : ids.more('places');
			edges.add(ids.software(one.software.id), to, false);
		}
		row += height;
	}
	if (hiddenRuns > 0) nodes.push(moreNode('deployed', hiddenRuns, row));
	if (hiddenPlaces > 0) nodes.push(moreNode('places', hiddenPlaces, row));
	if (hiddenRuns > 0 || hiddenPlaces > 0) row += 1;
	// More places are hidden than the drawn software has, so undrawn software runs in the others.
	const undrawn = new Set(runs.flatMap((one) => one.places.map(placeKey))).size - places.size;
	if (hiddenRuns > 0 && hiddenPlaces > undrawn)
		edges.add(ids.more('deployed'), ids.more('places'), false);

	const rule = known && counts.software > deployed ? row : undefined;
	if (!known) nodes.push(unknownPlaces(row));
	for (const one of rest) {
		software(one, row);
		if (known) {
			const last = lastNode(one, now, row);
			nodes.push(last);
			edges.add(ids.software(one.software.id), last.id, true);
		}
		row += 1;
	}
	if (hiddenRest > 0) {
		nodes.push(moreNode('not_deployed', hiddenRest, row, known));
		row += 1;
	}

	// An edge into a band that is not drawn stands only where the numbers prove it.
	for (const entry of packages) {
		const key = packageKey(entry.package);
		const hidden = entry.software - drawn.software.filter(contains(key)).length;
		if (hidden > hiddenRest) edges.add(ids.package(entry.package), ids.more('deployed'), false);
		if (hidden > hiddenRuns) edges.add(ids.package(entry.package), ids.more('not_deployed'), known);
	}

	const { tier, tiers, inside } = exposureMap;
	const about =
		centred === 'package'
			? packages[0] && ids.package(packages[0].package)
			: centred && centreOf(answer, vulnerabilities);
	const ofPackage = centred === 'package' && about !== undefined;
	// Without one there is no count: unchecked software can still have a vulnerability.
	const count = counts.vulnerabilities || undefined;
	return {
		tiers: [
			{
				tier: 'vulnerability',
				label: tier(ofPackage ? inside.vulnerability : tiers.vulnerability, count)
			},
			ofPackage
				? { tier: 'package', label: packages[0].package.name, centre: true }
				: { tier: 'package', label: tier(tiers.package, counts.packages) },
			{ tier: 'software', label: tier(tiers.software, counts.software) },
			{ tier: 'place', label: tier(tiers.place, counts.places) }
		],
		nodes: nodes.map((node) => (node.id === about ? asCentre(node) : node)),
		edges: edges.all(),
		rows: row,
		rule,
		shape: ofPackage ? 'package' : 'answer'
	};
}

/** The vulnerability that the answer is about: that of its key ID, else the first. */
const centreOf = ({ vulnerability }: Answer, nodes: MapNode[]): string | undefined =>
	(nodes.find(({ name }) => name === vulnerability?.id) ?? nodes[0])?.id;

const asCentre = (node: MapNode): MapNode => ({
	...node,
	centre: true,
	facts: [{ text: exposureMap.centre }, ...node.facts],
	label: labelOf(node.label, exposureMap.centre)
});

/** The places that are drawn: the first of each software, then the others up to `limit`; and how many are not. */
function placesOf(
	runs: SoftwareRow[],
	limit: number,
	total: number,
	must: ReadonlySet<string> = new Set()
): { shown: Set<string>; hidden: number } {
	const shown = new Set(runs.map(({ places: [first] }) => placeKey(first)));
	for (const place of runs.flatMap(({ places }) => places.slice(1)))
		if (shown.size < limit || must.has(ids.place(place))) shown.add(placeKey(place));
	return { shown, hidden: Math.max(0, total - shown.size) };
}

/** The copies at a place that the drawn software has: one fingerprint in two sources is the same containers. */
function copiesAt(runs: SoftwareRow[], key: string): number {
	const byDigest = new Map<string, number>();
	for (const { digest, places } of runs)
		for (const place of places) if (placeKey(place) === key) byDigest.set(digest, place.copies);
	return [...byDigest.values()].reduce((sum, copies) => sum + copies, 0);
}
