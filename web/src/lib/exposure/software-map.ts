// The map of a fingerprint (UX-DR23, UX-DR24), drawn around its software: its vulnerabilities and packages on the left, where it runs and its copies on the right.
import { exposure } from '$lib/messages/exposure';
import { exposureMap } from '$lib/messages/exposure-map';
import { STATE_WORDS } from '$lib/messages/software';
import { title } from '$lib/software/software';
import type { Drawn } from './answer-map';
import { copiesOf, isDeployed, reported, type SoftwareRow } from './answer';
import type { Answer } from './ask';
import {
	edgeList,
	ids,
	labelOf,
	lastPart,
	packageKey,
	stateWords,
	type ExposureMap,
	type MapNode
} from './map';
import {
	lastNode,
	lastWords,
	moreNode,
	packageNode,
	placeNode,
	unknownPlaces,
	vulnerabilityNodes
} from './map-nodes';
import { shorterDigest } from './question';

/** The packages of the software that have no finding in the answer; 0 while their number is unknown. */
export const withoutFinding = (answer: Answer, { software }: SoftwareRow): number =>
	Math.max(0, (software.package_count ?? 0) - answer.packages.length);

export function softwareMap(
	answer: Answer,
	centre: SoftwareRow,
	drawn: Pick<Drawn, 'findings' | 'packages' | 'places'>,
	now: number
): ExposureMap {
	const known = reported(answer);
	const deployed = known ? isDeployed(centre) : undefined;
	const dashed = deployed === false;
	const { state } = centre.software;
	/** Why its findings are not known; absent for checked software. */
	const unknown = state === 'checked' ? undefined : STATE_WORDS[state];
	const id = ids.software(centre.software.id);
	const edges = edgeList();
	const nodes: MapNode[] = [];
	const { tier, tiers, inside } = exposureMap;

	const vulnerabilities = vulnerabilityNodes(drawn.findings);
	nodes.push(...vulnerabilities);
	const hiddenVulnerabilities = answer.counts.vulnerabilities - vulnerabilities.length;
	if (hiddenVulnerabilities > 0) nodes.push(moreNode('vulnerabilities', hiddenVulnerabilities));

	// The packages of the drawn vulnerabilities come first.
	const reached = new Set(drawn.findings.map((one) => packageKey(one.package)));
	const packages = [
		...answer.packages.filter((one) => reached.has(packageKey(one.package))),
		...answer.packages.filter((one) => !reached.has(packageKey(one.package)))
	].slice(0, drawn.packages);
	const shown = new Set(packages.map((one) => packageKey(one.package)));
	for (const one of drawn.findings) {
		const to = shown.has(packageKey(one.package)) ? ids.package(one.package) : ids.more('packages');
		edges.add(ids.vulnerability(one.vulnerability_id), to, dashed);
	}
	for (const entry of packages) {
		const words = [exposure.openFindingsShort(entry.findings)];
		const spoken = known ? words : [...words, exposure.whereUnknown];
		nodes.push(packageNode(entry, words, spoken, deployed));
		edges.add(ids.package(entry.package), id, dashed);
	}
	const hiddenPackages = answer.packages.length - packages.length;
	if (hiddenPackages > 0) {
		nodes.push(moreNode('packages', hiddenPackages));
		edges.add(ids.more('packages'), id, dashed);
	}
	const rest = withoutFinding(answer, centre);
	if (rest > 0) {
		const name =
			answer.packages.length > 0 ? exposure.morePackages(rest) : exposureMap.packages(rest);
		const words = unknown ?? exposure.noFindings;
		nodes.push({
			id: ids.rest,
			tier: 'package',
			subject: { kind: 'rest', count: rest, checked: !unknown },
			name,
			facts: [{ text: words }],
			label: labelOf(name, tiers.package, words)
		});
		edges.add(ids.rest, id, dashed);
	}

	const copies = copiesOf(centre);
	nodes.push({
		id,
		tier: 'software',
		subject: { kind: 'software', row: centre },
		name: lastPart(centre.software.name),
		version: centre.software.version,
		facts: [
			{ text: unknown ?? exposureMap.centre },
			{ text: shorterDigest(centre.digest), mono: true }
		],
		deployed,
		label: labelOf(
			title(centre.software),
			tiers.software,
			exposureMap.centre,
			unknown,
			known ? stateWords(deployed) : exposure.whereUnknown,
			deployed ? exposureMap.copies(copies) : undefined,
			dashed ? lastWords(centre, now) : undefined
		),
		centre: true
	});

	const places = centre.places.slice(0, drawn.places);
	places.forEach((place, row) => {
		const one = placeNode(place, place.copies, row);
		// The copies have a node of their own here.
		nodes.push({ ...one, facts: [{ text: place.workload_name }] });
		const words = exposureMap.copies(place.copies);
		nodes.push({
			id: ids.copies(place),
			tier: 'copies',
			subject: { kind: 'copies', place, copies: place.copies },
			name: words,
			facts: [],
			deployed: true,
			label: labelOf(words, tiers.copies, `${one.name}/${place.workload_name}`, stateWords(true)),
			row
		});
		edges.add(id, one.id, false);
		edges.add(one.id, ids.copies(place), false);
	});
	const hiddenPlaces = centre.places.length - places.length;
	if (hiddenPlaces > 0) {
		nodes.push(moreNode('places', hiddenPlaces, places.length));
		edges.add(id, ids.more('places'), false);
	}
	if (!known) nodes.push(unknownPlaces(0));
	else if (!deployed) {
		const last = lastNode(centre, now, 0);
		nodes.push(last);
		edges.add(id, last.id, true);
	}

	return {
		tiers: [
			{
				tier: 'vulnerability',
				label: tier(inside.vulnerability, answer.counts.vulnerabilities || undefined)
			},
			{ tier: 'package', label: tier(inside.package, centre.software.package_count) },
			{ tier: 'software', label: lastPart(centre.software.name), centre: true },
			{ tier: 'place', label: tier(tiers.place, centre.places.length || undefined) },
			{ tier: 'copies', label: tier(tiers.copies, copies || undefined) }
		],
		nodes,
		edges: edges.all(),
		rows: Math.max(1, places.length + (hiddenPlaces > 0 ? 1 : 0)),
		centred: true
	};
}
