// The nodes that the maps of Exposure share (UX-DR23, UX-DR24): a vulnerability, a package, a piece of software, a place, its copies, a roll-up and the text where nothing runs.
import { exposure } from '$lib/messages/exposure';
import { exposureMap } from '$lib/messages/exposure-map';
import { GROUP_WORDS, SEVERITY_WORDS } from '$lib/messages/issues';
import type { FindingGroup } from '$lib/issues/issues';
import { lastDeployedWords } from '$lib/software/deployment';
import { software } from '$lib/messages/software';
import { title } from '$lib/software/software';
import { copiesOf, highest, isDeployed, type Place, type SoftwareRow } from './answer';
import {
	ids,
	labelOf,
	lastPart,
	stateWords,
	type AnswerPackage,
	type MapNode,
	type Opens,
	type Tier
} from './map';
import type { RunningCopy } from './neighbours';
import { shorterDigest } from './question';

const { tiers } = exposureMap;

/** One node for each vulnerability of `findings`, in their order. */
export function vulnerabilityNodes(findings: FindingGroup[]): MapNode[] {
	const byId = new Map<string, FindingGroup[]>();
	for (const one of findings)
		byId.set(one.vulnerability_id, [...(byId.get(one.vulnerability_id) ?? []), one]);
	return [...byId].map(([id, of]) => {
		const severity = highest(of.map((one) => one.severity));
		const exploited = of.some(({ kev }) => kev);
		// The score goes with the severity beside it.
		const worst = of.filter((one) => one.severity === severity);
		const score = worst.flatMap(({ details }) => details?.cvss ?? [])[0]?.base_score;
		const cvss = score === undefined ? undefined : exposure.cvss(score);
		return {
			id: ids.vulnerability(id),
			tier: 'vulnerability',
			subject: { kind: 'vulnerability', findings: of },
			name: id,
			facts: cvss ? [{ text: cvss }] : [],
			severity,
			exploited,
			label: labelOf(
				id,
				tiers.vulnerability,
				severity ? SEVERITY_WORDS[severity] : GROUP_WORDS.licence,
				exploited ? exposureMap.exploitedState : undefined,
				cvss
			)
		};
	});
}

export const packageNode = (
	entry: AnswerPackage,
	facts: string[],
	spoken: string[],
	deployed: boolean | undefined,
	known: boolean
): MapNode => ({
	id: ids.package(entry.package),
	tier: 'package',
	subject: { kind: 'package', entry },
	name: entry.package.name,
	version: entry.package.version,
	facts: facts.length > 0 ? [{ text: facts.join(' · ') }] : [],
	deployed,
	label: labelOf(
		`${entry.package.name} ${entry.package.version}`,
		tiers.package,
		...spoken,
		stateWords(deployed, known)
	)
});

/** `whole` says that all software there is drawn; else the count is not the number of the place. */
export function placeNode(place: Place, copies: number, row: number, whole = true): MapNode {
	const name = `${place.cluster}/${place.namespace}`;
	return {
		id: ids.place(place),
		tier: 'place',
		subject: { kind: 'place', place, copies },
		name,
		facts: [
			{ text: [place.workload_name, ...(whole ? [exposureMap.copies(copies)] : [])].join(' · ') }
		],
		deployed: true,
		label: labelOf(
			`${name}/${place.workload_name}`,
			tiers.place,
			stateWords(true, true),
			whole ? exposureMap.copies(copies) : undefined
		),
		row
	};
}

export function softwareNode(
	one: SoftwareRow,
	row: number | undefined,
	known: boolean,
	now: number
): MapNode {
	const deployed = known ? isDeployed(one) : undefined;
	return {
		id: ids.software(one.software.id),
		tier: 'software',
		subject: { kind: 'software', row: one },
		name: lastPart(one.software.name),
		version: one.software.version,
		facts: [{ text: shorterDigest(one.digest), mono: true }],
		deployed,
		label: labelOf(
			title(one.software),
			tiers.software,
			stateWords(deployed, known),
			deployed ? exposureMap.copies(copiesOf(one)) : undefined,
			deployed === false ? lastWords(one, now) : undefined
		),
		row
	};
}

/** All copies of a place as one node. */
export function copiesNode(place: Place, row: number): MapNode {
	const words = exposureMap.copies(place.copies);
	return {
		id: ids.copies(place),
		tier: 'copies',
		subject: { kind: 'copies', place, copies: place.copies },
		name: words,
		facts: [],
		deployed: true,
		label: labelOf(words, tiers.copies, pathWords(place), stateWords(true, true)),
		row
	};
}

/** One copy by its pod. In a narrow column the name starts after that of its workload, because its end tells it apart. */
export function copyNode(place: Place, copy: RunningCopy, row: number, narrow: boolean): MapNode {
	const { pod, container } = copy;
	const short = narrow && pod.startsWith(`${place.workload_name}-`);
	return {
		id: ids.copy(place, copy),
		tier: 'copies',
		subject: { kind: 'copy', place, copy },
		name: short ? `…${pod.slice(place.workload_name.length + 1)}` : pod,
		facts: [{ text: container }],
		deployed: true,
		label: labelOf(pod, tiers.copies, container, pathWords(place), stateWords(true, true)),
		row
	};
}

/** "prod-eu-west/payments/payments-api" */
const pathWords = ({ cluster, namespace, workload_name: name }: Place): string =>
	`${cluster}/${namespace}/${name}`;

/** "Last deployed 12 days ago", of software that runs nowhere. */
export const lastWords = ({ software: { deployment } }: SoftwareRow, now: number): string =>
	deployment ? lastDeployedWords(deployment, now) : software.notDeployed;

/** The words beside such software. */
export const lastNode = (one: SoftwareRow, now: number, row: number): MapNode => {
	const name = lastWords(one, now);
	return {
		id: ids.last(one.software.id),
		tier: 'place',
		subject: { kind: 'last' },
		name,
		facts: [],
		deployed: false,
		label: name,
		row
	};
};

/** What stands in place of the places before a cluster agent has reported. */
export const unknownPlaces = (row: number): MapNode => ({
	id: ids.note,
	tier: 'place',
	subject: { kind: 'note' },
	name: exposure.whereUnknown,
	facts: [],
	label: exposure.whereUnknown,
	row
});

const TIER_OF: Record<Opens, Tier> = {
	vulnerabilities: 'vulnerability',
	packages: 'package',
	deployed: 'software',
	not_deployed: 'software',
	places: 'place',
	rest: 'package',
	copies: 'copies'
};

/** A roll-up: "8 more", "5 more places". One of vulnerabilities or packages has no state: what it holds can differ. */
export function moreNode(opens: Opens, hidden: number, known: boolean, row?: number): MapNode {
	const tier = TIER_OF[opens];
	const stateless = tier === 'vulnerability' || tier === 'package';
	const name = opens === 'places' ? exposure.placesMore(hidden) : exposureMap.more(hidden);
	const band = known && tier === 'software' ? opens === 'deployed' : undefined;
	const words =
		band === undefined ? undefined : band ? exposureMap.deployed : exposureMap.notDeployed;
	return {
		id: ids.more(opens),
		tier,
		subject: { kind: 'more', opens, hidden },
		name,
		facts: words ? [{ text: words }] : [],
		deployed: band,
		label: labelOf(
			name,
			tiers[tier],
			stateless ? undefined : stateWords(tier === 'software' ? band : true, known)
		),
		row
	};
}
