// The nodes that both maps of Exposure have (UX-DR23): a vulnerability, a package, a place, a roll-up and the text where nothing runs.
import { exposure } from '$lib/messages/exposure';
import { exposureMap } from '$lib/messages/exposure-map';
import { GROUP_WORDS, type SeverityGroup } from '$lib/messages/issues';
import type { FindingGroup } from '$lib/issues/issues';
import { lastDeployedWords } from '$lib/software/deployment';
import { software } from '$lib/messages/software';
import type { Place, SoftwareRow } from './answer';
import {
	ids,
	labelOf,
	stateWords,
	type AnswerPackage,
	type MapNode,
	type Opens,
	type Tier
} from './map';

const GROUPS = Object.keys(GROUP_WORDS) as SeverityGroup[];
const { tiers } = exposureMap;

/** One node for each vulnerability of `findings`, in their order. */
export function vulnerabilityNodes(findings: FindingGroup[]): MapNode[] {
	const byId = new Map<string, FindingGroup[]>();
	for (const one of findings)
		byId.set(one.vulnerability_id, [...(byId.get(one.vulnerability_id) ?? []), one]);
	return [...byId].map(([id, of]) => {
		const severity = GROUPS.find((group) => of.some((one) => one.group === group));
		const exploited = of.some(({ kev }) => kev);
		// The score goes with the severity beside it.
		const worst = of.filter((one) => one.group === severity);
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
				severity && GROUP_WORDS[severity],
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
	deployed: boolean | undefined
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
		stateWords(deployed)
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
			stateWords(true),
			whole ? exposureMap.copies(copies) : undefined
		),
		row
	};
}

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
	places: 'place'
};

/** A roll-up: "8 more", "5 more places". */
export function moreNode(opens: Opens, hidden: number, row?: number, known = true): MapNode {
	const tier = TIER_OF[opens];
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
		label: labelOf(name, tiers[tier], stateWords(opens === 'places' || band)),
		row
	};
}
