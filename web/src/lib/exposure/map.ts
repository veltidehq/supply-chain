// The model of the Exposure map (UX-DR23): its nodes, its edges and its tiers, without a layout; `answer-map.ts` and `software-map.ts` make it.
import type { Severity } from '$lib/messages/issues';
import { exposure } from '$lib/messages/exposure';
import { exposureMap } from '$lib/messages/exposure-map';
import type { FindingGroup } from '$lib/issues/issues';
import type { Place, SoftwareRow } from './answer';
import type { Answer } from './ask';
import type { RunningCopy } from './neighbours';

export type Tier = 'vulnerability' | 'package' | 'software' | 'place' | 'copies';
export const TIERS: readonly Tier[] = ['vulnerability', 'package', 'software', 'place', 'copies'];
/** What a tier draws at first, and what a roll-up adds. */
export const TIER_LIMIT = 25;

/** What a roll-up holds. */
export type Opens =
	'vulnerabilities' | 'packages' | 'deployed' | 'not_deployed' | 'places' | 'rest' | 'copies';
export type AnswerPackage = Answer['packages'][number];

/** What a node stands for; `last` and `note` are text and no node to visit. */
export type Subject =
	| { kind: 'vulnerability'; findings: FindingGroup[] }
	| { kind: 'package'; entry: AnswerPackage }
	| { kind: 'software'; row: SoftwareRow }
	| { kind: 'place' | 'copies'; place: Place; copies: number }
	/** One running container. */
	| { kind: 'copy'; place: Place; copy: RunningCopy }
	| { kind: 'more'; opens: Opens; hidden: number }
	| { kind: 'rest'; count: number; checked: boolean }
	| { kind: 'last' | 'note' };

export type MapNode = {
	id: string;
	tier: Tier;
	subject: Subject;
	name: string;
	version?: string;
	/** The lines under the name. */
	facts: { text: string; mono?: boolean }[];
	/** Of a vulnerability; a licence has none. */
	severity?: Severity;
	exploited?: boolean;
	/** Absent while nobody knows, or while undrawn software decides it. */
	deployed?: boolean;
	/** The accessible name: name, tier and state. */
	label: string;
	/** The middle of the node in rows from the top; absent when the layout follows what the node leads to. */
	row?: number;
	centre?: boolean;
	/** The reader came from it. */
	cameFrom?: boolean;
};
export type MapEdge = { id: string; from: string; to: string; dashed: boolean };
/** What stands in the true centre: nothing in the four tiers of an answer. */
export type Shape = 'answer' | 'software' | 'package' | 'place';
export type ExposureMap = {
	/** Every tier, also an empty one, from left to right. */
	tiers: { tier: Tier; label: string; centre?: boolean }[];
	nodes: MapNode[];
	edges: MapEdge[];
	/** How many rows there are. */
	rows: number;
	/** The first row under the "Not deployed" rule. */
	rule?: number;
	shape: Shape;
	/** The node that the reader came from. */
	cameFrom?: string;
};

export const packageKey = ({ type, name, version }: AnswerPackage['package']): string =>
	`${type}/${name}@${version}`;
export const placeKey = ({ cluster_id, namespace, workload_kind, workload_name }: Place): string =>
	`${cluster_id}/${namespace}/${workload_kind}/${workload_name}`;

/** A cluster has one name, so this is also the question about the place. */
const placeForm = ({ cluster, namespace, workload_kind, workload_name }: Place): string =>
	`${cluster}/${namespace}/${workload_kind}/${workload_name}`;

export const ids = {
	vulnerability: (id: string): string => `vulnerability:${id}`,
	package: (entry: AnswerPackage['package']): string => `package:${packageKey(entry)}`,
	software: (id: string): string => `software:${id}`,
	place: (place: Place): string => `place:${placeForm(place)}`,
	copies: (place: Place): string => `copies:${placeForm(place)}`,
	copy: (place: Place, { pod, container }: RunningCopy): string =>
		`copy:${placeForm(place)}/${pod}/${container}`,
	last: (software: string): string => `last:${software}`,
	more: (opens: Opens): string => `more:${opens}`,
	rest: 'rest:packages',
	note: 'note:place'
} as const;

/** A person can go to it with the keyboard and select it. */
export const isStop = ({ subject: { kind } }: MapNode): boolean =>
	kind !== 'last' && kind !== 'note';

/** "payments-api 3.4.1, Software, deployed, 4 copies" */
export const labelOf = (...parts: (string | undefined)[]): string =>
	parts.filter((part) => part !== undefined && part !== '').join(', ');

/** "payments-api" of "acme/payments-api": a node has no room for the path, which the label and the inspector have. */
export const lastPart = (name: string): string => name.slice(name.lastIndexOf('/') + 1);

/** The state in the accessible name of every node that is no vulnerability; `known` once a cluster agent has reported. */
export function stateWords(deployed: boolean | undefined, known: boolean): string {
	if (!known) return exposure.whereUnknown;
	if (deployed === undefined) return exposureMap.undecided;
	return deployed ? exposureMap.deployedState : exposureMap.notDeployedState;
}

/** The edges of a map: two nodes have one, which is dashed only when each reason for it is. */
export function edgeList() {
	const edges = new Map<string, MapEdge>();
	return {
		add(from: string, to: string, dashed: boolean) {
			const id = `${from} ${to}`;
			edges.set(id, { id, from, to, dashed: dashed && (edges.get(id)?.dashed ?? true) });
		},
		all: (): MapEdge[] => [...edges.values()]
	};
}

/** The edges that lead on from the node to the right, or that lead to it from the left. */
function follow({ edges }: ExposureMap, id: string, right: boolean): Set<string> {
	const path = new Set<string>();
	const seen = new Set<string>();
	const open = [id];
	for (let at = open.pop(); at !== undefined; at = open.pop()) {
		if (seen.has(at)) continue;
		seen.add(at);
		for (const edge of edges) {
			if ((right ? edge.from : edge.to) !== at) continue;
			path.add(edge.id);
			open.push(right ? edge.to : edge.from);
		}
	}
	return path;
}

/** The heavier path of a node: what leads to it and on from it. That of the centre goes by the node that the reader came from. */
export function pathOf(map: ExposureMap, id: string | undefined): Set<string> {
	if (id === undefined) return new Set();
	const through = (one: string) => [...follow(map, one, true), ...follow(map, one, false)];
	const node = (of: string | undefined) => map.nodes.find((one) => one.id === of);
	const [here, from] = [node(id), node(map.cameFrom)];
	if (!here?.centre || !from) return new Set(through(id));
	if (TIERS.indexOf(from.tier) < TIERS.indexOf(here.tier)) return new Set(through(from.id));
	const onward = follow(map, id, true);
	const between = [...follow(map, from.id, false)].filter((edge) => onward.has(edge));
	return new Set([...between, ...follow(map, from.id, true)]);
}
