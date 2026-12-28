// The model of the Exposure map (UX-DR23): its nodes, its edges and its tiers, without a layout; `answer-map.ts` and `software-map.ts` make it.
import type { SeverityGroup } from '$lib/messages/issues';
import { exposureMap } from '$lib/messages/exposure-map';
import type { FindingGroup } from '$lib/issues/issues';
import type { Place, SoftwareRow } from './answer';
import type { Answer } from './ask';

export type Tier = 'vulnerability' | 'package' | 'software' | 'place' | 'copies';
export const TIERS: readonly Tier[] = ['vulnerability', 'package', 'software', 'place', 'copies'];
/** What a tier draws at first, and what a roll-up adds. */
export const TIER_LIMIT = 25;

/** What a roll-up holds. */
export type Opens = 'vulnerabilities' | 'packages' | 'deployed' | 'not_deployed' | 'places';
export type AnswerPackage = Answer['packages'][number];

/** What a node stands for; `last` and `note` are text and no node to visit. */
export type Subject =
	| { kind: 'vulnerability'; findings: FindingGroup[] }
	| { kind: 'package'; entry: AnswerPackage }
	| { kind: 'software'; row: SoftwareRow }
	| { kind: 'place' | 'copies'; place: Place; copies: number }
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
	severity?: SeverityGroup;
	exploited?: boolean;
	/** Absent while nobody knows, or while undrawn software decides it. */
	deployed?: boolean;
	/** The accessible name: name, tier and state. */
	label: string;
	/** The middle of the node in rows from the top; absent when the layout follows what the node leads to. */
	row?: number;
	centre?: boolean;
};
export type MapEdge = { id: string; from: string; to: string; dashed: boolean };
export type ExposureMap = {
	/** Every tier, also an empty one, from left to right. */
	tiers: { tier: Tier; label: string; centre?: boolean }[];
	nodes: MapNode[];
	edges: MapEdge[];
	/** How many rows there are. */
	rows: number;
	/** The first row under the "Not deployed" rule. */
	rule?: number;
	/** The map of a fingerprint is drawn around its software. */
	centred: boolean;
};

export const packageKey = ({ type, name, version }: AnswerPackage['package']): string =>
	`${type}/${name}@${version}`;
export const placeKey = ({ cluster_id, namespace, workload_kind, workload_name }: Place): string =>
	`${cluster_id}/${namespace}/${workload_kind}/${workload_name}`;

export const ids = {
	vulnerability: (id: string): string => `vulnerability:${id}`,
	package: (entry: AnswerPackage['package']): string => `package:${packageKey(entry)}`,
	software: (id: string): string => `software:${id}`,
	place: (place: Place): string => `place:${placeKey(place)}`,
	copies: (place: Place): string => `copies:${placeKey(place)}`,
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

export const stateWords = (deployed: boolean | undefined): string | undefined =>
	deployed === undefined
		? undefined
		: deployed
			? exposureMap.deployedState
			: exposureMap.notDeployedState;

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

/** The edges that lead to the node from the left, and those that lead on from it to the right. */
export function pathOf({ edges }: ExposureMap, id: string | undefined): Set<string> {
	const path = new Set<string>();
	const follow = (from: 'from' | 'to', to: 'from' | 'to') => {
		const seen = new Set<string>();
		const open = id === undefined ? [] : [id];
		for (let at = open.pop(); at !== undefined; at = open.pop()) {
			if (seen.has(at)) continue;
			seen.add(at);
			for (const edge of edges) {
				if (edge[from] !== at) continue;
				path.add(edge.id);
				open.push(edge[to]);
			}
		}
	};
	follow('from', 'to');
	follow('to', 'from');
	return path;
}
