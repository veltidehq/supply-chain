// The map of a place (UX-DR24), drawn around its workload: the software that runs there on the left, its copies by name on the right.
import { exposure } from '$lib/messages/exposure';
import { exposureMap } from '$lib/messages/exposure-map';
import type { Drawn } from './answer-map';
import type { Place } from './answer';
import type { Answer } from './ask';
import { edgeList, ids, labelOf, stateWords, type ExposureMap, type MapNode } from './map';
import { copiesNode, copyNode, moreNode, softwareNode } from './map-nodes';

export function placeMap(
	answer: Answer,
	place: Place,
	drawn: Pick<Drawn, 'software' | 'copies' | 'copiesTotal'>,
	now: number
): ExposureMap {
	const { counts } = answer;
	const { tier, tiers } = exposureMap;
	const id = ids.place(place);
	const edges = edgeList();
	const nodes: MapNode[] = [];

	for (const one of drawn.software) {
		nodes.push(softwareNode(one, undefined, true, now));
		edges.add(ids.software(one.software.id), id, false);
	}
	const hidden = counts.software - drawn.software.length;
	if (hidden > 0) {
		nodes.push(moreNode('deployed', hidden, true));
		edges.add(ids.more('deployed'), id, false);
	}

	// Nothing there any more is news for the next question, not for this answer.
	const total = drawn.copiesTotal || (counts.copies ?? 0);
	const where = `${place.cluster}/${place.namespace}`;
	nodes.push({
		id,
		tier: 'place',
		subject: { kind: 'place', place, copies: total },
		name: place.workload_name,
		facts: [{ text: exposureMap.centre }, { text: where }],
		deployed: true,
		label: labelOf(
			`${where}/${place.workload_name}`,
			exposure.columns.place,
			exposureMap.centre,
			stateWords(true, true),
			exposureMap.copies(total)
		),
		centre: true
	});

	const { copies = [] } = drawn;
	// Without the names, how many there are is still known.
	const right =
		copies.length > 0
			? copies.map((copy, row) => copyNode(place, copy, row, false))
			: [copiesNode({ ...place, copies: total }, 0)];
	const unread = copies.length > 0 ? total - copies.length : 0;
	if (unread > 0) right.push(moreNode('copies', unread, true, copies.length));
	nodes.push(...right);
	for (const one of right) edges.add(id, one.id, false);

	return {
		tiers: [
			{ tier: 'software', label: tier(tiers.software, counts.software) },
			{ tier: 'place', label: place.workload_name, centre: true },
			{ tier: 'copies', label: tier(tiers.copies, total) }
		],
		nodes,
		edges: edges.all(),
		rows: right.length,
		shape: 'place'
	};
}
