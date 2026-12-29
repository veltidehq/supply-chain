// The four exact forms of a node of the map (EXPERIENCE "First version of the moving map", UX-DR24): the question that a node asks, the words of a step, and which node a step names. Pure.
import type { Answer } from './ask';
import type { Place, SoftwareRow } from './answer';
import { ids, isStop, labelOf, lastPart, type ExposureMap, type MapNode } from './map';
import { digestIn, packageIn, shorterDigest } from './question';
import { exposureMap } from '$lib/messages/exposure-map';

export type NodeForm =
	| { kind: 'software'; name: string; digest: string }
	/** `text` is `<name>@<version>`: both can have an `@`, so only a package says where it splits. */
	| { kind: 'package'; type: string; text: string }
	| { kind: 'vulnerability'; id: string }
	| { kind: 'place'; cluster: string; namespace: string; workloadKind: string; workload: string };

/** The node that `text` asks for in an exact form; undefined for a typed question. */
export function formIn(text: string): NodeForm | undefined {
	const [, form, rest] = /^(software|package|vulnerability|place):(.+)$/.exec(text) ?? [];
	if (form === 'software') {
		const digest = digestIn(text);
		return digest ? { kind: form, name: rest.slice(0, rest.lastIndexOf('@')), digest } : undefined;
	}
	if (form === 'package') {
		const at = rest.indexOf('/');
		return at >= 0 && rest.indexOf('@', at + 2) > 0
			? { kind: form, type: rest.slice(0, at), text: rest.slice(at + 1) }
			: undefined;
	}
	if (form === 'vulnerability') return { kind: form, id: rest };
	// Only the name of a cluster can have a `/`.
	const [, cluster, namespace, workloadKind, workload] =
		/^(.+)\/([^/]+)\/([^/]+)\/([^/]+)$/.exec(form === 'place' ? rest : '') ?? [];
	return workload ? { kind: 'place', cluster, namespace, workloadKind, workload } : undefined;
}

export const softwareForm = (name: string, digest: string): string => `software:${name}@${digest}`;

/** The question that a click on `node` asks; none for a roll-up, for text, and for a licence, which is no vulnerability. */
export function questionOf({ subject, severity }: MapNode): string | undefined {
	switch (subject.kind) {
		case 'software':
			return softwareForm(subject.row.software.name, subject.row.digest);
		case 'package':
			return ids.package(subject.entry.package);
		case 'vulnerability':
			return severity === 'licence'
				? undefined
				: ids.vulnerability(subject.findings[0].vulnerability_id);
		case 'place':
		case 'copies':
		case 'copy':
			return ids.place(subject.place);
		default:
			return undefined;
	}
}

/** Whether `answer` is about `node` already, so that a click only selects it. */
export function isAbout(answer: Answer, { subject }: MapNode): boolean {
	const { kind, text } = answer.query;
	if (subject.kind === 'software')
		return kind === 'digest' && subject.row.digest === answer.software.items[0]?.digest;
	if (subject.kind === 'package') return kind === 'package' && answer.packages.length === 1;
	if (subject.kind === 'vulnerability') {
		const id = subject.findings[0].vulnerability_id;
		return kind === 'vulnerability' && (answer.vulnerability?.id ?? id) === id;
	}
	if (subject.kind === 'place' || subject.kind === 'copies' || subject.kind === 'copy')
		return kind === 'place' && ids.place(subject.place) === text;
	return false;
}

const isPlace = (form: NodeForm, place: Place): boolean =>
	form.kind === 'place' &&
	form.cluster === place.cluster &&
	form.namespace === place.namespace &&
	form.workloadKind === place.workload_kind &&
	form.workload === place.workload_name;

/** Whether `text`, a form or a typed fingerprint, names this software. */
export function namesSoftware(text: string, row: SoftwareRow): boolean {
	const form = formIn(text);
	if (form) return form.kind === 'software' && softwareForm(row.software.name, row.digest) === text;
	return digestIn(text) === row.digest;
}

/** The package version as the server matches a typed one: with or without `v` and epoch, and "2.x" for a prefix. */
function covers(asked: string, version: string): boolean {
	const bare = (text: string) => text.replace(/^v(?=\d)/i, '').toLowerCase();
	const [whole, short] = [bare(version), bare(version.replace(/^\d+:/, ''))];
	const [, prefix] = /^(.*)\.[x*]$/i.exec(asked) ?? [];
	if (prefix === undefined) return [whole, short].includes(bare(asked));
	// "1.x" must not match the epoch of "1:3.0.7".
	const against = prefix.includes(':') ? whole : short;
	return against.startsWith(bare(prefix)) && !/^\d/.test(against.slice(bare(prefix).length));
}

/** Python takes "zope_interface" and "zope.interface" as one name. */
const pythonName = (name: string): string => name.toLowerCase().replace(/[-_.]+/g, '-');

type Package = Answer['packages'][number]['package'];
export function namesPackage(text: string, one: Package): boolean {
	const form = formIn(text);
	if (form) return form.kind === 'package' && ids.package(one) === text;
	const asked = packageIn(text);
	return (
		asked !== undefined &&
		(asked.name.toLowerCase() === one.name.toLowerCase() ||
			(one.type === 'python' && pythonName(asked.name) === pythonName(one.name))) &&
		covers(asked.version, one.version)
	);
}

type Finding = { vulnerability_id: string; details?: { aliases?: string[] } };
export function namesFinding(text: string, { vulnerability_id: id, details }: Finding): boolean {
	const form = formIn(text);
	if (form ? form.kind !== 'vulnerability' : packageIn(text) || digestIn(text)) return false;
	const asked = (form?.kind === 'vulnerability' ? form.id : text).toLowerCase();
	return [id, ...(details?.aliases ?? [])].some((one) => one.toLowerCase() === asked);
}

export const namesPlace = (text: string, place: Place): boolean => {
	const form = formIn(text);
	return form !== undefined && isPlace(form, place);
};

/** Whether `node` is what the step `text` asked about. */
export function names(text: string, { subject }: MapNode): boolean {
	switch (subject.kind) {
		case 'software':
			return namesSoftware(text, subject.row);
		case 'package':
			return namesPackage(text, subject.entry.package);
		case 'vulnerability':
			return subject.findings.some((one) => namesFinding(text, one));
		case 'place':
			return namesPlace(text, subject.place);
		default:
			return false;
	}
}

/** Whether the rows of `text` are perhaps on a later page of `answer`, which then has to be asked for them. */
export function isLater({ software, findings, query }: Answer, text: string): boolean {
	const form = formIn(text);
	const kind = form?.kind ?? (digestIn(text) ? 'software' : packageIn(text) ? 'package' : 'other');
	if (kind === 'software' || kind === 'place')
		return (
			query.kind !== 'digest' &&
			software.page.next_cursor !== undefined &&
			!software.items.some((row) =>
				kind === 'software'
					? namesSoftware(text, row)
					: row.places.some((place) => namesPlace(text, place))
			)
		);
	// An answer has all of its packages.
	return (
		kind !== 'package' &&
		findings.page.next_cursor !== undefined &&
		!findings.items.some(({ issue }) => namesFinding(text, issue))
	);
}

/** The packages without a finding are one group on the map: it stands for each of them that is not drawn. */
export const groupOf = (map: ExposureMap, text: string): MapNode | undefined =>
	formIn(text)?.kind === 'package' || (!formIn(text) && packageIn(text))
		? map.nodes.find(({ id }) => id === ids.rest)
		: undefined;

/** `map` with "Came from here" on the node that the step names: only on one that the answer has. */
export function withCameFrom(map: ExposureMap, step: string | undefined): ExposureMap {
	if (step === undefined) return map;
	const found =
		map.nodes.find((node) => isStop(node) && !node.centre && names(step, node)) ??
		groupOf(map, step);
	if (!found) return map;
	const label = labelOf(found.label, exposureMap.cameFrom);
	return {
		...map,
		cameFrom: found.id,
		nodes: map.nodes.map((node) => (node === found ? { ...node, label, cameFrom: true } : node))
	};
}

/** A step of the trail: "payments-api 3.4.1" while its answer is known, else its text. */
export function stepWords(text: string, answer?: Answer): { name: string; version?: string } {
	const digest = digestIn(text);
	const form = formIn(text);
	if (digest) {
		const row = answer?.query.kind === 'digest' ? answer.software.items[0] : undefined;
		if (row) return { name: lastPart(row.software.name), version: row.software.version };
		const short = shorterDigest(digest);
		return form?.kind === 'software'
			? { name: lastPart(form.name), version: short }
			: { name: short };
	}
	if (form?.kind === 'vulnerability') return { name: form.id };
	if (form?.kind === 'place') return { name: placeOf(form) };
	const [only, ...others] = form ? (answer?.packages ?? []) : [];
	return (only && others.length === 0 ? only.package : packageIn(text)) ?? { name: text };
}

/** "prod-eu-west/payments/payments-api" */
export const placeOf = ({
	cluster,
	namespace,
	workload
}: Extract<NodeForm, { kind: 'place' }>): string => `${cluster}/${namespace}/${workload}`;
