// The question of Exposure and its subject in words (EXPERIENCE Exposure, UX-DR23, UX-DR24): typed, or in the exact form of a node.
import { exposure } from '$lib/messages/exposure';
import { title } from '$lib/software/software';
import { centre } from './answer';
import type { Answer } from './ask';
import { formIn, placeOf } from './centre';
import { digestIn, packageIn, shortDigest } from './question';

const isDigest = (q: string, answer: Answer | undefined): boolean =>
	answer ? answer.query.kind === 'digest' : digestIn(q) !== undefined;

/** "Where are we exposed to log4j-core?", "What is in payments-api 3.4.1, and where does it run?" */
export function questionWords(q: string, answer?: Answer): string {
	const digest = digestIn(q);
	if (isDigest(q, answer)) {
		const one = centre(answer);
		return exposure.inside(one ? title(one.software) : shortDigest(digest ?? q));
	}
	const form = formIn(q);
	if (form?.kind === 'place') return exposure.runsThere(placeOf(form));
	return exposure.where(form?.kind === 'vulnerability' ? form.id : packageOf(q, answer).name);
}

/** The package that the question asks for: that of the answer says where a name with an `@` ends. */
function packageOf(q: string, answer?: Answer): { name: string; version?: string } {
	const [only, ...others] = formIn(q)?.kind === 'package' ? (answer?.packages ?? []) : [];
	return (only && others.length === 0 ? only.package : packageIn(q)) ?? { name: q };
}

/** The query button: the subject as typed, then what it stands for. */
export function subject(q: string, answer?: Answer): { main: string; id?: string; mono?: string } {
	const digest = digestIn(q);
	if (digest) {
		const one = centre(answer);
		return one
			? { main: title(one.software), mono: shortDigest(digest) }
			: { main: shortDigest(digest) };
	}
	const form = formIn(q);
	if (form?.kind === 'place') return { main: placeOf(form) };
	const asked = packageOf(q, answer);
	if (asked.version !== undefined) {
		const only =
			answer?.status === 'completed' && answer.counts.findings === 1
				? answer.findings.items[0]?.issue.vulnerability_id
				: undefined;
		return { main: `${asked.name} ${asked.version}`.trim(), id: only };
	}
	const key = answer?.vulnerability?.id;
	// An alias shows with its key ID; the key ID alone shows one time (N4).
	const main = form?.kind === 'vulnerability' ? form.id : q;
	return { main, id: key && key.toLowerCase() !== main.toLowerCase() ? key : undefined };
}
