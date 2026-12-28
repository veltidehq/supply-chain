// The question of Exposure (EXPERIENCE Exposure): what the URL holds, the link to a question, and the form that a typed text seems to have.
// NOTE: the server alone decides what a question is; the form here only picks what ⌘K offers.
import type { components } from '$lib/api/schema';

export type SortColumn = components['schemas']['BlastRadiusSoftwareSort'];
export type Reading = 'graph' | 'table';
export type Form = 'vulnerability' | 'package' | 'fingerprint';

export type ExposureState = {
	/** As typed, trimmed; empty for no question. */
	q: string;
	view: Reading;
	/** The ID of the selected software. */
	software?: string;
	/** The ID of the selected finding, of a fingerprint's answer. */
	issue?: string;
	/** The selected node of the map that is neither of them: a vulnerability, a package, a place or a roll-up. */
	node?: string;
};

export const parseExposure = (params: URLSearchParams): ExposureState => ({
	q: params.get('q')?.trim() ?? '',
	view: params.get('view') === 'table' ? 'table' : 'graph',
	software: params.get('software') ?? undefined,
	issue: params.get('issue') ?? undefined,
	node: params.get('node') ?? undefined
});

/** "?q=log4j-core@2.17.0&view=table": the `@` before the version stays readable. */
export function stateQuery({ q, view, software, issue, node }: ExposureState): string {
	if (!q) return '';
	const at = q.lastIndexOf('@');
	const question =
		at > 0
			? `${encodeURIComponent(q.slice(0, at))}@${encodeURIComponent(q.slice(at + 1))}`
			: encodeURIComponent(q);
	return [
		`?q=${question}`,
		...(view === 'table' ? ['view=table'] : []),
		...(software ? [`software=${encodeURIComponent(software)}`] : []),
		...(issue ? [`issue=${encodeURIComponent(issue)}`] : []),
		...(node ? [`node=${encodeURIComponent(node)}`] : [])
	].join('&');
}

/** The link to a new question. */
export const questionQuery = (q: string): string => stateQuery({ q, view: 'graph' });

const DIGEST = /^(?:.+@)?(sha256:[0-9a-f]{64})$/i;
const CVE_OR_GHSA = /^(?:CVE-\d{4}-\d{4,}|GHSA(?:-[a-z0-9]{4}){3})$/i;
/** Another database's ID ("ELSA-2021-5206", "RHSA-2021:5206"): its name in upper case, or a year after it. */
const OTHER_ID =
	/^(?:(?:[A-Z][A-Z0-9]*|openSUSE)-[\w.:-]*\d[\w.:-]*|[a-z][a-z0-9]*-\d{4}-[\w.:-]+)$/;
/** The databases whose IDs can be letters only. */
const OF_LETTERS = /^(?:CGA|DHI)(?:-[a-z0-9]{4}){3}$/i;
/** Any version that has a character: "go1.22.3", "r09" and "latest" are versions too. */
const PACKAGE = /^@?[^@\s]+@[^@\s]+$/;

/** The digest in a full fingerprint, in lower case. */
export const digestIn = (text: string): string | undefined =>
	DIGEST.exec(text.trim())?.[1].toLowerCase();

/** The form of a complete vulnerability ID, package or fingerprint; undefined for anything else. */
export function formOf(typed: string): Form | undefined {
	const text = typed.trim();
	if (digestIn(text)) return 'fingerprint';
	if (CVE_OR_GHSA.test(text)) return 'vulnerability';
	if (/^(?:CVE|GHSA)-/i.test(text)) return undefined;
	if (PACKAGE.test(text)) return 'package';
	return OTHER_ID.test(text) || OF_LETTERS.test(text) ? 'vulnerability' : undefined;
}

/** "sha256:9f2c41ab03de…" */
export const shortDigest = (digest: string): string =>
	digest.length > 20 ? `${digest.slice(0, 19)}…` : digest;

/** "sha256:9f2c41…", for a node of the map. */
export const shorterDigest = (digest: string): string =>
	digest.length > 14 ? `${digest.slice(0, 13)}…` : digest;

/** The parts of `name@version`; undefined for another form. */
export function packageIn(q: string): { name: string; version: string } | undefined {
	const at = q.lastIndexOf('@');
	return at > 0 && !digestIn(q)
		? { name: q.slice(0, at).trim(), version: q.slice(at + 1).trim() }
		: undefined;
}
