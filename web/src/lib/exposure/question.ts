// The question of Exposure (EXPERIENCE Exposure): what the URL holds, the link to a question, and the form that a typed text seems to have.
// NOTE: the server alone decides what a question is; the form here only picks what ⌘K offers.
import type { components } from '$lib/api/schema';

export type SortColumn = components['schemas']['BlastRadiusSoftwareSort'];
export type Reading = 'graph' | 'table';
export type Form = 'vulnerability' | 'package' | 'fingerprint';

/** The most steps that a link holds; older ones are in the Back button of the browser. */
export const MOST_STEPS = 8;

export type ExposureState = {
	/** As typed, trimmed; empty for no question. */
	q: string;
	view: Reading;
	/** The ID of the selected software. */
	software?: string;
	/** The ID of the selected finding: of a fingerprint's answer, or which row of the vulnerability `node` it is in a Table. */
	issue?: string;
	/** The selected node of the map that is no software, and in a fingerprint's answer no finding: a vulnerability, a package, a place or a roll-up; or the form of any node, in the link of a step. */
	node?: string;
	/** The questions before this one, oldest first. */
	from?: readonly string[];
};

export const parseExposure = (params: URLSearchParams): ExposureState => ({
	q: params.get('q')?.trim() ?? '',
	view: params.get('view') === 'table' ? 'table' : 'graph',
	software: params.get('software') ?? undefined,
	issue: params.get('issue') ?? undefined,
	node: params.get('node') ?? undefined,
	from: params
		.getAll('from')
		.map((step) => step.trim())
		.filter((step) => step !== '')
		.slice(-MOST_STEPS)
});

/** `text` in a query, where `:`, `/` and `@` need no escape and stay readable. */
const readable = (text: string): string =>
	encodeURIComponent(text).replace(/%(?:3A|2F|40)/g, decodeURIComponent);

/** "?q=software:acme/payments-api@sha256:9f2c…&from=log4j-core@2.17.0&view=table" */
export function stateQuery({ q, view, software, issue, node, from = [] }: ExposureState): string {
	if (!q) return '';
	return [
		`?q=${readable(q)}`,
		...from.slice(-MOST_STEPS).map((step) => `from=${readable(step)}`),
		...(view === 'table' ? ['view=table'] : []),
		...(software ? [`software=${encodeURIComponent(software)}`] : []),
		...(issue ? [`issue=${encodeURIComponent(issue)}`] : []),
		...(node ? [`node=${readable(node)}`] : [])
	].join('&');
}

/** The link to a new question. */
export const questionQuery = (q: string): string => stateQuery({ q, view: 'graph' });

/** The most characters of a typed question, as `LONGEST` in `question.rs`. */
const LONGEST = 300;
const DIGEST = /^(?:.+@)?(sha256:[0-9a-f]{64})$/i;
const CVE_OR_GHSA = /^(?:CVE-\d{4}-\d{4,}|GHSA(?:-[a-z0-9]{4}){3})$/i;
/** The databases whose IDs can be letters only. */
const OF_LETTERS = /^(?:CGA|DHI)$/i;
/** The server reads these as a node of the map or a fingerprint. */
const OTHER_FORM = /^(?:software|package|vulnerability|place|[Ss][Hh][Aa]256):/;
/** Any version that has a character: "go1.22.3", "r09" and "latest" are versions too. */
const PACKAGE = /^@?[^@\s]+@[^@\s]+$/;

/** The digest of a package archive is in a form only. */
const SOFTWARE = /^software:.+@(sha256:[0-9a-f]{64}|sha512:[0-9a-f]{128}|sha1:[0-9a-f]{40})$/i;

/** The digest in a full fingerprint, in lower case. */
export const digestIn = (text: string): string | undefined =>
	(SOFTWARE.exec(text.trim()) ?? DIGEST.exec(text.trim()))?.[1].toLowerCase();

/** Another database's ID, by the rule of `vulnerability()` in `question.rs`: its name in upper case, or a year after it. */
function isOfAnotherDatabase(text: string): boolean {
	const [, database, rest] = /^([a-z][\w.:]*)-([\w.:]+(?:-[\w.:]+)*)$/i.exec(text) ?? [];
	if (database === undefined || OTHER_FORM.test(text)) return false;
	if (OF_LETTERS.test(database)) return true;
	const named = !/[a-z]/.test(database) || /^openSUSE$/i.test(database);
	return (named || /^\d{4}-/.test(rest)) && /\d/.test(rest);
}

/** The form of a complete vulnerability ID, package or fingerprint; undefined for anything else. */
export function formOf(typed: string): Form | undefined {
	const text = typed.trim();
	if (digestIn(text)) return 'fingerprint';
	if ([...text].length > LONGEST) return undefined;
	if (CVE_OR_GHSA.test(text)) return 'vulnerability';
	if (/^(?:CVE|GHSA)-/i.test(text)) return undefined;
	if (PACKAGE.test(text)) return 'package';
	return isOfAnotherDatabase(text) ? 'vulnerability' : undefined;
}

/** "sha256:9f2c41ab03de…" */
export const shortDigest = (digest: string): string =>
	digest.length > 20 ? `${digest.slice(0, 19)}…` : digest;

/** "sha256:9f2c41…", for a node of the map. */
export const shorterDigest = (digest: string): string =>
	digest.length > 14 ? `${digest.slice(0, 13)}…` : digest;

/** The parts of `name@version`, also of `package:type/name@version`; undefined for another form. */
export function packageIn(q: string): { name: string; version: string } | undefined {
	if (digestIn(q) || /^(?:software|vulnerability|place):/.test(q)) return undefined;
	const text = q.replace(/^package:[^/]*\//, '');
	const at = text.lastIndexOf('@');
	return at > 0
		? { name: text.slice(0, at).trim(), version: text.slice(at + 1).trim() }
		: undefined;
}
