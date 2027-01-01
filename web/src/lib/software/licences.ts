// Licence words of Software detail (Story 7.1): the line of the Packages cell and tab, as the licence policy judges it (Story 7.3), with its source, the other results beside it (Story 7.2), and how many markers a package shows.
import type { components } from '$lib/api/schema';
import { LICENCE_FROM, licences as words } from '$lib/messages/software';
import { retryWords, type ArtifactDetail, type PackageList } from './software';

export type PackageLicense = components['schemas']['PackageLicense'];
export type PackageLicenseResult = components['schemas']['PackageLicenseResult'];
type LicenseJudgement = components['schemas']['LicenseJudgement'];
export type PackagesNotInSbom = components['schemas']['PackagesNotInSbom'];

/** A package with more licences shows the rest on a click. */
const SHOWN = 3;

/** Why the licences are not known: not read yet, or the failure and its retry; none once they are read. */
export function licencesGap(detail: ArtifactDetail, now: number): string | undefined {
	const { state, reason, attempt, next_attempt_at } = detail.licenses;
	if (state === 'waiting') return words.waiting;
	if (state !== 'failed') return undefined;
	return `${words.failed(reason ?? '')} ${retryWords(attempt, next_attempt_at, now)}`;
}

/** The cell's one licence line; none without packages. */
export function licencesLine(detail: ArtifactDetail, now: number): string | undefined {
	const { state, unknown } = detail.licenses;
	if (state !== 'checked') return licencesGap(detail, now);
	const extra = detail.licenses.not_in_sbom?.count ?? 0;
	if (detail.packages.count + extra === 0 || unknown === undefined) return undefined;
	return readLine(detail.licenses.policy, unknown);
}

/** What applies of a result: violations, warnings, unknown licences; "fine" only for none of them, and never before the policy has judged it. */
function readLine(policy: LicenseJudgement | undefined, unknown: number): string {
	if (!policy) return words.notJudged;
	const sentences = [
		...(policy.violations > 0 ? [words.against(policy.violations)] : []),
		...(policy.warnings > 0 ? [words.warned(policy.warnings)] : []),
		...(unknown > 0 ? [words.unknown(unknown)] : [])
	];
	return sentences.join(' ') || words.fine;
}

/** "From the image": what the result that counts was read from; none before an SBOM is stored. */
export const licencesFrom = ({ licenses }: Pick<ArtifactDetail, 'licenses'>): string | undefined =>
	licenses.source && LICENCE_FROM[licenses.source];

/** One result of the tab: its line, its source, and the packages that only it found. */
export type ResultLine = { text: string; from: string; extra?: PackagesNotInSbom };

/** A line for each result, the one that counts first; none while the stored SBOM's is the only one. */
export function resultLines(detail: ArtifactDetail, now: number): ResultLine[] {
	const { licenses } = detail;
	const others = licenses.others ?? [];
	if (others.length === 0 && (licenses.source ?? 'sbom') === 'sbom') return [];
	const current = licencesLine(detail, now);
	const from = licencesFrom(detail);
	return [
		...(current && from ? [{ text: current, from, extra: licenses.not_in_sbom }] : []),
		...others.map((other) => ({
			text: readLine(other.policy, other.unknown),
			from: LICENCE_FROM[other.source],
			extra: other.not_in_sbom
		}))
	];
}

/** "12 packages have different licences in the two results."; none when all are the same. */
export function differingLine({ licenses }: ArtifactDetail): string | undefined {
	const count = Math.max(0, ...(licenses.others ?? []).map((other) => other.differing ?? 0));
	return count > 0 ? words.differing(count) : undefined;
}

const said = ({ listed, licenses }: PackageLicenseResult) => JSON.stringify([listed, licenses]);

/** What each result says about a package, when that is not the same or only one result knows it; else none, and its licences show one time. */
export function apart(item: PackageList['items'][number]): PackageLicenseResult[] {
	const results = item.license_results ?? [];
	const same =
		item.licenses !== undefined && results.every((one) => said(one) === said(results[0]));
	return same ? [] : results;
}

/** A package's markers: the first three, and the rest. */
export const licencesSplit = (list: PackageLicense[]): [PackageLicense[], PackageLicense[]] => [
	list.slice(0, SHOWN),
	list.slice(SHOWN)
];

/** The detail polls while its licences are read: waiting, a failure whose job runs now, or not judged by the policy yet. */
export const readingLicences = ({ licenses }: Pick<ArtifactDetail, 'licenses'>): boolean =>
	licenses.state === 'waiting' ||
	(licenses.state === 'failed' && !licenses.next_attempt_at) ||
	(licenses.state === 'checked' && !licenses.policy);
