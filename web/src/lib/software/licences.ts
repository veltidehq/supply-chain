// Licence words of Software detail (Story 7.1): the one line of the Packages cell and tab, and how many markers a package shows.
import type { components } from '$lib/api/schema';
import { licences as words } from '$lib/messages/software';
import { retryWords, type ArtifactDetail } from './software';

export type PackageLicense = components['schemas']['PackageLicense'];

/** A package with more licences shows the rest on a click. */
const SHOWN = 3;

/** Why the licences are not known: not read yet, or the failure and its retry; none once they are read. */
export function licencesGap(detail: ArtifactDetail, now: number): string | undefined {
	const { state, reason, attempt, next_attempt_at } = detail.licenses;
	if (state === 'waiting') return words.waiting;
	if (state !== 'failed') return undefined;
	return `${words.failed(reason ?? '')} ${retryWords(attempt, next_attempt_at, now)}`;
}

/** The cell's one licence line; "fine" only when each package has a licence that we know, and none without packages. */
export function licencesLine(detail: ArtifactDetail, now: number): string | undefined {
	const { state, unknown } = detail.licenses;
	if (state !== 'checked') return licencesGap(detail, now);
	if (detail.packages.count === 0 || unknown === undefined) return undefined;
	return unknown === 0 ? words.fine : words.unknown(unknown);
}

/** A package's markers: the first three, and the rest. */
export const licencesSplit = (list: PackageLicense[]): [PackageLicense[], PackageLicense[]] => [
	list.slice(0, SHOWN),
	list.slice(SHOWN)
];

/** The detail polls while its licences are read: waiting, or a failure whose job runs now. */
export const readingLicences = ({ licenses }: Pick<ArtifactDetail, 'licenses'>): boolean =>
	licenses.state === 'waiting' || (licenses.state === 'failed' && !licenses.next_attempt_at);
