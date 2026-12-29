// The findings of a fingerprint's answer as rows (UX-DR23): each with the review status at the software that the answer is centred on, in their severity groups.
import { statusAt, type FindingGroup, type VendorClaim } from '$lib/issues/issues';
import { GROUP_WORDS, type SeverityGroup } from '$lib/messages/issues';
import type { ReviewStatus } from '$lib/messages/catalogue';
import { findingsAt, type SoftwareRow } from './answer';
import type { Answer } from './ask';

export type FindingRow = { issue: FindingGroup; claims: VendorClaim[] };

/** The status of the finding `issue` at the software `row`, which the answer is about. */
const statusIn = (row: SoftwareRow | undefined, issue: FindingGroup): ReviewStatus =>
	(row && findingsAt(row).find(({ id }) => id === issue.id)?.status) ?? issue.triage_status;

/** The findings of `page`, each with its status at `software`. */
export const findingRows = (page: Answer, software: SoftwareRow | undefined): FindingRow[] =>
	page.findings.items.map(({ issue, vendor_claims: claims }) =>
		findingRow(issue, claims, software)
	);

export const findingRow = (
	issue: FindingGroup,
	claims: VendorClaim[],
	software: SoftwareRow | undefined
): FindingRow => ({ issue: { ...issue, artifact_status: statusIn(software, issue) }, claims });

/** The finding that Review opens: the first that waits, else the first. */
export const firstToReview = (rows: FindingRow[]): FindingRow | undefined =>
	rows.find(({ issue }) => statusAt(issue) === 'untriaged') ?? rows[0];

/** The rows of a page in the severity groups that it has; the server's order stays inside each. */
export const byGroup = (rows: FindingRow[]): { group: SeverityGroup; rows: FindingRow[] }[] =>
	(Object.keys(GROUP_WORDS) as SeverityGroup[])
		.map((group) => ({ group, rows: rows.filter(({ issue }) => issue.group === group) }))
		.filter(({ rows: inGroup }) => inGroup.length > 0);
