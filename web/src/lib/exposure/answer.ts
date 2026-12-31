// What an Exposure answer says (UX-DR23, UX-DR40): the question, the subject, the sentences, the scope and the cells of a row. Pure: every number is of the whole answer, never of one page.
import type { components } from '$lib/api/schema';
import { ApiError, errorMessage } from '$lib/envelope';
import type { ReviewStatus } from '$lib/messages/catalogue';
import { exposure, NO_AGENT } from '$lib/messages/exposure';
import { ageWords } from '$lib/messages/home';
import {
	GROUP_WORDS,
	SEVERITY_WORDS,
	type Severity,
	type SeverityGroup
} from '$lib/messages/issues';
import { software, STATE_WORDS } from '$lib/messages/software';
import { percent, secondsBefore } from '$lib/posture/posture';
import { deploymentWords, lastDeployedWords } from '$lib/software/deployment';
import { sourceHost, title } from '$lib/software/software';
import { dbWords } from '$lib/trail/trail';
import type { Answer } from './ask';

type Schemas = components['schemas'];
export type SoftwareRow = Schemas['BlastRadiusSoftware'];
export type FindingAt = Schemas['BlastRadiusFindingStatus'];
export type Place = Schemas['BlastRadiusPlace'];

const GROUPS = Object.keys(GROUP_WORDS) as SeverityGroup[];
const SEVERITIES = Object.keys(SEVERITY_WORDS) as Severity[];

/** What the surface shows for a question. */
export type Shown =
	| { kind: 'none' }
	| { kind: 'asking' }
	/** The vulnerability data has no record of the ID: never a zero (UX-DR40). */
	| { kind: 'unknown'; id: string; updated?: string }
	| { kind: 'not-a-question'; reason: string }
	| { kind: 'failed'; reason: string }
	| { kind: 'running' | 'nothing-checked' | 'answer'; answer: Answer };

/** The state of the question `q`; `now` is when its refusal arrived. */
export function shown(
	q: string,
	{ data, error }: { data?: Answer; error: unknown },
	now: number
): Shown {
	if (!q) return { kind: 'none' };
	if (error instanceof ApiError && error.code === 'no_vulnerability_record')
		return { kind: 'unknown', ...unknownOf(q, error, now) };
	if (error instanceof ApiError && error.code === 'invalid_identifier')
		return { kind: 'not-a-question', reason: error.message };
	// A page that asks again in the background keeps the answer it has.
	if (error && data?.status !== 'completed') return { kind: 'failed', reason: errorMessage(error) };
	if (!data) return { kind: 'asking' };
	if (data.status === 'failed')
		return { kind: 'failed', reason: data.failure ?? errorMessage(undefined) };
	if (data.status === 'running') return { kind: 'running', answer: data };
	const nothing =
		data.query.kind !== 'place' && data.progress.total === 0 && data.unmatched_places.length === 0;
	return { kind: nothing ? 'nothing-checked' : 'answer', answer: data };
}

function unknownOf(
	q: string,
	{ details }: ApiError,
	now: number
): { id: string; updated?: string } {
	const { id, db_version: version, freshness } = details ?? {};
	const feeds = Array.isArray(freshness) ? (freshness as Schemas['FreshnessFeed'][]) : [];
	const at = feeds.find(({ feed }) => feed === 'vulnerability_db')?.as_of;
	return {
		id: typeof id === 'string' ? id : q,
		updated: version && at ? ageWords(secondsBefore(at, new Date(now).toISOString())) : undefined
	};
}

/** The one software that a fingerprint's answer is about: the first; another source can have it too. */
export const centre = (answer: Answer | undefined): SoftwareRow | undefined =>
	answer?.query.kind === 'digest' ? answer.software.items[0] : undefined;

/** Whether any cluster agent has reported, so that the answer knows where software runs. */
export const reported = ({ counts }: Answer): boolean => counts.deployed !== undefined;

/** The answer in words, one sentence each. */
export function sentences(answer: Answer): string[] {
	const { counts, progress, provenance } = answer;
	if (answer.query.kind === 'digest') return ofFingerprint(answer);
	if (answer.query.kind === 'place') return ofPlace(answer);
	if (counts.software === 0) {
		const zero = exposure.nobody(
			progress.total,
			percent(progress.total, provenance.coverage.in_scope)
		);
		const why = whyNobody(answer.query.kind, provenance.caveats);
		return why ? [zero, why] : [zero];
	}
	return [
		exposure.haveIt(counts.software),
		counts.deployed === undefined
			? NO_AGENT
			: exposure.split(counts.deployed, counts.software - counts.deployed)
	];
}

/** Why no software has the package, or what a zero about an advisory leaves out. NOTE: the server says it only as a caveat (`paths.rs`, `answer.rs`), which also stays on the page. */
function whyNobody(kind: Answer['query']['kind'], caveats: string[]): string | undefined {
	if (kind === 'vulnerability')
		return caveats.some((caveat) => caveat.includes(' that this answer does not cover: '))
			? exposure.advisoryOnly
			: undefined;
	if (kind !== 'package') return undefined;
	if (
		caveats.some((caveat) => /^No software in scope has a package with this name\.$/.test(caveat))
	)
		return exposure.noSuchPackage;
	const other = /^Software in scope has this package only in other versions: (.+)\.$/;
	const versions = caveats.flatMap((caveat) => other.exec(caveat)?.[1] ?? [])[0];
	return versions && exposure.otherVersions(versions);
}

/** What a place runs. NOTE: only a caveat says that software after the first page is not checked (`answer.rs`). */
function ofPlace({ counts, provenance }: Answer): string[] {
	if (counts.copies === undefined) return [NO_AGENT];
	if (counts.software === 0) return [exposure.nothingThere];
	const one = counts.software === 1;
	const unknown = provenance.caveats.some((caveat) =>
		/so its findings are not known\.$/.test(caveat)
	);
	return [
		exposure.runThere(counts.software, counts.copies),
		counts.findings === 0 && unknown
			? exposure.unknownThere(one)
			: exposure.findingsThere(one, counts.findings),
		...(counts.findings > 0 && unknown ? [exposure.moreThere] : [])
	];
}

const total = (places: Place[]): number => places.reduce((sum, { copies }) => sum + copies, 0);

function ofFingerprint(answer: Answer): string[] {
	const one = centre(answer);
	if (!one) {
		const unknown = exposure.unknownFingerprint(answer.progress.total);
		if (answer.unmatched_places.length > 0)
			return [unknown, exposure.runsUnmatched(answer.unmatched_places.length)];
		return [unknown, reported(answer) ? exposure.runsNowhere : NO_AGENT];
	}
	const name = title(one.software);
	const checked = one.software.state === 'checked';
	const runs = one.places.length
		? exposure.runs(one.places.length, total(one.places))
		: exposure.notDeployed;
	const packages = answer.packages
		.filter(({ findings }) => findings > 0)
		.map(({ package: { name, version } }) => `${name} ${version}`);
	return [
		checked || answer.counts.findings > 0
			? exposure.openFindings(name, answer.counts.findings)
			: exposure.findingsUnknown(name),
		reported(answer) ? runs : NO_AGENT,
		...(packages.length > 0 ? [exposure.fromPackages(packages)] : []),
		...alsoIn(answer)
	];
}

/** The other sources that have the same fingerprint, by their host. */
function alsoIn({ software: { items } }: Answer): string[] {
	const others = items
		.slice(1)
		.map((row) => `${title(row.software)} (${sourceHost(row.software.source)})`);
	return others.length > 0 ? [exposure.alsoIn(others)] : [];
}

/** The groups of the findings of the answer, without the empty ones. */
export const groupsOf = ({ counts }: Answer): { group: SeverityGroup; count: number }[] =>
	GROUPS.map((group) => ({ group, count: counts.groups[group] })).filter(({ count }) => count > 0);

/** The highest severity of the exploited findings: the first one has it, as the server sorts them. */
export const exploitedSeverity = ({ findings: { items } }: Answer): Severity | undefined =>
	items.find(({ issue }) => issue.group === 'exploited')?.issue.severity;

/** The CVSS score of the only finding; none with more, as each has its own. */
export const onlyScore = (answer: Answer): number | undefined =>
	answer.counts.findings === 1
		? answer.findings.items[0]?.issue.details?.cvss?.[0]?.base_score
		: undefined;

/** "Answered 38 min ago": the last check of any software, against the answer's own time. */
export const answeredWords = (answer: Answer): string | undefined =>
	answer.checked_at &&
	exposure.answered(ageWords(secondsBefore(answer.checked_at, answeredAt(answer))));

export const answeredAt = (answer: Answer): string => answer.completed_at ?? answer.created_at;

/** The software that the question cannot cover, because it is not checked. */
export const unchecked = ({ provenance, progress }: Answer): number =>
	Math.max(0, provenance.coverage.in_scope - progress.total);

/** "How we know: Syft v1.57.2 · Grype DB v6.1.10 (5 Dec) · checked 38 min ago" */
export function sourceWords(answer: Answer): string | undefined {
	const of = (name: string) => answer.provenance.sources.filter((source) => source.name === name);
	const syft = of('syft')[0]?.version;
	const databases = of('grype_db');
	const db = (databases.find(({ current }) => current) ?? databases[0])?.version;
	if (!syft || !db) return undefined;
	const checked =
		answer.checked_at && ageWords(secondsBefore(answer.checked_at, answeredAt(answer)));
	return software.howWeKnow(syft.startsWith('v') ? syft : `v${syft}`, dbWords(db), checked);
}

/** The findings of the answer at one piece of software, over its packages in the order of the answer. */
export const findingsAt = (row: SoftwareRow): FindingAt[] =>
	row.packages.flatMap(({ findings }) => findings).sort((a, b) => a.position - b.position);

/** The highest of `severities`; none when nothing has one. */
export const highest = (severities: (Severity | undefined)[]): Severity | undefined =>
	SEVERITIES.find((severity) => severities.includes(severity));

/** The worst severity of the findings at the software, exploited or not; none without a finding, or with licences only. */
export const worst = (row: SoftwareRow): Severity | undefined =>
	highest(findingsAt(row).map(({ severity }) => severity));

/** What a row without a severity says: only checked software has no finding that we know of. */
export const noSeverityWords = (row: SoftwareRow): string => {
	const { state } = row.software;
	if (findingsAt(row).length > 0) return GROUP_WORDS.licence;
	return state === 'checked' ? exposure.noFindings : STATE_WORDS[state];
};

/** What the empty list of a fingerprint says: software that is not checked has no zero. */
export const noRowsWords = (answer: Answer): string => {
	const state = centre(answer)?.software.state;
	return state === undefined || state === 'checked' ? exposure.noRows : STATE_WORDS[state];
};

export const exploitedAt = (row: SoftwareRow): boolean => findingsAt(row).some(({ kev }) => kev);

/** The review cell: one status that every finding there has, or how many still wait. */
export function reviewAt(
	row: SoftwareRow
): { status: ReviewStatus } | { words: string } | undefined {
	const findings = findingsAt(row);
	if (findings.length === 0) return undefined;
	if (findings.every(({ status }) => status === findings[0].status))
		return { status: findings[0].status };
	const waiting = findings.filter(({ status }) => status === 'untriaged').length;
	return {
		words: waiting
			? exposure.notReviewed(waiting, findings.length)
			: exposure.allReviewed(findings.length)
	};
}

/** The finding that Review opens: the first that is not reviewed, else the first. */
export const toReview = (row: SoftwareRow): FindingAt | undefined => {
	const findings = findingsAt(row);
	return findings.find(({ status }) => status === 'untriaged') ?? findings[0];
};

/** "How it got it": the packages of the answer in the software. */
export const packagesIn = (row: SoftwareRow): string[] =>
	row.packages.map(({ package: { name, version } }) => `${name} ${version}`);

export const isDeployed = (row: SoftwareRow): boolean => row.places.length > 0;

/** Yes, No, or Not known before a cluster agent has reported. */
export const deployedWords = (row: SoftwareRow, known: boolean): string => {
	if (!known) return exposure.notKnown;
	return isDeployed(row) ? exposure.yes : exposure.no;
};

/** Line 2 of a list row: "prod-eu-west · 4 copies", "Last deployed 12 days ago". */
export function whereLine(row: SoftwareRow, known: boolean, now: number): string {
	if (!known) return exposure.whereUnknown;
	return row.software.deployment
		? deploymentWords(row.software.deployment, now)
		: software.notDeployed;
}

export const placeWords = (place: Place): string =>
	software.locationPath(place.cluster, place.namespace, place.workload_name);

/** The table cell: the first place and how many more; when it last ran. */
export function whereCell(row: SoftwareRow, known: boolean, now: number): string {
	if (!known) return exposure.notKnown;
	const [first, ...more] = row.places;
	if (first) return exposure.morePlaces(placeWords(first), more.length);
	return row.software.deployment
		? lastDeployedWords(row.software.deployment, now)
		: software.notDeployed;
}

export const copiesOf = (row: SoftwareRow): number => total(row.places);

/** What is read out when the answer slot changes; none while a question starts, and none of the numbers that still grow. */
export function spokenWords(view: Shown): string | undefined {
	if (view.kind === 'answer') return sentences(view.answer).join(' ').replaceAll('**', '');
	if (view.kind === 'nothing-checked') return exposure.nothingChecked;
	if (view.kind === 'running') return exposure.asking;
	if (view.kind !== 'unknown') return undefined;
	return view.updated
		? `${exposure.noData(view.id)} ${exposure.dataUpdated(view.updated)}`
		: exposure.noDataYet(view.id);
}
