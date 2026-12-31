// What ⌘K asks the server for a typed text (UX-DR6, ARCH38): the findings that match it, the software of a fingerprint, and the Exposure question that it is or leads to.
import createClient from 'openapi-fetch';
import type { paths } from '$lib/api/schema';
import { apiError } from '$lib/envelope';
import { formIn } from '$lib/exposure/centre';
import { questionWords } from '$lib/exposure/question-words';
import { digestIn, formOf, questionQuery } from '$lib/exposure/question';
import { cleanSearch, issuesQuery } from '$lib/issues/filters';
import { settled, type FindingGroup, type FindingList } from '$lib/issues/issues';
import { exposure } from '$lib/messages/exposure';
import { GROUP_WORDS } from '$lib/messages/issues';
import { deploymentWords } from '$lib/software/deployment';
import {
	loadArtifacts,
	sourceHost,
	title,
	type Artifact,
	type ArtifactList
} from '$lib/software/software';
import type { Found } from './registry';
import { BEST, FOUND } from './search';

const FINDINGS = '/api/v1/findings';
const SHORTEST = 2;
const SHOWN = 5;

export type Lookup = {
	/** The text is a complete question. */
	question?: string;
	/** Its first findings are asked for. */
	findings?: string;
	/** The software with this fingerprint is asked for. */
	digest?: string;
};

export function lookupOf(typed: string): Lookup {
	const text = cleanSearch(typed);
	if ([...text].length < SHORTEST) return {};
	const digest = digestIn(text);
	// No finding has a fingerprint in its name. The form of a node says more than its digest, and only images are found by one.
	if (digest)
		return {
			question: formIn(text) ? text : digest,
			...(digest.startsWith('sha256:') ? { digest } : {})
		};
	return { question: formOf(text) && text, findings: text };
}

const loadMatches = async (fetch: typeof globalThis.fetch, q: string): Promise<FindingList> => {
	const api = createClient<paths>({ fetch: (request) => fetch(request) });
	const { data, error, response } = await api.GET(FINDINGS, {
		params: { query: { q, limit: SHOWN } }
	});
	if (!data) throw apiError('GET', FINDINGS, error, response);
	return data;
};

type Signal = { signal: AbortSignal };
/** `settled` waits 250 ms and stops a superseded call, because the read is slow at scale (DW-109). */
export const findingsLookup = (q: string | undefined) => ({
	queryKey: ['findings', 'lookup', q ?? ''],
	queryFn: ({ signal }: Signal) => loadMatches(settled(signal), q ?? ''),
	enabled: q !== undefined,
	staleTime: 10_000
});
export const softwareLookup = (digest: string | undefined) => ({
	queryKey: ['artifacts', 'lookup', digest ?? ''],
	queryFn: ({ signal }: Signal) => loadArtifacts(settled(signal), undefined, digest),
	enabled: digest !== undefined,
	staleTime: 10_000
});

type Go = (path: '/exposure' | '/findings' | '/software', query: string) => void;

const ofFinding = (issue: FindingGroup, go: Go): Found => ({
	id: `finding.${issue.id}`,
	label: `${issue.package.name} ${issue.package.version}`,
	group: 'issues',
	score: FOUND,
	aside: {
		severity: issue.severity,
		id: issue.vulnerability_id,
		exploited: issue.kev,
		words: issue.severity ? undefined : GROUP_WORDS.licence
	},
	// Every status, so that a reviewed finding opens too.
	run: () => go('/findings', issuesQuery({ review: 'all' }, issue.id))
});

const ofSoftware = (item: Artifact, now: number, go: Go): Found => ({
	id: `software.${item.id}`,
	label: title(item),
	group: 'software',
	score: FOUND,
	aside: {
		words: item.deployment ? deploymentWords(item.deployment, now) : sourceHost(item.source)
	},
	run: () => go('/software', `?software=${encodeURIComponent(item.id)}`)
});

const ofQuestion = (q: string, label: string, score: number, go: Go): Found => ({
	// One ID, so that a better name of the same question keeps the highlight.
	id: 'exposure.question',
	label,
	group: 'exposure',
	score,
	run: () => go('/exposure', questionQuery(q))
});

/** The rows of `lookup`, with what the server answered so far. */
export function foundFor(
	{ question, digest }: Lookup,
	answers: { findings?: FindingList; software?: ArtifactList },
	now: number,
	go: Go
): Found[] {
	const findings = answers.findings?.items ?? [];
	const software = answers.software?.items ?? [];
	const rows = [
		...findings.map((issue) => ofFinding(issue, go)),
		...software.map((item) => ofSoftware(item, now, go))
	];
	if (question) {
		// The name comes with the software; a form has its own.
		const words =
			digest && software[0] && !formIn(question)
				? exposure.inside(title(software[0]))
				: questionWords(question);
		return [ofQuestion(question, words, BEST, go), ...rows];
	}
	const first = findings[0]?.package;
	if (!first) return rows;
	const { name, version } = first;
	return [...rows, ofQuestion(`${name}@${version}`, exposure.where(name), FOUND, go)];
}
