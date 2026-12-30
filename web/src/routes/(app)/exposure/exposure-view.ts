// The page of Exposure as its tests render it, with an answer in the cache, and the parts of it that they read.
import { QueryClient } from '@tanstack/svelte-query';
import { render } from 'svelte/server';
import type { User } from '$lib/auth/session';
import { text } from '$lib/design/rendered';
import { questionKey, type Answer } from '$lib/exposure/ask';
import { neighboursQuery } from '$lib/exposure/neighbours';
import type { Reading } from '$lib/exposure/question';
import { asPage, section } from '../home-fixtures';
import Harness from '../query-harness.svelte';
import { neighboursIn } from './exposure-fixtures';
import Exposure from './+page.svelte';

export const admin: User = { username: 'ada', role: 'admin' };
export const auditor: User = { username: 'ada', role: 'auditor' };
export type Url = {
	view?: Reading;
	software?: string;
	issue?: string;
	node?: string;
	from?: string[];
};

/** Puts a failed query into the cache. */
export function failing(client: QueryClient, queryKey: readonly unknown[], error: Error) {
	client.setQueryDefaults(queryKey, { retryOnMount: false });
	const state = { status: 'error', error, fetchStatus: 'idle' } as const;
	client.getQueryCache().build(client, { queryKey }).setState(state);
}

/** Puts the answer to `q`, and what its map reads beside it, into the cache. */
export function answered(client: QueryClient, q: string, answer: Answer) {
	client.setQueryData(questionKey(q), answer);
	for (const tier of ['packages', 'copies'] as const)
		client.setQueryData(neighboursQuery(answer, tier).queryKey, neighboursIn(answer, tier));
}

/** The page for `q` with `answer` in the cache: an answer, the error of the question, or nothing yet. */
export function view(
	q: string,
	answer?: Answer | Error,
	url: Url = {},
	user = admin,
	seed?: (client: QueryClient) => void
): string {
	const client = new QueryClient();
	const queryKey = questionKey(q);
	if (answer instanceof Error) failing(client, queryKey, answer);
	else if (answer) answered(client, q, answer);
	seed?.(client);
	const data = { user, q, view: 'graph', ...url };
	return render(Harness, { props: { client, page: asPage(Exposure), data } }).body;
}
export const words = (html: string, marker: string, end: string) => {
	const part = section(html, marker);
	return text(part.slice(0, part.indexOf(end)));
};
export const said = (html: string) => words(html, 'data-answer-words', '</div>');
export const caveats = (html: string) => text(section(html, 'data-caveats'));
export const rows = (html: string) =>
	[...html.matchAll(/<(a|tr)\b[^>]*data-exposure-row[^>]*>([\s\S]*?)<\/\1>/g)].map((m) =>
		text(m[2])
	);
/** The Table without the findings and the packages under its software (Story 6.8). */
export const softwarePart = (html: string) => html.split('data-table-findings')[0];
export const heading = (html: string) => text(html.match(/<h2[\s\S]*?<\/h2>/)?.[0] ?? '');
/** The text of each selected row, and the title of the inspector. */
export const chosen = (html: string) =>
	[...html.matchAll(/<a [^>]*aria-current="true"[^>]*>([\s\S]*?)<\/a>/g)].map((one) =>
		text(one[1])
	);
export const inspected = (html: string) => heading(section(html, 'data-inspector'));
