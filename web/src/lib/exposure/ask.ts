// The Exposure calls (ARCH33): one query for one question, which posts it and reads its answer again each second while it runs, and the pages and orders of a completed answer.
import type { QueryClient } from '@tanstack/svelte-query';
import createClient from 'openapi-fetch';
import type { components, paths } from '$lib/api/schema';
import { ApiError, apiError } from '$lib/envelope';
import { abortable } from '$lib/issues/issues';
import type { SortColumn } from './question';

type Schemas = components['schemas'];
export type Answer = Schemas['BlastRadiusQuery'];
type Fetch = typeof globalThis.fetch;

const QUERIES = '/api/v1/blast-radius-queries';
const QUERY = '/api/v1/blast-radius-queries/{id}';
/** Never faster (ARCH33). */
export const ASK_AGAIN_MS = 1_000;
/** A completed answer is asked for again after this, when a page opens it. */
const FRESH_MS = 60_000;
/** Findings, and software, on a page: what the first response has. */
export const PAGE_SIZE = 25;

export type Order = { by: SortColumn; descending: boolean };
export type AnswerPage = {
	order?: Order;
	/** A cursor of one of the two lists: each list has its own pages. */
	software?: string;
	findings?: string;
	/** Only the rows of one node, without pages: `software:<ID>`, `finding:<ID>` or a question. */
	select?: string;
};

export const questionKey = (q: string) => ['exposure', 'question', q] as const;
export const pageKey = (id: string, { order, software, findings, select }: AnswerPage) =>
	[
		'exposure',
		'page',
		id,
		order ? `${order.by} ${order.descending}` : null,
		select !== undefined
			? `select ${select}`
			: software !== undefined
				? `software ${software}`
				: findings !== undefined
					? `findings ${findings}`
					: null
	] as const;

const client = (fetch: Fetch) => createClient<paths>({ fetch: (request) => fetch(request) });

export async function ask(fetch: Fetch, q: string): Promise<Answer> {
	const { data, error, response } = await client(fetch).POST(QUERIES, { body: { query: q } });
	if (!data) throw apiError('POST', QUERIES, error, response);
	return data;
}

export async function readAnswer(
	fetch: Fetch,
	id: string,
	{ order, software, findings, select }: AnswerPage = {}
): Promise<Answer> {
	const { data, error, response } = await client(fetch).GET(QUERY, {
		params: {
			path: { id },
			query: {
				limit: PAGE_SIZE,
				...(order ? { software_sort: order.by, software_descending: order.descending } : {}),
				...(software ? { software_cursor: software } : {}),
				...(findings ? { findings_cursor: findings } : {}),
				...(select ? { select } : {})
			}
		}
	});
	if (!data) throw apiError('GET', QUERY, error, response);
	return data;
}

const status = (error: unknown): number | undefined =>
	error instanceof ApiError ? error.status : undefined;

/** An answer is held for 10 minutes: after that its ID is gone. */
export const isGone = (error: unknown): boolean => status(error) === 404;
/** A cursor of another order, or of an answer that was asked for again. */
export const isBadCursor = (error: unknown): boolean => status(error) === 400;
/** The server read the question and refuses it, so the same text gets the same reply until its data changes. */
export const isRefused = (error: unknown): boolean => status(error) === 422;

/** Asks, or reads the answer again while `last` runs; one that is gone is asked for again. */
export async function next(fetch: Fetch, q: string, last: Answer | undefined): Promise<Answer> {
	if (last?.status === 'running') {
		try {
			return await readAnswer(fetch, last.id);
		} catch (error) {
			if (!isGone(error)) throw error;
		}
	}
	let answer = await ask(fetch, q);
	// A complete answer stays on the page until the new one is complete too.
	while (last?.status === 'completed' && answer.status === 'running') {
		await new Promise((resolve) => setTimeout(resolve, ASK_AGAIN_MS));
		answer = await readAnswer(fetch, answer.id);
	}
	return answer;
}

/** The reads that can fail one after the other before a running question shows as failed. */
const RETRIES = 3;

export const questionQuery = (queries: QueryClient, q: string) => ({
	queryKey: questionKey(q),
	queryFn: ({ signal }: { signal: AbortSignal }) =>
		next(abortable(signal), q, queries.getQueryData<Answer>(questionKey(q))),
	// One lost read does not end a question that runs; a question that was never asked fails at once.
	retry: (failures: number, error: unknown) =>
		failures < RETRIES &&
		!isRefused(error) &&
		status(error) !== 401 &&
		queries.getQueryData<Answer>(questionKey(q))?.status === 'running',
	enabled: q !== '',
	staleTime: FRESH_MS,
	// An answer names its own age, and another one would move the rows under the reader.
	refetchOnWindowFocus: false,
	refetchInterval: ({ state }: { state: { data?: Answer; error: unknown } }) =>
		state.data?.status === 'running' && !state.error ? ASK_AGAIN_MS : (false as const)
});

/** Asks the question from the start: the old answer and its error go first. */
export const askAgain = (queries: QueryClient, q: string): Promise<void> =>
	queries.resetQueries({ queryKey: questionKey(q), exact: true });

/** A page or an order after the first ones of the completed answer `id`. */
export const answerPageQuery = (id: string | undefined, page: AnswerPage) => ({
	queryKey: pageKey(id ?? '', page),
	queryFn: ({ signal }: { signal: AbortSignal }) => readAnswer(abortable(signal), id ?? '', page),
	enabled: id !== undefined && Boolean(page.order ?? page.software ?? page.findings ?? page.select),
	// One answer never changes.
	staleTime: Infinity,
	refetchOnWindowFocus: false,
	placeholderData: (last: Answer | undefined) =>
		last?.id === id && page.select === undefined ? last : undefined
});
