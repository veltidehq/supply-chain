// Stored exports (Story 6.5, FR19): the calls that make, list and download them, their query keys, why one failed in words, and an export as a row and a link back to its view.
import createClient from 'openapi-fetch';
import { resolve } from '$app/paths';
import type { components, paths } from '$lib/api/schema';
import { ApiError, apiError } from '$lib/envelope';
import { questionQuery } from '$lib/exposure/question';
import { filtersOf, issuesQuery } from '$lib/issues/filters';
import { failureReason } from '$lib/issues/review';
import { saveFile } from '$lib/issues/vex';
import { exported, exporting, FORMAT_WORDS, SIZE_UNITS, VIEW_WORDS } from '$lib/messages/exports';
import { dayWords } from '$lib/messages/issues';

type Schemas = components['schemas'];
type Fetch = typeof globalThis.fetch;
export type Export = Schemas['Export'];
export type ExportList = Schemas['ExportList'];
export type ExportInput = Schemas['ExportInput'];
export type Paper = Schemas['ExportPaper'];
/** The formats of the switch; the first is the default. The PDF has a button of its own. */
export const FORMATS = ['csv', 'json'] as const;
export type Format = (typeof FORMATS)[number];
export const PAPERS: readonly Paper[] = ['a4', 'us_letter'];
/** What a surface exports: the view and its options, without the form of the file. */
export type ExportOf = Omit<ExportInput, 'format' | 'paper'>;

const EXPORTS = '/api/v1/exports';
const EXPORT = '/api/v1/exports/{id}';
const FILE = '/api/v1/exports/{id}/file';
export const PAGE_SIZE = 25;
/** Two exports run at one time and a large fleet takes a while; but the row waits for it, so it must end. */
const MAKE_MS = 300_000;
const DOWNLOAD_MS = 120_000;

/** One page of the list; the cursor is last, so `slice(0, -1)` names the list itself. */
export const exportsKey = (cursor?: string) => ['exports', 'list', cursor ?? null] as const;
export const exportKey = (id: string) => ['exports', 'one', id] as const;

const client = (fetch: Fetch) => createClient<paths>({ fetch: (request) => fetch(request) });

export async function loadExports(fetch: Fetch, cursor?: string): Promise<ExportList> {
	const { data, error, response } = await client(fetch).GET(EXPORTS, {
		params: { query: { limit: PAGE_SIZE, cursor } }
	});
	if (!data) throw apiError('GET', EXPORTS, error, response);
	return data;
}

export async function loadExport(fetch: Fetch, id: string): Promise<Export> {
	const { data, error, response } = await client(fetch).GET(EXPORT, { params: { path: { id } } });
	if (!data) throw apiError('GET', EXPORT, error, response);
	return data;
}

/** An export that was not made, or that got no answer. `gone`: its answer is too old, so the question must be asked again. */
export class NotMade extends Error {
	constructor(
		message: string,
		readonly gone: boolean,
		options?: ErrorOptions
	) {
		super(message, options);
		this.name = 'NotMade';
	}
}

/** An export that is stored, but whose file did not arrive: only the download needs another try. */
export class NotDownloaded extends Error {
	constructor(
		message: string,
		readonly made: Export,
		options?: ErrorOptions
	) {
		super(message, options);
		this.name = 'NotDownloaded';
	}
}

export async function makeExport(fetch: Fetch, input: ExportInput): Promise<Export> {
	try {
		const { data, error, response } = await client(fetch).POST(EXPORTS, {
			body: input,
			signal: AbortSignal.timeout(MAKE_MS)
		});
		if (!data) throw apiError('POST', EXPORTS, error, response);
		return data;
	} catch (error) {
		const gone = error instanceof ApiError && error.status === 404;
		const reason = gone ? error.message : await failureReason(fetch, error);
		// A proxy that stops waiting, as a lost connection, says nothing about what the server did.
		const unknown = !(error instanceof ApiError) || [502, 504].includes(error.status);
		const words = unknown ? exporting.notKnown : exporting.notMade;
		throw new NotMade(words(reason), gone, { cause: error });
	}
}

/** "exposure-log4j-core-2.17.0-2026-11-06.csv" */
export function filename({ title, format, created_at }: Export): string {
	const safe = title.replace(/[^\w.-]+/g, '-').replace(/^[-.]+|[-.]+$/g, '');
	return `${safe.toLowerCase()}-${created_at.slice(0, 10)}.${format}`;
}

/** Why a file did not arrive, in words. */
async function whyNoFile(fetch: Fetch, error: unknown): Promise<string> {
	if (error instanceof ApiError && error.code === 'export_changed') return exported.changed;
	return error instanceof ApiError && error.status === 404
		? error.message
		: failureReason(fetch, error);
}

/** Gives the stored file to the browser; throws `NotDownloaded` with the line of `words`. */
export async function download(
	fetch: Fetch,
	made: Export,
	words: (reason: string) => string
): Promise<void> {
	try {
		const { data, error, response } = await client(fetch).GET(FILE, {
			params: { path: { id: made.id } },
			parseAs: 'blob',
			signal: AbortSignal.timeout(DOWNLOAD_MS)
		});
		if (!data) throw apiError('GET', FILE, error, response);
		saveFile(data, filename(made));
	} catch (error) {
		throw new NotDownloaded(words(await whyNoFile(fetch, error)), made, { cause: error });
	}
}

/** Line 2 of a row: "CSV · 14 rows · from Exposure · 6 Nov". */
export const rowLine = ({ format, rows, view, created_at }: Export): string =>
	[
		FORMAT_WORDS[format],
		exported.rows(rows),
		exported.from(VIEW_WORDS[view]),
		dayWords(created_at)
	].join(' · ');

/** "812 B", "1.4 MB" */
export function sizeWords(bytes: number): string {
	const unit = Math.min(Math.floor(Math.log10(Math.max(bytes, 1)) / 3), SIZE_UNITS.length - 1);
	const size = bytes / 1_000 ** unit;
	return `${size.toLocaleString('en-GB', { maximumFractionDigits: unit === 0 ? 0 : 1 })} ${SIZE_UNITS[unit]}`;
}

/** The address of the same view now. */
export function viewHref({ view, query, filters }: Export): string {
	if (view === 'exposure') return `${resolve('/exposure')}${questionQuery(query ?? '')}`;
	if (view === 'findings') return `${resolve('/findings')}${issuesQuery(filtersOf(filters ?? {}))}`;
	return resolve('/software');
}

const EXPORT_ID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
/** The export that the URL names, when it is an ID. */
export const parseExport = (params: URLSearchParams): string | null => {
	const id = params.get('export');
	return id && EXPORT_ID.test(id) ? id : null;
};
export const exportHref = (id?: string): string =>
	`${resolve('/reports/exports')}${id ? `?export=${id}` : ''}`;
