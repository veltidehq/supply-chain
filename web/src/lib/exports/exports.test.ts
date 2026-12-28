// Story 6.5 (AC 3, AC 4, AC 6; UX-DR41): what is asked for, a file that is saved as it was stored, why an export or only its download failed in words, a row, a size and the link back to the same view.
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import { exported, exporting } from '$lib/messages/exports';
import { apiFilters, filtersOf, parseFilters } from '$lib/issues/filters';
import * as vex from '$lib/issues/vex';
import {
	download,
	filename,
	makeExport,
	NotDownloaded,
	NotMade,
	parseExport,
	rowLine,
	sizeWords,
	viewHref
} from './exports';
import { exportOf } from './exports-fixtures';

// Node's Request needs an absolute URL; the browser resolves the client's relative paths itself.
class OriginRequest extends Request {
	constructor(input: RequestInfo | URL, init?: RequestInit) {
		super(typeof input === 'string' ? new URL(input, 'http://supply-chain.test') : input, init);
	}
}
const saved: [text: string, name: string][] = [];
beforeEach(() => {
	saved.length = 0;
	vi.stubGlobal('Request', OriginRequest);
	vi.spyOn(vex, 'saveFile').mockImplementation(async (file, name) => {
		saved.push([await file.text(), name]);
	});
});
afterEach(() => {
	vi.unstubAllGlobals();
	vi.restoreAllMocks();
});

type Reply = [status: number, body: string] | 'no answer';
/** A server that answers `reply`, and the database check with `readyz`. */
function server(reply: Reply, readyz: Reply = [200, '{"status":"ready"}']) {
	const asked: string[] = [];
	const fetch: typeof globalThis.fetch = async (input) => {
		const request = input as Request;
		const { pathname } = new URL(request.url);
		const ready = pathname === '/api/v1/readyz';
		if (!ready) asked.push(`${request.method} ${pathname} ${await request.text()}`.trim());
		const answer = ready ? readyz : reply;
		if (answer === 'no answer') throw new TypeError('Failed to fetch');
		const headers = { 'Content-Type': 'application/json' };
		return new Response(answer[1], { status: answer[0], headers });
	};
	return { asked, fetch };
}
const failure = (code: string, message = 'No.') => JSON.stringify({ error: { code, message } });
const failed = async (promise: Promise<unknown>): Promise<Error> =>
	promise.then(
		() => new Error('it did not fail'),
		(error: Error) => error
	);

test('an export asks for the view with its options, and its file is saved as it was stored', async () => {
	const made = exportOf();
	const { asked, fetch } = server([201, JSON.stringify(made)]);
	const input = { view: 'exposure', format: 'csv', query_id: made.id } as const;
	expect(await makeExport(fetch, input)).toEqual(made);
	expect(asked).toEqual([`POST /api/v1/exports ${JSON.stringify(input)}`]);

	const file = server([200, 'software,version\r\n']);
	await download(file.fetch, made, exporting.notDownloaded);
	expect(file.asked).toEqual([`GET /api/v1/exports/${made.id}/file`]);
	await vi.waitFor(() =>
		expect(saved).toEqual([['software,version\r\n', 'exposure-log4j-core-2.17.0-2026-11-06.csv']])
	);
});

test.each<[string, Reply, Reply | undefined, string, boolean]>([
	[
		'the server failed',
		[500, failure('internal')],
		undefined,
		'something went wrong on the server.',
		false
	],
	[
		'the session ended',
		[401, failure('unauthenticated')],
		undefined,
		'your session has ended. Sign in again.',
		false
	],
	[
		'the database is down',
		[401, failure('unauthenticated')],
		[503, failure('database_unavailable')],
		'Supply Chain can’t reach its database.',
		false
	],
	[
		'the answer still runs',
		[409, failure('answer_not_complete', 'This answer is not complete.')],
		undefined,
		'This answer is not complete.',
		false
	],
	['the answer is gone', [404, failure('not_found', 'Ask again.')], undefined, 'Ask again.', true]
])('not made: %s', async (_, reply, readyz, words, gone) => {
	const error = await failed(makeExport(server(reply, readyz).fetch, { view: 'software' }));
	expect(error).toBeInstanceOf(NotMade);
	expect(error).toMatchObject({ message: `The export wasn’t made: ${words}`, gone });
});

test.each<[string, Reply, Reply, string]>([
	['no answer', 'no answer', 'no answer', 'the server did not answer.'],
	['a proxy timed out', [504, ''], [200, '{}'], 'something went wrong on the server.']
])(
	'an export without an answer can be stored, so no one says that it was not: %s',
	async (_, reply, readyz, reason) => {
		const error = await failed(makeExport(server(reply, readyz).fetch, { view: 'software' }));
		expect(error).toMatchObject({
			message: `We can’t tell if the export was made: ${reason} Look in Reports before you try again.`,
			gone: false
		});
	}
);

test('a download that fails keeps the export, so only the download is tried again', async () => {
	const made = exportOf();
	const get = (reply: Reply) =>
		failed(download(server(reply).fetch, made, exporting.notDownloaded));
	const lost = await get([500, failure('internal')]);
	expect(lost).toBeInstanceOf(NotDownloaded);
	expect(lost).toMatchObject({
		made,
		message:
			'The export is kept in Reports, but the download failed: something went wrong on the server.'
	});
	const changed = await get([500, failure('export_changed')]);
	expect(changed.message).toContain('the stored file does not match its fingerprint');
	expect(saved).toEqual([]);
});

test('a row, a size and a file name in words', () => {
	expect(rowLine(exportOf())).toBe('CSV · 14 rows · from Exposure · 6 Nov');
	expect(rowLine(exportOf({ view: 'findings', format: 'json', rows: 1 }))).toBe(
		'JSON · 1 row · from Findings · 6 Nov'
	);
	expect([0, 812, 1_402, 999_999, 9_951_103].map(sizeWords)).toEqual([
		'0 B',
		'812 B',
		'1.4 KB',
		'1,000 KB',
		'10 MB'
	]);
	const named = (title: string) => filename(exportOf({ title, format: 'json' }));
	expect(named('Findings: Not reviewed yet · High · “../log4j”')).toBe(
		'findings-not-reviewed-yet-high-..-log4j-2026-11-06.json'
	);
	expect(exporting.done(1_204)).toBe('Exported 1,204 rows.');
	expect(exported.madeBy('priya', 'now')).toBe('priya · now');
});

test('an export links to the same view now', () => {
	expect(viewHref(exportOf())).toBe('/exposure?q=log4j-core@2.17.0');
	expect(viewHref(exportOf({ view: 'software' }))).toBe('/software');
	const findings = (filters: object) => viewHref(exportOf({ view: 'findings', filters }));
	expect(findings({ status: 'untriaged' })).toBe('/findings');
	expect(findings({})).toBe('/findings?review=all');
	expect(findings({ needs_attention: true, group: 'high' })).toBe(
		'/findings?review=needs-attention&group=high'
	);
	// Each filter of the list comes back from its export.
	for (const query of [
		'',
		'review=all',
		'review=needs-attention&group=critical',
		'review=risk-accepted&type=vulnerabilities&q=log4j+core'
	]) {
		const filters = parseFilters(new URLSearchParams(query));
		expect(filtersOf(JSON.parse(JSON.stringify(apiFilters(filters)))), query).toEqual(filters);
	}
});

test('only an ID in the URL opens an export', () => {
	const open = (value: string) => parseExport(new URLSearchParams({ export: value }));
	expect(open(exportOf().id)).toBe(exportOf().id);
	expect([open('x'), parseExport(new URLSearchParams())]).toEqual([null, null]);
});
