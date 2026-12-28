// Story 6.5 (AC 4, AC 7; D3, UX-DR45, UX-DR36): the group Exports: the empty state, the rows newest first as the server gives them, the open export with every caveat and its links, and no control that changes one.
import { QueryClient } from '@tanstack/svelte-query';
import { render } from 'svelte/server';
import { expect, test } from 'vitest';
import { controls, text } from '$lib/design/rendered';
import { ApiError } from '$lib/envelope';
import { exportKey, exportsKey, type Export } from '$lib/exports/exports';
import { exportOf } from '$lib/exports/exports-fixtures';
import { zonedTimeWords } from '$lib/trail/trail';
import { asPage, section } from '../../home-fixtures';
import Harness from '../../query-harness.svelte';
import Exports from './+page.svelte';

const ONE = exportOf();
function view(items: Export[], open?: Export | Error, total = items.length) {
	const client = new QueryClient();
	client.setQueryData(exportsKey(), { items, page: { total } });
	if (open instanceof Error) {
		const queryKey = exportKey(ONE.id);
		client.setQueryDefaults(queryKey, { retryOnMount: false });
		const state = { status: 'error', error: open, fetchStatus: 'idle' } as const;
		client.getQueryCache().build(client, { queryKey }).setState(state);
	} else if (open) client.setQueryData(exportKey(open.id), open);
	const data = { open: open ? ONE.id : null };
	return render(Harness, { props: { client, page: asPage(Exports), data } }).body;
}

test('with no export it says where to make one (UX-DR45)', () => {
	const html = view([]);
	expect(text(section(html, 'data-no-exports').split('</p>')[0])).toBe(
		'No exports yet. Make one from Exposure, Findings or Software with Export.'
	);
	expect(html).not.toContain('data-export-list');
	expect(controls(html)).toEqual(['a:Exports 0', 'a:Audit trail']);
});

test('each row says what it is of, its format, rows, view and day, in the order of the server', () => {
	const report = exportOf({ id: ONE.id.replace(/1$/, '3'), format: 'pdf', paper: 'a4', rows: 1 });
	const html = view([report, ONE], undefined, 1_234);
	const rows = [...html.matchAll(/<a [^>]*data-export[^>]*>([\s\S]*?)<\/a>/g)];
	expect(rows.map((row) => text(row[1]))).toEqual([
		'Exposure: log4j-core 2.17.0 PDF · 1 row · from Exposure · 6 Nov',
		'Exposure: log4j-core 2.17.0 CSV · 14 rows · from Exposure · 6 Nov'
	]);
	expect(html).toContain(`href="/reports/exports?export=${ONE.id}"`);
	expect(html).toMatch(/href="\/reports\/exports"[^>]*aria-current="page"/);
	expect(text(html)).toContain('1–2 of 1,234 · page 1 of 50');
	expect(text(html)).toContain('Exports are kept for at least 24 months.');
});

test('the open export has its file, maker, view, fingerprint, every caveat and its entry', () => {
	const caveats = ['First caveat.', 'Second <b>caveat</b>.'];
	const html = view([ONE], exportOf({ caveats, format: 'pdf', paper: 'us_letter' }));
	const detail = section(html, 'data-export-detail').split('</section>')[0];
	expect(text(detail)).toBe(
		'Exposure: log4j-core 2.17.0 Download File PDF · US Letter · 1.4 KB · 14 rows ' +
			`Made priya · ${zonedTimeWords(ONE.created_at)} Answered ${zonedTimeWords(ONE.answered_at ?? '')} ` +
			`From Exposure Open this view now Fingerprint of the file ${ONE.digest} Copy ` +
			'What it does not cover First caveat. Second &lt;b>caveat&lt;/b>. ' +
			'See its entry in the audit trail Exports are never edited or removed.'
	);
	expect(detail).toContain('href="/exposure?q=log4j-core@2.17.0"');
	expect(detail).toContain(
		`href="/reports/audit-trail?subject=export%3A${ONE.id}&amp;entry=${ONE.entry_id}"`
	);
	expect(controls(detail)).toEqual([
		'button:Download',
		'a:Open this view now',
		'button:Copy',
		'a:See its entry in the audit trail'
	]);
	const none = view([ONE], exportOf({ caveats: [] }));
	expect(text(none)).toContain('The view had no caveat.');
});

test('an export that is not there says so; one that was not read offers another try', () => {
	const gone = view([ONE], new ApiError(404, 'No.', 'GET export'));
	expect(text(section(gone, 'data-export-gone').split('</p>')[0])).toBe(
		'This export does not exist.'
	);
	expect(controls(view([ONE], new Error('no answer')))).toContain('button:Try again');
});
