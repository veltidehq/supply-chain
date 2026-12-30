// Story 6.5 (FR19, UX-DR41, UX-DR45): a real export of the served data with `x`, its download and its place in Reports, then stubs: each format and paper that is asked for, ⌘K, a failure in the row with Try again, a download that fails, an answer that is too old; axe in both themes and no horizontal scroll at 390 px.
import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';
import { createHash } from 'node:crypto';
import { exportOf } from '../src/lib/exports/exports-fixtures';
import {
	alert,
	button,
	EXPORTS,
	onTheExports,
	page,
	preferences,
	result,
	row,
	saved,
	server,
	serveExports,
	session
} from './exports-page';
import { CVE, serveExposure, software } from './exposure-server';
import { reset as resetReview, serve as serveFindings } from './review-server';

onTheExports();

const WCAG = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];
async function accessible() {
	// A colour halfway through its transition has another contrast.
	await page.waitForFunction(() =>
		document.getAnimations().every((animation) => !(animation instanceof CSSTransition))
	);
	expect((await new AxeBuilder({ page }).withTags(WCAG).analyze()).violations).toEqual([]);
}
async function fromPalette(action: string) {
	await page.keyboard.press('ControlOrMeta+k');
	await page.getByRole('dialog').getByRole('combobox').fill(action);
	await page.getByRole('option', { name: action, exact: true }).click();
}

test('a real export of Software: x makes it, the file is the stored one, and Reports lists it', async ({
	request
}) => {
	const { headers } = session;
	const posture = await (await request.get('/api/v1/posture', { headers })).json();
	const { page: list } = await (await request.get('/api/v1/artifacts?limit=1', { headers })).json();
	await page.goto('/software');
	if (posture.provenance.coverage.scanned === 0 || list.total === 0) {
		// A fresh install (`ci:e2e`) has nothing true to export on the page; the server still makes a file.
		await expect(page.locator('h1')).toHaveText('Software');
		await expect(row()).toHaveCount(0);
		const data = { view: 'software' };
		const made = await request.post(EXPORTS, { headers, data });
		expect(made.status()).toBe(201);
		const { id, title } = await made.json();
		await page.goto(`/reports/exports?export=${id}`);
		await expect(page.locator('[data-export-detail] h2')).toHaveText(title);
		return;
	}
	await expect(row()).toBeVisible();
	const { name, bytes } = await saved(() => page.keyboard.press('x'));
	expect(name).toMatch(/^software-all-\d{4}-\d\d-\d\d\.csv$/);
	await expect(result()).toContainText(/^\s*Exported [\d,]+ rows?\. The file is kept in Reports\./);
	await result().getByRole('link').click();
	await expect(page).toHaveURL(/\/reports\/exports\?export=[0-9a-f-]{36}$/);
	const digest = `sha256:${createHash('sha256').update(bytes).digest('hex')}`;
	await expect(page.locator('[data-export-detail] [data-digest]')).toHaveText(digest);
	await expect(page.locator('[data-export]').first()).toContainText('Software: all');
	const text = bytes.toString('utf8');
	for (const caveat of await page.locator('[data-export-detail] [data-caveat]').allInnerTexts()) {
		expect(text).toContain(caveat.replaceAll('"', '""'));
	}
	await page.getByRole('link', { name: 'See its entry in the audit trail' }).click();
	await expect(page.locator('[data-entry-detail] h2')).toHaveText('Export made');
	await expect(page.locator('[data-entry-detail]')).toContainText(digest);
});

test('a real audit report: the deployed server prints the answer of a question', async ({
	request
}) => {
	const { headers } = session;
	// NOTE: also an install without software answers a package, and then the report says so.
	const data = { query: 'supply-chain-e2e@1.0.0' };
	const asked = await request.post('/api/v1/blast-radius-queries', { headers, data });
	let answer = await asked.json();
	await expect(async () => {
		const read = await request.get(`/api/v1/blast-radius-queries/${answer.id}`, { headers });
		answer = await read.json();
		expect(answer.status).toBe('completed');
	}).toPass({ timeout: 60_000 });
	const report = { view: 'exposure', format: 'pdf', query_id: answer.id };
	const made = await request.post(EXPORTS, { headers, data: report });
	expect(made.status(), await made.text()).toBe(201);
	const { id, digest, caveats } = await made.json();
	expect(caveats).toEqual(answer.provenance.caveats);
	const file = await (await request.get(`${EXPORTS}/${id}/file`, { headers })).body();
	expect(file.subarray(0, 5).toString()).toBe('%PDF-');
	expect(`sha256:${createHash('sha256').update(file).digest('hex')}`).toBe(digest);
});

test('Findings exports the list with its filters; x shows the row that an open finding hides', async () => {
	resetReview();
	await serveFindings(page, 'ada');
	await serveExports();
	await page.goto('/findings?review=needs-attention&type=vulnerabilities&group=high&q=log4j');
	await saved(() => button('Export').click());
	const filters = { needs_attention: true, kind: 'vulnerability', group: 'high', q: 'log4j' };
	expect(server.sent).toEqual([{ view: 'findings', filters, format: 'csv' }]);
	await expect(result()).toContainText('Exported 60 rows.');

	await page.setViewportSize({ width: 390, height: 800 });
	await page.goto('/findings?issue=i2');
	await expect(row()).toBeAttached();
	await expect(row()).toBeHidden();
	server.refuse = [500];
	await page.keyboard.press('x');
	await expect(alert()).toBeVisible();
	expect(server.sent.at(-1)).toMatchObject({ filters: { status: 'untriaged' } });
});

test('Exposure exports its answer in the chosen format, order and paper; ⌘K has each one', async () => {
	await serveExposure(page);
	await serveExports();
	await page.goto(`/exposure?q=${CVE}&view=table`);
	await expect(row()).toBeVisible();
	const file = await saved(() => button('Export').click());
	expect(file.name).toBe('exposure-log4j-core-2.17.0-2026-11-06.csv');
	const query_id = software(901);
	expect(server.sent).toEqual([{ view: 'exposure', query_id, format: 'csv' }]);
	await expect(result()).toContainText('Exported 60 rows. The file is kept in Reports.');

	// The order of the table goes with it, and what was said about another order leaves.
	await page.getByRole('button', { name: 'Copies' }).click();
	await expect(result()).toBeHidden();
	const order = { software_sort: 'copies', software_descending: true };
	await button('JSON').click();
	await saved(() => page.keyboard.press('x'));
	expect(server.sent.at(-1)).toEqual({ view: 'exposure', query_id, ...order, format: 'json' });

	await button('US Letter').click();
	let release = () => {};
	server.hold = new Promise((resolve) => (release = resolve));
	const report = saved(() => button('Audit report for this answer').click());
	await expect(button('Exporting…')).toBeVisible();
	await expect(row()).toHaveAttribute('aria-busy', 'true');
	// A second press while it runs makes no second export.
	await page.keyboard.press('x');
	release();
	expect((await report).name).toMatch(/\.pdf$/);
	expect(server.sent.slice(2)).toEqual([
		{ view: 'exposure', query_id, ...order, format: 'pdf', paper: 'us_letter' }
	]);

	await saved(() => fromPalette('Export this view as CSV'));
	await expect(button('CSV')).toHaveAttribute('aria-pressed', 'true');
	await saved(() => fromPalette('Export this view as JSON'));
	await saved(() => fromPalette('Audit report for this answer'));
	expect(server.sent.slice(3).map(({ format }) => format)).toEqual(['csv', 'json', 'pdf']);
	for (const theme of ['light', 'dark'] as const) {
		await preferences(theme);
		await page.reload();
		await expect(row()).toBeVisible();
		await accessible();
	}
});

test('a failure stays in the row; Try again makes the export, or only downloads the kept one', async () => {
	await serveExposure(page);
	await serveExports();
	await page.goto(`/exposure?q=${CVE}`);
	server.refuse = [500];
	server.refuseFile = [500];
	await button('Export').click();
	await expect(alert()).toContainText(
		'The export wasn’t made: something went wrong on the server.'
	);
	expect(server.stored).toEqual([]);
	await expect(result()).toBeHidden();
	await accessible();

	await alert().getByRole('button', { name: 'Try again' }).click();
	await expect(alert()).toContainText(
		'The export is kept in Reports, but the download failed: something went wrong on the server.'
	);
	await expect(button('Export')).toBeFocused();
	expect(server.stored).toHaveLength(1);
	await saved(() => alert().getByRole('button', { name: 'Try again' }).click());
	await expect(alert()).toHaveCount(0);
	await expect(result()).toContainText('Exported 60 rows.');
	expect([server.sent.length, server.stored.length, server.files]).toEqual([2, 1, 1]);
});

test('an answer that is too old is asked for again, and the row says so', async () => {
	await serveExposure(page);
	await serveExports();
	await page.goto(`/exposure?q=${CVE}`);
	server.refuse = [404];
	await button('JSON').click();
	await button('Export').click();
	await expect(result()).toHaveText(
		'This answer was too old to export, so we asked again. Check it, then export it.'
	);
	await expect(alert()).toHaveCount(0);
	// The row went away with the old answer, but not what the reader chose.
	await saved(() => button('Export').click());
	const asked = server.sent.map(({ query_id, format }) => [query_id, format]);
	expect(asked).toEqual([
		[software(901), 'json'],
		[software(902), 'json']
	]);
	await expect(result()).toContainText('Exported 60 rows.');
	await button('CSV').click();
	await expect(result(), 'the note is about the old answer').toBeHidden();
});

test('a question without a complete answer has no Export row', async () => {
	await serveExposure(page);
	for (const q of ['', '?q=log4j', '?q=CVE-2026-0042']) {
		await page.goto(`/exposure${q}`);
		await expect(page.locator('h1')).toHaveText('Exposure');
		await page.waitForLoadState('networkidle');
		await expect(row()).toHaveCount(0);
		await page.keyboard.press('ControlOrMeta+k');
		const dialog = page.getByRole('dialog');
		await dialog.getByRole('combobox').fill('Export this view');
		await expect(dialog.getByRole('option', { name: /^Export this view/ })).toHaveCount(0);
		await dialog.getByRole('combobox').fill('Audit report');
		await expect(dialog.getByRole('option', { name: /^Audit report for/ })).toHaveCount(0);
		await page.keyboard.press('Escape');
	}
});

test('Reports → Exports: empty, then a row and its detail, in both themes and at 390 px', async () => {
	await serveExports();
	await page.goto('/reports');
	await expect(page).toHaveURL(/\/reports\/exports$/);
	await expect(page.locator('[data-no-exports]')).toHaveText(
		'No exports yet. Make one from Exposure, Findings or Software with Export.'
	);
	server.stored = [exportOf()];
	server.refuseFile = [500];
	for (const theme of ['light', 'dark'] as const) {
		await preferences(theme);
		await page.goto('/reports/exports');
		await page.locator('[data-export]').click();
		await expect(page.locator('[data-export-detail]')).toBeVisible();
		await accessible();
	}
	const detail = page.locator('[data-export-detail]');
	const download = detail.getByRole('button', { name: 'Download' });
	await download.click();
	await expect(detail.getByRole('alert')).toContainText('The file wasn’t downloaded:');
	await saved(() => detail.getByRole('button', { name: 'Try again' }).click());
	await expect(download).toBeFocused();
	await expect(detail.getByRole('alert')).toHaveCount(0);

	await serveExposure(page);
	await page.setViewportSize({ width: 390, height: 800 });
	for (const path of [`/exposure?q=${CVE}`, '/reports/exports', page.url()]) {
		await page.goto(path);
		await expect(page.locator('[data-export-row], [data-export]').first()).toBeAttached();
		const wide = await page.evaluate(
			() => document.documentElement.scrollWidth > document.documentElement.clientWidth
		);
		expect(wide, path).toBe(false);
	}
});
