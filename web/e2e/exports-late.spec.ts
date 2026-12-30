// Story 6.10 (AC 2, UX-DR41): an export that ends after the view changed: a failure stays and says so, Try again makes that same export, an answer that the page replaced is named, and another question gets nothing. Every answer is a stub.
import { expect, test } from '@playwright/test';
import {
	alert,
	button,
	EXPORTS,
	onTheExports,
	page,
	result,
	row,
	saved,
	server,
	serveExports
} from './exports-page';
import { CVE, server as exposureServer, serveExposure, software } from './exposure-server';
import { reset as resetReview, serve as serveFindings } from './review-server';

onTheExports();

const tryAgain = () => alert().getByRole('button', { name: 'Try again' });
const sort = (column: string) => page.getByRole('button', { name: column, exact: true }).click();
/** Starts an export whose answer waits until the returned call. */
async function exportHeld(): Promise<() => void> {
	let release = () => {};
	server.hold = new Promise((resolve) => (release = resolve));
	const before = server.sent.length;
	await button('Export').click();
	await expect(button('Exporting…')).toBeVisible();
	await expect.poll(() => server.sent.length).toBe(before + 1);
	return release;
}
/** The answer of an export call, or of its file. */
const ended = (status: number) =>
	page.waitForResponse(
		(response) => response.status() === status && response.url().includes(EXPORTS)
	);
/** Asks about another package with ⌘K, whose answer can be exported. */
async function askOther() {
	await page.keyboard.press('ControlOrMeta+k');
	await page.getByRole('dialog').getByRole('combobox').fill('log4j-core@2.17.x');
	await page.keyboard.press('Enter');
	await expect(page).toHaveURL(/q=log4j-core(?:@|%40)2\.17\.x/);
	await expect(button('Export')).toBeVisible();
}
const BEFORE = ' This is about the view before it changed.';
const NOT_MADE = 'The export wasn’t made: something went wrong on the server.';

test('what an export says stays with its own view, also when the view changes while it runs', async () => {
	await serveExposure(page);
	await serveExports();
	await page.goto(`/exposure?q=${CVE}&view=table`);
	let release = () => {};
	const held = () => (server.hold = new Promise((resolve) => (release = resolve)));
	void held();
	const file = saved(() => button('Export').click());
	await expect(button('Exporting…')).toBeVisible();
	await page.getByRole('button', { name: 'Copies' }).click();
	release();
	await file;
	await expect(button('Export')).toBeVisible();
	await expect(result(), 'the rows in another order').toBeHidden();

	// An old answer of another question is no reason to ask this one again.
	server.refuse = [404];
	void held();
	const refused = ended(404);
	await button('Export').click();
	await expect(button('Exporting…')).toBeVisible();
	await askOther();
	release();
	await refused;
	await page.waitForTimeout(300);
	await expect(result()).toBeHidden();
	await expect(alert()).toHaveCount(0);
	expect(exposureServer.calls.filter((call) => call.startsWith('ask'))).toHaveLength(2);
});

test('a failure after a sort says so and stays; Try again makes that same export', async () => {
	await serveExposure(page);
	await serveExports();
	await page.goto(`/exposure?q=${CVE}&view=table`);
	server.refuse = [500, 500];
	const release = await exportHeld();
	await sort('Copies');
	release();
	await expect(alert()).toContainText(`${NOT_MADE}${BEFORE}`);
	await sort('Version');
	await expect(page.getByRole('columnheader', { name: 'Version' })).toHaveAttribute(
		'aria-sort',
		/ending$/
	);
	await expect(alert()).toContainText(`${NOT_MADE}${BEFORE}`);
	await tryAgain().click();
	await expect.poll(() => server.sent.length).toBe(2);
	await expect(alert()).toContainText(`${NOT_MADE}${BEFORE}`);
	await saved(() => tryAgain().click());
	await expect(alert()).toHaveCount(0);
	await expect(result(), 'a late success says nothing').toBeHidden();
	const same = { view: 'exposure', query_id: software(901), format: 'csv' };
	expect(server.sent).toEqual([same, same, same]);

	// The reader saw this one on its own view, so it leaves with the view.
	server.refuse = [500];
	await button('Export').click();
	await expect(alert()).toContainText(NOT_MADE);
	await expect(alert()).not.toContainText(BEFORE);
	await sort('Copies');
	await expect(alert()).toHaveCount(0);

	// Another export, and another question, end a late failure that shows.
	for (const next of [() => saved(() => button('Export').click()), askOther]) {
		server.refuse = [500];
		const late = await exportHeld();
		await sort('Software');
		late();
		await expect(alert()).toContainText(BEFORE);
		await next();
		await expect(alert()).toHaveCount(0);
	}
	await expect(result()).toBeHidden();
});

test('a download that fails after a sort is of the kept export; a new format ends what it says', async () => {
	await serveExposure(page);
	await serveExports();
	await page.goto(`/exposure?q=${CVE}&view=table`);
	server.refuseFile = [500, 500];
	const release = await exportHeld();
	await sort('Copies');
	release();
	const kept = 'The export is kept in Reports, but the download failed: something went wrong';
	await expect(alert()).toContainText(kept);
	await expect(alert()).toContainText(BEFORE);
	await tryAgain().click();
	await expect.poll(() => server.refuseFile).toEqual([]);
	await expect(alert()).toContainText(BEFORE);
	await saved(() => tryAgain().click());
	expect([server.sent.length, server.stored.length, server.files]).toEqual([1, 1, 1]);

	server.refuse = [500];
	const again = await exportHeld();
	await sort('Version');
	again();
	await expect(alert()).toContainText(BEFORE);
	await button('JSON').click();
	await expect(alert()).toHaveCount(0);
});

test('Findings: a failure after a change of the filters stays, and Try again sends the same filters', async () => {
	resetReview();
	await serveFindings(page, 'ada');
	await serveExports();
	await page.goto('/findings?group=high');
	server.refuse = [500];
	const release = await exportHeld();
	await page.getByRole('link', { name: 'Show all groups' }).click();
	await expect(page).not.toHaveURL(/group=/);
	release();
	await expect(alert()).toContainText(`${NOT_MADE}${BEFORE}`);
	// Back on the view of the export, those words would be untrue.
	await page.goBack();
	await expect(page).toHaveURL(/group=high/);
	await expect(alert()).toContainText(NOT_MADE);
	await expect(alert()).not.toContainText(BEFORE);
	await page.goForward();
	await expect(alert()).toContainText(`${NOT_MADE}${BEFORE}`);
	await saved(() => tryAgain().click());
	expect(server.sent[0]).toMatchObject({ view: 'findings', filters: { group: 'high' } });
	expect(server.sent[1]).toEqual(server.sent[0]);
});

test('an export of an answer that the page has replaced says so, and asks no other question', async () => {
	await serveExposure(page);
	await serveExports();
	const newer =
		'That answer was too old to export. The one here is newer. Check it, then export it.';
	const asked = () => exposureServer.calls.filter((call) => call.startsWith('ask')).length;
	await page.goto(`/exposure?q=${CVE}&view=table`);
	server.refuse = [404];
	const release = await exportHeld();
	// The server does not have the answer any more, so the sort asks the question again.
	exposureServer.refuse = 404;
	await sort('Copies');
	await expect.poll(asked).toBe(2);
	await expect(button('Exporting…')).toBeVisible();
	release();
	await expect(result()).toHaveText(newer);
	await expect(alert()).toHaveCount(0);
	expect(asked()).toBe(2);

	// The same while the page has no answer yet, and a failure that comes then.
	for (const [status, told] of [
		[404, () => expect(result()).toHaveText(newer)],
		[500, () => expect(alert()).toContainText(`${NOT_MADE}${BEFORE}`)]
	] as const) {
		const before = asked();
		server.refuse = [status];
		const next = await exportHeld();
		await expect(result()).toBeHidden();
		let answer = () => {};
		const held = new Promise<void>((resolve) => (answer = resolve));
		await page.route('**/api/v1/blast-radius-queries', async (route) => {
			await held;
			await route.fallback();
		});
		exposureServer.refuse = 404;
		await sort('Version');
		await expect(row()).toHaveCount(0);
		const refused = ended(status);
		next();
		await refused;
		answer();
		await told();
		expect(asked()).toBe(before + 1);
	}
	await saved(() => button('Export').click());
	expect(server.sent.at(-1)?.query_id).toBe(software(904));

	// The note is about this question only.
	server.refuse = [404];
	const last = await exportHeld();
	exposureServer.refuse = 404;
	await sort('Copies');
	await expect.poll(asked).toBe(5);
	last();
	await expect(result()).toHaveText(newer);
	await askOther();
	await expect(result()).toBeHidden();
});

test('another question ends what an export says, also when the reader comes back', async () => {
	await serveExposure(page);
	await serveExports();
	const other = `/exposure?q=log4j-core@2.17.x&from=${CVE}&view=table`;
	for (const [status, file] of [
		[500, false],
		[404, false],
		[500, true]
	] as const) {
		await page.goto(other);
		await expect(row()).toBeVisible();
		await page.locator('[data-map-trail]').getByRole('link', { name: CVE }).click();
		await expect(page).toHaveURL(new RegExp(`q=${CVE}`));
		await expect(row()).toBeVisible();
		Object.assign(server, file ? { refuseFile: [status] } : { refuse: [status] });
		const release = await exportHeld();
		await page.goBack();
		await expect(page).toHaveURL(/q=log4j-core/);
		await expect(button('Export'), 'this answer can be exported').toBeVisible();
		const asked = exposureServer.calls.length;
		const refused = ended(status);
		release();
		await refused;
		await page.waitForTimeout(300);
		await expect(alert()).toHaveCount(0);
		await expect(result()).toBeHidden();
		await page.goForward();
		await expect(page).toHaveURL(new RegExp(`q=${CVE}`));
		await expect(row()).toBeVisible();
		await page.waitForTimeout(300);
		await expect(alert()).toHaveCount(0);
		await expect(result()).toBeHidden();
		expect(exposureServer.calls).toHaveLength(asked);
		expect(server.stored, 'Reports has a stored one').toHaveLength(file ? 1 : 0);
	}
});
