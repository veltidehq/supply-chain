// Story 6.3 (FR17, UX-DR23, UX-DR32, UX-DR40): Exposure from a link: the running question and its answer, the two readings with one selection, a sort of the whole answer, Check again,
// Try again, the fingerprint, Review and the query button; axe in both themes and no horizontal scroll at 390 px. Every answer is a stub.
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import {
	CVE,
	DEEP,
	DIGEST,
	GHSA,
	LARGE,
	reset,
	server,
	serveExposure,
	software,
	SPREAD,
	UNKNOWN
} from './exposure-server';
import { serve as serveFindings } from './review-server';
import { closeAdmin, openAdmin, type AdminSession } from './session';

test.describe.configure({ mode: 'serial', timeout: 120_000 });

const WCAG = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];
let session: AdminSession;
let page: Page;

test.beforeAll(async ({ browser, baseURL, request }) => {
	// NOTE: the timeout above does not reach a hook, and kubectl can take 10-20 s for the credential.
	test.setTimeout(120_000);
	session = await openAdmin(browser, baseURL, request);
	page = session.page;
});
test.afterAll(async () => {
	await closeAdmin(session);
});
const preferences = (theme: 'light' | 'dark') =>
	page.route('**/api/v1/me/preferences', (route) =>
		route.fulfill({ json: { theme, single_key_shortcuts: true } })
	);
test.beforeEach(async () => {
	reset();
	await page.unrouteAll({ behavior: 'ignoreErrors' });
	await preferences('light');
	await serveExposure(page);
});

const words = () => page.locator('[data-answer-words]');
/** The findings and the packages of a Table have rows and pages of their own (`exposure-table.spec.ts`). */
const under = ':is([data-table-findings], [data-table-packages]) *';
const rows = () => page.locator(`[data-exposure-row]:not(${under})`);
const pager = () => page.locator(`[data-pager]:not(${under})`);
const current = () =>
	page.locator('[data-exposure-row]:is([aria-current]), [data-exposure-row] [aria-current]');
const inspector = () => page.locator('[data-inspector]');
const reading = (name: 'Graph' | 'Table') => page.getByRole('button', { name, exact: true });
const ANSWER = '60 pieces of software have it. 3 are deployed, 57 are not deployed.';

test('a question that runs shows its scope and rows, asks again about each second, then gives the answer (AC 10)', async () => {
	server.running = 3;
	await page.goto(`/exposure?q=${CVE}`);
	// Each read shows more.
	await expect(words()).toHaveText('Checking — 1,004 of 3,176 pieces of software so far');
	await expect(rows()).toHaveCount(3);
	await expect(page.locator('[data-answer-meta]')).toHaveCount(0);
	const started = Date.now();
	await expect(words()).toHaveText('Checking — 1,104 of 3,176 pieces of software so far');
	await expect(rows()).toHaveCount(4);
	await expect(words()).toHaveText(ANSWER);
	// Three reads after the question, never faster than one each second.
	expect(server.calls).toEqual([`ask ${CVE}`, ...Array(3).fill('read ?limit=25')]);
	expect(Date.now() - started).toBeGreaterThan(1_500);
	await expect(rows()).toHaveCount(25);
	await page.waitForTimeout(2_500);
	expect(server.calls).toHaveLength(4);
});

test('an alias shows with its key ID, and the answer is the same (AC 1, 3)', async () => {
	await page.goto(`/exposure?q=${GHSA}`);
	await expect(page.locator('[data-summary]')).toHaveText(`Where are we exposed to ${GHSA}?`);
	await expect(page.locator('[data-query]')).toContainText(`${GHSA} · Vulnerability ${CVE}`);
	await expect(words()).toHaveText(ANSWER);
});

test('the selection stays across Graph and Table and the pages; J and K move it', async () => {
	await page.goto(`/exposure?q=${CVE}`);
	await expect(rows()).toHaveCount(25);
	await expect(inspector()).toContainText('app-01');
	await rows().nth(1).click();
	await expect(page).toHaveURL(new RegExp(`software=${software(2)}$`));
	await expect(inspector()).toContainText('app-02');
	await reading('Table').click();
	await expect(page).toHaveURL(new RegExp(`view=table&software=${software(2)}$`));
	await expect(inspector()).toContainText('app-02');
	await expect(current()).toHaveText('app-02');
	await page.keyboard.press('j');
	await expect(current()).toHaveText('app-03');
	await page.keyboard.press('k');
	await expect(current()).toHaveText('app-02');
	// The next page does not have it, and the inspector keeps it.
	await pager().getByRole('button', { name: 'Next' }).click();
	await expect(rows().first()).toContainText('app-26');
	await expect(inspector()).toContainText('app-02');
	await reading('Graph').click();
	await expect(inspector()).toContainText('app-02');
	await expect(rows().first()).toContainText('app-26');
});

test('a header sorts the whole answer; another order starts on its first page', async () => {
	await page.goto(`/exposure?q=${CVE}&view=table`);
	const header = (name: string) => page.getByRole('columnheader', { name, exact: true });
	await expect(rows()).toHaveCount(25);
	await page.getByRole('button', { name: 'Copies' }).click();
	await expect(header('Copies')).toHaveAttribute('aria-sort', 'descending');
	await expect(rows().first()).toContainText('app-03');
	await pager().getByRole('button', { name: 'Next' }).click();
	await expect(pager()).toContainText('26–50 of 60 · page 2 of 3');
	await page.getByRole('button', { name: 'Software', exact: true }).click();
	await expect(header('Software')).toHaveAttribute('aria-sort', 'ascending');
	await expect(header('Copies')).not.toHaveAttribute('aria-sort', /./);
	await expect(pager()).toContainText('page 1 of 3');
	await page.getByRole('button', { name: 'Software', exact: true }).click();
	await expect(rows().first()).toContainText('app-60');
	expect(server.calls.filter((call) => call.startsWith('ask'))).toHaveLength(1);
	// The answer is gone: the page asks the question again and keeps the order.
	server.refuse = 404;
	await pager().getByRole('button', { name: 'Next' }).click();
	await expect.poll(() => server.calls.filter((call) => call.startsWith('ask')).length).toBe(2);
	await expect(rows().first()).toContainText('app-60');
	await expect(words()).toHaveText(ANSWER);
	// The server refuses the cursor: the same order starts on its first page.
	server.refuse = 400;
	await pager().getByRole('button', { name: 'Next' }).click();
	await expect(pager()).toContainText('page 1 of 3');
	await expect(rows().first()).toContainText('app-60');
	// Another failure shows no rows of another page under this order.
	server.refuse = 500;
	await page.getByRole('button', { name: 'Copies' }).click();
	await expect(page.getByRole('alert')).toContainText('Refused: internal.');
	await expect(rows()).toHaveCount(0);
	await page.getByRole('button', { name: 'Try again' }).click();
	await expect(rows().first()).toContainText('app-03');
});

test('Review opens the finding at that software in Findings, on its Review tab (AC 9)', async () => {
	await page.goto(`/exposure?q=${CVE}&software=${software(2)}`);
	await inspector().getByRole('link', { name: 'Review' }).click();
	// It is reviewed there, so the list has every status.
	await expect(page).toHaveURL(
		new RegExp(`/findings\\?review=all&issue=i1&software=${software(2)}$`)
	);
	await serveFindings(page, 'admin');
	await page.goto(`/exposure?q=${CVE}`);
	await inspector().getByRole('link', { name: 'Review' }).click();
	await expect(page).toHaveURL(new RegExp(`/findings\\?issue=i1&software=${software(1)}$`));
	await expect(page.getByRole('tab', { name: 'Review' })).toHaveAttribute('aria-selected', 'true');
	await expect(page.locator('[data-review-panel]')).toBeVisible();
});

test('an ID without data has Check again, which asks again against the latest data (AC 6)', async () => {
	await page.goto(`/exposure?q=${UNKNOWN}`);
	const slot = page.locator('[data-answer="unknown"]');
	await expect(slot).toContainText(`Supply Chain has no data for ${UNKNOWN} yet.`);
	await expect(slot).toContainText('Vulnerability data updated 41 min ago.');
	await expect(page.locator('main')).not.toContainText('No software has it');
	await slot.getByRole('button', { name: 'Check again' }).click();
	await expect.poll(() => server.calls).toEqual([`ask ${UNKNOWN}`, `ask ${UNKNOWN}`]);
	await expect(slot).toBeVisible();
	server.known = true;
	await slot.getByRole('button', { name: 'Check again' }).click();
	await expect(words()).toHaveText(ANSWER);
});

test('a failure has Try again; text that is no question has the reason alone', async () => {
	server.refuse = 500;
	await page.goto(`/exposure?q=${CVE}`);
	const failed = page.locator('[data-answer="failed"]');
	await expect(failed).toContainText('Refused: internal.');
	await failed.getByRole('button', { name: 'Try again' }).click();
	await expect(words()).toHaveText(ANSWER);
	await page.goto('/exposure?q=log4j');
	await expect(page.getByRole('alert')).toHaveText('Refused: invalid_identifier.');
	await expect(page.getByRole('button', { name: 'Try again' })).toHaveCount(0);
});

test('a fingerprint gives the findings of its software in their groups, and where it runs (AC 8)', async () => {
	await page.goto(`/exposure?q=${DIGEST}&view=table`);
	await expect(page.locator('[data-summary]')).toHaveText(
		'What is in payments-api 3.4.1, and where does it run?'
	);
	await expect(words()).toContainText(
		'payments-api 3.4.1 has 3 open findings. It runs in 1 place, with 4 copies.'
	);
	const groups = ['Actively exploited 1', 'Critical 1', 'Low 1'];
	await expect(page.locator('tbody[data-group]')).toContainText(groups);
	await expect(rows()).toHaveCount(3);
	await expect(rows().first()).toContainText('Actively exploited');
	await rows().nth(2).getByRole('link').click();
	await expect(page).toHaveURL(/issue=i3$/);
	await expect(inspector()).toContainText('CVE-2020-9488');
	await reading('Graph').click();
	await expect(page.locator('[data-issue-row][aria-current]')).toContainText('CVE-2020-9488');
});

test('the findings of a fingerprint have pages, and the selected one stays in the inspector', async () => {
	await page.goto(`/exposure?q=${LARGE}`);
	const row = page.locator('[data-issue-row]');
	await row.nth(1).click();
	await expect(inspector()).toContainText('CVE-2020-1002');
	await pager().getByRole('button', { name: 'Next' }).click();
	await expect(row).toHaveCount(5);
	await expect(row.first()).toContainText('CVE-2020-1026');
	await expect(inspector()).toContainText('CVE-2020-1002');
	expect(server.calls.at(-1)).toBe('read ?limit=25&findings_cursor=25');
});

test('the real server answers a package and refuses a text that is no question', async () => {
	await page.unrouteAll({ behavior: 'ignoreErrors' });
	// The words depend on what the deployment has checked, but it is an answer.
	await page.goto('/exposure?q=no-such-package-x@1.0.0');
	await expect(page.locator('[data-answer="answer"], [data-answer="nothing-checked"]')).toBeVisible(
		{ timeout: 30_000 }
	);
	await expect(words()).toHaveText(
		/^(No software has it — across|We haven’t checked any software)/
	);
	await page.goto('/exposure?q=log4j');
	await expect(page.getByRole('alert')).toContainText('This is not a question that can be asked.');
});

test('the query button opens the palette, and Esc returns to it; a new question replaces the answer', async () => {
	await page.goto('/exposure');
	await expect(page.locator('[data-answer="none"]')).toContainText('Ask about a vulnerability');
	const button = page.locator('[data-query]');
	await button.click();
	const dialog = page.getByRole('dialog', { name: 'Search or jump to' });
	await expect(dialog.getByRole('combobox')).toBeFocused();
	await page.keyboard.press('Escape');
	await expect(button).toBeFocused();
	await button.click();
	await page.keyboard.type(CVE);
	await page.keyboard.press('Enter');
	await expect(page).toHaveURL(new RegExp(`/exposure\\?q=${CVE}$`));
	await expect(words()).toHaveText(ANSWER);
});

test('below 1024px the list, then the detail with Back; nothing scrolls sideways at 390px', async () => {
	try {
		await page.setViewportSize({ width: 390, height: 844 });
		const overflow = () =>
			page.evaluate(
				() => document.documentElement.scrollWidth - document.documentElement.clientWidth
			);
		for (const path of [`q=${CVE}`, `q=${DEEP}&view=table`, `q=${DIGEST}`, `q=${UNKNOWN}`, '']) {
			await page.goto(`/exposure?${path}`);
			await expect(page.locator('[data-answer]')).toBeVisible();
			await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
			expect(await overflow(), path).toBeLessThanOrEqual(0);
		}
		await page.goto(`/exposure?q=${CVE}`);
		await rows().nth(1).click();
		await expect(rows().first()).toBeHidden();
		await expect(inspector()).toContainText('app-02');
		await page.getByRole('button', { name: 'Back' }).click();
		await expect(rows().nth(1)).toBeFocused();
	} finally {
		await page.setViewportSize({ width: 1280, height: 800 });
	}
});

test('every state passes axe in Light and Dark', async () => {
	for (const theme of ['light', 'dark'] as const) {
		await preferences(theme);
		for (const path of [
			`q=${CVE}`,
			`q=${CVE}&view=table`,
			`q=${DEEP}&view=table&node=package:deb/openssl@3.0.8`,
			`q=${SPREAD}&view=table`,
			`q=${DIGEST}`,
			`q=${DIGEST}&view=table`,
			`q=${UNKNOWN}`,
			'q=log4j',
			''
		]) {
			await page.goto(`/exposure?${path}`);
			await expect(page.locator('[data-answer]')).toBeVisible();
			await expect(page.locator('[data-answer="asking"]')).toHaveCount(0);
			await expect(page.locator('html')).toHaveClass(
				theme === 'dark' ? /\bdark\b/ : /^(?!.*\bdark\b)/
			);
			await page.waitForFunction(() =>
				document.getAnimations().every((animation) => !(animation instanceof CSSTransition))
			);
			const { violations } = await new AxeBuilder({ page }).withTags(WCAG).analyze();
			expect(
				violations.map(
					({ id, nodes }) => `${id}: ${nodes.map(({ target }) => target).join(' | ')}`
				),
				`${theme} ${path}`
			).toEqual([]);
		}
	}
});
