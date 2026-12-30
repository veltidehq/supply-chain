// Stories 6.3 (AC 3, 4) and 6.10 (AC 1) (UX-DR6, ARCH38): what ⌘K finds on the server: the Exposure question of a complete ID, package or fingerprint first, the findings with their total and marker,
// the software of a fingerprint, the highlight that late results do not move, and a search that is slow or fails. Every answer is a stub.
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import { CVE, DIGEST, GHSA, reset, serveExposure, serveSearch, software } from './exposure-server';
import { closeAdmin, openAdmin, type AdminSession } from './session';

test.describe.configure({ mode: 'serial', timeout: 120_000 });

const WCAG = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];
let session: AdminSession;
let page: Page;
let searched: string[];

test.beforeAll(async ({ browser, baseURL, request }) => {
	// NOTE: the timeout above does not reach a hook, and kubectl can take 10-20 s for the credential.
	test.setTimeout(120_000);
	session = await openAdmin(browser, baseURL, request);
	page = session.page;
});
test.afterAll(async () => {
	await closeAdmin(session);
});

const dialog = () => page.getByRole('dialog', { name: 'Search or jump to' });
const options = () => dialog().getByRole('option');
const active = () => dialog().locator('[role="option"][aria-selected="true"]');

/** Opens the palette on Help with the stubs, the search taking `delay` ms. */
async function open(delay = 0) {
	reset();
	searched = [];
	await page.unrouteAll({ behavior: 'ignoreErrors' });
	await page.route('**/api/v1/me/preferences', (route) =>
		route.fulfill({ json: { theme: 'light', single_key_shortcuts: true } })
	);
	await serveExposure(page);
	await serveSearch(page, searched, delay);
	await page.goto('/help');
	await expect(page.locator('[data-summary]')).toBeVisible();
	await page.keyboard.press('Control+k');
	await expect(dialog().getByRole('combobox')).toBeFocused();
}

test('a complete vulnerability ID has its Exposure result under ↵ at once, and late findings do not move it', async () => {
	for (const id of [CVE, GHSA]) {
		await open(600);
		await page.keyboard.insertText(id);
		await expect(active()).toHaveText(`Where are we exposed to ${id}?`);
		await expect(dialog().locator('[data-searching]')).toHaveText('Searching findings…');
		await expect(dialog().getByRole('group', { name: /^Findings 37$/ })).toBeVisible();
		await expect(options().first()).toHaveText(`Where are we exposed to ${id}?`);
		await expect(active()).toHaveText(`Where are we exposed to ${id}?`);
		await page.keyboard.press('Enter');
		await expect(page).toHaveURL(new RegExp(`/exposure\\?q=${id}$`));
		await expect(page.locator('[data-answer-words]')).toContainText(
			'60 pieces of software have it.'
		);
	}
});

test('an ID of letters only, or with a dot or an underscore in its name, has its Exposure result too', async () => {
	for (const id of [
		'DHI-abui-cheb-kfga-zxfu',
		'ALAS2PHP8.0-2023-006',
		'ALAS2HTTPD_MODULES-2023-001'
	]) {
		await open();
		await page.keyboard.insertText(id);
		await expect(options().first()).toHaveText(`Where are we exposed to ${id}?`);
		await expect(active()).toHaveText(`Where are we exposed to ${id}?`);
		await page.keyboard.press('Enter');
		await expect.poll(() => new URL(page.url()).searchParams.get('q')).toBe(id);
		await expect(page.locator('[data-answer-words]')).toBeVisible();
	}
});

test('a misspelled CVE ID is only a search', async () => {
	await open();
	await page.keyboard.insertText('CVE-2021-35940.patch');
	await expect.poll(() => searched).toHaveLength(1);
	await expect(dialog().locator('[data-searching]')).toHaveCount(0);
	await expect(options().filter({ hasText: 'Where are we exposed' })).toHaveCount(0);
	await page.keyboard.press('Escape');
});

test('a part of a name lists the first findings with their total and marker; ↵ opens one with every status', async () => {
	await open(400);
	await page.keyboard.insertText('log4j');
	// It never says "No matches" while it looks.
	await expect(dialog()).toContainText('Searching findings…');
	await expect(dialog()).not.toContainText('No matches');
	await expect(options()).toHaveCount(3);
	await expect(dialog().getByRole('group').first()).toHaveAccessibleName(/^Findings\s*37$/);
	await expect(options().first()).toContainText('Actively exploited');
	await expect(options().first()).toContainText(`Critical ${CVE}`);
	await expect(options().nth(1)).not.toContainText('Actively exploited');
	await expect(options().first().locator('.underline')).toHaveText('log4j');
	await expect(options().last()).toHaveText('Where are we exposed to log4j-core?');
	await expect(active()).toHaveText(
		await options()
			.first()
			.innerText()
			.then((t) => t.replace(/\s+/g, ' ')),
		{
			useInnerText: true
		}
	);
	const { violations } = await new AxeBuilder({ page })
		.include('[role="dialog"]')
		.withTags(WCAG)
		.analyze();
	expect(violations.map(({ id }) => id)).toEqual([]);
	await page.keyboard.press('Enter');
	await expect(page).toHaveURL(/\/findings\?review=all&issue=i1$/);
});

test('a part of an alias finds the same finding, with no underline; package@version opens Exposure', async () => {
	await open();
	await page.keyboard.insertText('jfh8-c2jp');
	await expect(options()).toHaveCount(3);
	await expect(dialog().locator('.underline')).toHaveCount(0);
	await page.keyboard.press('ControlOrMeta+a');
	await page.keyboard.insertText('log4j-core@2.17.0');
	await expect(active()).toHaveText('Where are we exposed to log4j-core?');
	await page.keyboard.press('Enter');
	await expect(page).toHaveURL(/\/exposure\?q=log4j-core@2\.17\.0$/);
});

test('a fingerprint gives its answer and its software, and searches no finding', async () => {
	await open();
	await page.keyboard.insertText(DIGEST);
	await expect(options()).toHaveCount(2);
	await expect(options().first()).toHaveText(
		'What is in payments-api 3.4.1, and where does it run?'
	);
	await expect(options().last()).toContainText('prod-eu-west · 4 copies');
	await expect(active()).toHaveText('What is in payments-api 3.4.1, and where does it run?');
	expect(searched).toEqual([]);
	await options().last().click();
	await expect(page).toHaveURL(new RegExp(`/software\\?software=${software(1)}$`));
});

test('typing asks one time for the text it stops at; one character asks nothing', async () => {
	await open();
	await page.keyboard.type('l');
	await page.waitForTimeout(500);
	expect(searched).toEqual([]);
	await page.keyboard.type('og4j', { delay: 40 });
	await expect(options()).toHaveCount(3);
	expect(searched).toEqual(['q=log4j&limit=5']);
});

test('a search that fails says so, and the actions stay', async () => {
	await open();
	await page.route('**/api/v1/findings?*', (route) =>
		route.request().url().includes('q=')
			? route.fulfill({
					status: 503,
					json: { error: { code: 'x', message: 'The database is away.' } }
				})
			: route.fallback()
	);
	await page.keyboard.insertText('go to');
	await expect(dialog().locator('[data-search-failed]')).toHaveText(
		'The findings could not be searched: The database is away.'
	);
	await expect(options().first()).toHaveText('Go to Home');
	await page.keyboard.press('Escape');
});
