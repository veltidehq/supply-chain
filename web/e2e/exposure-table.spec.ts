// Stories 6.8 and 6.10 (UX-DR24, UX-DR34): all places of a piece of software in the inspector; the Table of a package with its findings and its packages, which have the selection of the map, and the link from Software to the map. Every answer is a stub.
import { expect, test } from '@playwright/test';
import { row } from '../src/routes/(app)/exposure/exposure-fixtures';
import { chosen, inspector, node, nodes, onTheMap, open, page, reading } from './exposure-map-page';
import { DEEP, DIGEST, server, software, SPREAD } from './exposure-server';

onTheMap();

const below = (name: 'findings' | 'packages') => page.locator(`[data-table-${name}]`);
const under = ':is([data-table-findings], [data-table-packages]) *';
const rows = () => page.locator(`[data-exposure-row]:not(${under})`);
const pager = () => page.locator(`[data-pager]:not(${under})`);
const current = () => page.locator('[data-exposure-row] [aria-current]');

test('the Table has the findings and the packages under the software, with one selection for Graph', async () => {
	await page.goto(`/exposure?q=${DEEP}&view=table`);
	const found = below('findings').locator('[data-exposure-row]');
	const packages = below('packages').locator('[data-exposure-row]');
	await expect(below('findings').getByRole('heading')).toHaveText('Findings 40');
	await expect(found).toHaveCount(25);
	await expect(packages).toHaveText([
		/openssl 3\.0\.7\s*deb\s*20\s*60\s*Yes/,
		// Deployed software that was not read can have it.
		/openssl 3\.0\.8\s*deb\s*20\s*60\s*Not known yet/
	]);
	await expect(current()).toHaveText('run-01');

	// The findings have pages of their own: the software stays where it is.
	await pager().getByRole('button', { name: 'Next' }).click();
	await expect(rows().first()).toContainText('run-26');
	// Both pages together have all deployed software, and none of it has the second version.
	await expect(packages.last()).toHaveText(/openssl 3\.0\.8\s*deb\s*20\s*60\s*No$/);
	const pages = page.getByRole('navigation', { name: 'Pages of findings' });
	server.refuse = 500;
	await pages.getByRole('button', { name: 'Next' }).click();
	await expect(page.getByRole('alert')).toContainText('Refused: internal.');
	await expect(found).toHaveCount(0);
	await expect(rows().first()).toContainText('run-26');
	await page.getByRole('button', { name: 'Try again' }).click();
	await expect(found).toHaveCount(15);
	await expect(pages).toContainText('26–40 of 40 · page 2 of 2');
	await expect(rows().first()).toContainText('run-26');

	// The URL has the node of the map and the row; Graph selects that vulnerability, and Table its row again.
	await found.nth(3).click();
	await expect(page).toHaveURL(/view=table&issue=d29&node=vulnerability:CVE-2022-1029$/);
	await expect(current()).toHaveText('CVE-2022-1029');
	await expect(inspector().getByRole('heading').first()).toHaveText('CVE-2022-1029');
	await expect(inspector()).not.toContainText('Selected on the map');
	await reading('Graph');
	await expect(chosen()).toHaveAttribute('aria-label', /^CVE-2022-1029, Vulnerability/);
	await page.reload();
	await expect(chosen()).toHaveAttribute('aria-label', /^CVE-2022-1029, Vulnerability/);
	await reading('Table');
	// On its first page the list ends with the selected finding.
	await expect(found).toHaveCount(26);
	await expect(current()).toHaveText('CVE-2022-1029');
	await expect(packages).toHaveCount(2);

	// J and K go through all three tables.
	await page.keyboard.press('j');
	await expect(current()).toHaveText('openssl 3.0.7');
	await expect(page).toHaveURL(/view=table&node=package:deb\/openssl@3\.0\.7$/);
	await expect(inspector()).toContainText('Software with it');
	// Only the selection adds a row of another page to the list, so the one before is the last of this page.
	await page.keyboard.press('k');
	await expect(current()).toHaveText('CVE-2022-1025');
	// A click, not a new page: `J` does nothing until the preferences are read.
	await rows().nth(24).click();
	await expect(current()).toHaveText('run-25');
	await page.keyboard.press('j');
	await expect(current()).toHaveText('CVE-2022-1001');
	await page.keyboard.press('k');
	await expect(current()).toHaveText('run-25');

	// The selected finding is not on the page that shows: J goes on with its first row.
	await found.nth(1).click();
	await expect(current()).toHaveText('CVE-2022-1002');
	await pages.getByRole('button', { name: 'Next' }).click();
	await expect(found).toHaveCount(15);
	await page.keyboard.press('j');
	await expect(current()).toHaveText('CVE-2022-1026');

	// Another node of the map takes the place of that finding.
	await reading('Graph');
	await expect(chosen()).toHaveAttribute('aria-label', /^CVE-2022-1026, /);
	await node(/^openssl 3\.0\.7, /).focus();
	await expect(page).toHaveURL(new RegExp(`q=${DEEP}&node=package:deb/openssl@3\\.0\\.7$`));
	await reading('Table');
	await expect(current()).toHaveText('openssl 3.0.7');
});

test('a package of a fingerprint has no row in the Table: none is selected, and J starts at the first', async () => {
	await page.goto(`/exposure?q=${DIGEST}`);
	await node(/^log4j-core /).focus();
	await expect(chosen()).toHaveAttribute('aria-label', /^log4j-core /);
	await reading('Table');
	await expect(inspector().getByRole('heading').first()).toContainText('log4j-core');
	await expect(current()).toHaveCount(0);
	await page.keyboard.press('k');
	await expect(current()).toHaveCount(0);
	await reading('Graph');
	await expect(chosen()).toHaveAttribute('aria-label', /^log4j-core /);
	await reading('Table');
	await page.keyboard.press('j');
	await expect(current()).toHaveCount(1);
	await expect(page).toHaveURL(/issue=/);
});

test('the inspector opens all places, under the Table and under the map; other software starts with 5', async () => {
	const places = () => inspector().locator('[data-runs-in] li');
	const show = (count: string) => inspector().getByRole('button', { name: `Show ${count}` });
	const opens = async (press: () => Promise<unknown>) => {
		await expect(places()).toHaveCount(5);
		await press();
		await expect(places()).toHaveCount(30);
		await expect(places().last()).toHaveText(/^prod-eu-west\/payments\/web-30 · 2 copies$/);
		await expect(places().nth(5)).toBeFocused();
		await expect(places().nth(5)).toContainText('web-6');
		await expect(inspector().getByRole('button', { name: /^Show \d/ })).toHaveCount(0);
	};
	await page.goto(`/exposure?q=${SPREAD}&view=table`);
	await opens(() => show('25 more places').click());
	await rows().last().click();
	await expect(inspector().getByRole('heading').first()).toContainText('spread-6');
	await expect(places()).toHaveCount(5);
	await expect(show('1 more place')).toBeVisible();

	await open(SPREAD);
	await opens(async () => {
		await show('25 more places').focus();
		await page.keyboard.press('Enter');
	});
	await node(/^spread-6 /).focus();
	await expect(places()).toHaveCount(5);
});

test('See the map in Software opens Exposure with that software as the centre', async () => {
	const { software: listed } = row(1, 'payments-api', { copies: 4 });
	const detail = {
		...listed,
		digest: DIGEST,
		tags: [],
		packages: { count: 214 },
		issues_trend: [],
		provenance: { sources: [], coverage: {}, freshness: [], caveats: [] },
		signature: { status: 'not_checked' },
		licenses: { state: 'waiting' }
	};
	await page.route('**/api/v1/artifacts?*', (route) =>
		route.fulfill({ json: { items: [listed], page: { total: 1 } } })
	);
	await page.route(`**/api/v1/artifacts/${software(1)}`, (route) =>
		route.fulfill({ json: detail })
	);
	await page.goto(`/software?software=${software(1)}`);
	await page.locator('[data-where-it-runs]').getByRole('link', { name: 'See the map' }).click();
	await expect(page).toHaveURL(new RegExp(`/exposure\\?q=software:payments-api@${DIGEST}$`));
	await expect(nodes('software')).toHaveAttribute(
		'aria-label',
		/^payments-api 3\.4\.1, Software, .*Centre of the map/
	);
});
