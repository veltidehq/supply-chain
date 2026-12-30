// Story 6.4 (FR17, UX-DR17, UX-DR23, UX-DR24): the Exposure map in a browser: its tiers, lines and footer, the map of a fingerprint and the roll-ups. Every answer is a stub.
import { expect, test } from '@playwright/test';
import {
	allInside,
	chosen,
	drawn,
	edges,
	focused,
	footer,
	inspector,
	node,
	nodes,
	onTheMap,
	open,
	page,
	reading,
	tiers,
	token
} from './exposure-map-page';
import { CVE, DIGEST, LARGE, MANY, MOCK, server, software } from './exposure-server';

onTheMap();

test('four tiers with counts, solid and dashed lines, the band, the legend and the caveat (AC 1)', async () => {
	await open(MOCK);
	await expect(tiers()).toHaveText([
		'Vulnerability · 1',
		'Package · 2',
		'Software · 14',
		'Where it runs · 9'
	]);
	await expect(nodes('software')).toHaveCount(14);
	await expect(nodes('place')).toHaveCount(9);
	// Two packages, nine pieces of software and nine places; then five and their last day.
	await expect(edges('solid')).toHaveCount(2 + 9 + 9);
	await expect(edges('dashed')).toHaveCount(5 + 5);
	const dash = await edges('dashed').first().getAttribute('stroke-dasharray');
	expect(dash).toBeTruthy();
	await expect(edges('solid').first()).not.toHaveAttribute('stroke-dasharray', /./);
	const rule = (await page.locator('[data-map-rule]').boundingBox()) ?? { y: 0, height: 0 };
	const top = async (at: number) => (await nodes('software').nth(at).boundingBox())?.y ?? 0;
	expect(await top(8)).toBeLessThan(rule.y + rule.height);
	expect(await top(9)).toBeGreaterThan(rule.y + rule.height);
	await expect(page.locator('[data-map-rule]')).toHaveText('Not deployed');

	await expect(chosen()).toHaveAttribute(
		'aria-label',
		'payments-api 3.4.1, Software, deployed, 4 copies'
	);
	// The path to the vulnerability and on to the place is heavier.
	await expect(page.locator('[data-map-edge][data-selected]')).toHaveCount(3);
	await expect(inspector()).toContainText('Selected on the map');
	await expect(page.locator('[data-map-node] .fill-clay-wash')).toHaveCount(1);
	await expect(nodes('vulnerability').locator('[data-pulse]')).toHaveCount(1);
	expect(await drawn('[data-map-edge="solid"]:not([data-selected])')).toMatchObject({
		stroke: await token('forest-2'),
		width: 1.2
	});
	expect(await drawn('[data-map-edge="dashed"]')).toMatchObject({
		stroke: await token('slate-dot'),
		width: 1.2
	});
	expect(await drawn('[data-map-edge][data-selected]')).toMatchObject({
		stroke: await token('forest-ink'),
		width: 2.4
	});
	expect(await drawn('[data-map-node][aria-current] .fill-lime')).toMatchObject({
		fill: await token('lime')
	});
	expect(await drawn('[data-tier="vulnerability"] .fill-clay-wash')).toMatchObject({
		fill: await token('clay-wash'),
		stroke: await token('clay-dot')
	});
	await expect(page.locator('[data-map-facts^="package"]')).toHaveText(['in 2', 'in 12']);

	await expect(page.getByRole('list', { name: 'Legend' }).getByRole('listitem')).toHaveText([
		'Deployed',
		'Not deployed',
		'Selected',
		'The vulnerability, actively exploited'
	]);
	await expect(page.locator('[data-map-note]')).toHaveText(
		'671 pieces of software haven’t been checked yet and aren’t on the map.'
	);
	await expect(page.locator('[data-exposure-map] a')).toHaveCount(0);
	// The map needed no call of its own.
	expect(server.calls).toEqual([`ask ${MOCK}`]);
});

test('the map of a fingerprint is drawn around its software (AC 2)', async () => {
	await open(DIGEST);
	await expect(tiers()).toHaveText([
		'Vulnerabilities · 3',
		'Packages · 214',
		'payments-api',
		'Where it runs · 1',
		'Copies · 4'
	]);
	await expect(chosen()).toHaveAttribute(
		'aria-label',
		/^payments-api 3\.4\.1, .*Centre of the map/
	);
	const pane = await page.locator('[data-map-pane]').boundingBox();
	const centre = await nodes('software').boundingBox();
	const middle = (box: typeof pane) => (box ? box.x + box.width / 2 : 0);
	expect(Math.abs(middle(pane) - middle(centre))).toBeLessThan(3);
	await expect(page.locator('[data-issue-row][aria-current]')).toHaveCount(0);
	await expect(inspector().getByRole('link', { name: 'Open software' })).toBeVisible();

	// The copies have their names, of which the end tells them apart.
	await expect(page.locator('[data-map-node][data-tier="copies"]')).toHaveText([
		'…1',
		'…2',
		'…3',
		'…4'
	]);
	await node(/^213 more packages/).focus();
	await expect(inspector()).toContainText('no known findings');
	await expect(page).toHaveURL(/node=rest/);
	// It opens 25 at a time, and the map stays.
	await page.keyboard.press('Enter');
	await focused(/^clean-1 1\.0, Package, No known findings/);
	await expect(node(/^188 more packages/)).toHaveCount(1);
	await expect(page.locator('[data-map-note]')).toContainText('and 25 without. The other 188');
	await expect(page).toHaveURL(new RegExp(`q=${DIGEST}&`));
	// A vulnerability is a finding of the list.
	await node(/^CVE-2020-9488/).focus();
	await expect(page).toHaveURL(/issue=i3$/);
	await expect(page.locator('[data-issue-row][aria-current]')).toContainText('CVE-2020-9488');
	await nodes('software').click();
	await expect(page).toHaveURL(/&node=software[^&]*$/);
	await expect(chosen()).toHaveAttribute('aria-label', /Centre of the map/);
	await expect(page.locator('[data-issue-row][aria-current]')).toHaveCount(0);
});

test.describe('roll-ups (AC 3)', () => {
	test('35 more, not deployed: 25 come, the focus goes to the first; a failure can try again', async () => {
		await open(CVE);
		await expect(nodes('software')).toHaveCount(26);
		await expect(node('35 more, Software, not deployed')).toHaveCount(1);
		server.refuse = 500;
		await node(/^35 more/).click();
		await expect(footer().getByRole('alert')).toContainText('Refused: internal.');
		await expect(nodes('software')).toHaveCount(26);
		await footer().getByRole('button', { name: 'Try again' }).click();
		await expect(node(/^10 more/)).toHaveCount(1);
		await expect(nodes('software')).toHaveCount(51);
		await expect(footer().getByRole('alert')).toHaveCount(0);
		await focused(/^app-26 /);
		await expect(page).toHaveURL(new RegExp(`software=${software(26)}$`));
		await expect(inspector()).toContainText('app-26');
		await node(/^10 more/).focus();
		await page.keyboard.press('Enter');
		await expect(nodes('software')).toHaveCount(60);
		await focused(/^app-51 /);
		// Fit shows also a map that is far higher than the pane.
		await page.getByRole('button', { name: 'Fit' }).click();
		await expect.poll(allInside).toBe(true);
	});

	test('a roll-up in each band; the Not deployed one opens although deployed software is left', async () => {
		await open(MANY);
		await expect(node('15 more, Software, deployed')).toHaveCount(1);
		await expect(node('20 more, Software, not deployed')).toHaveCount(1);
		await expect(node(/^15 more places/)).toHaveCount(1);
		await node(/^20 more/).click();
		await expect(chosen()).toHaveAttribute('aria-label', /, Software, not deployed, Last /);
		await expect(tiers().nth(2)).toHaveText('Software · 60');
	});

	test('the button of the inspector opens it too, and Table and back keep what came', async () => {
		await open(MANY);
		await node(/^15 more, Software/).focus();
		await expect(inspector()).toContainText('not on the map yet');
		await inspector().getByRole('button', { name: 'Show 15 more' }).click();
		await expect(node(/, Software, deployed/)).toHaveCount(40);
		await node(/run-31, Where it runs/).focus();
		await expect(inspector()).toContainText('run-31 (workload)');
		await reading('Table');
		await expect(page.locator('[data-exposure-map]')).toHaveCount(0);
		// The place has no row in the Table, so no other row is selected for it.
		await expect(inspector()).toContainText('run-31 (workload)');
		await expect(page.locator('[data-exposure-row] [aria-current]')).toHaveCount(0);
		await reading('Graph');
		await expect(chosen()).toHaveAttribute('aria-label', /run-31, Where it runs/);
	});

	test('a slow one leaves the focus and the selection where the reader went', async () => {
		await open(CVE);
		let release = () => {};
		server.hold = new Promise((done) => (release = done));
		await node(/^35 more/).click();
		await node(/^app-02 /).focus();
		await expect(chosen()).toHaveAttribute('aria-label', /^app-02 /);
		release();
		await expect(nodes('software')).toHaveCount(51);
		await focused(/^app-02 /);
		// Another page while one is read: nothing is thrown (see afterEach).
		server.hold = new Promise((done) => (release = done));
		await node(/^10 more/).click();
		await page.getByRole('link', { name: 'Reports', exact: true }).click();
		await expect(page).toHaveURL(/\/reports/);
		release();
		await page.waitForTimeout(300);
	});

	test('vulnerabilities come from the next page of findings, which the pager shares', async () => {
		await open(LARGE);
		await node(/^5 more, Vulnerability/).click();
		await expect(nodes('vulnerability')).toHaveCount(30);
		await focused(/^CVE-2020-1026/);
		const calls = server.calls.length;
		await page.locator('[data-pager]').getByRole('button', { name: 'Next' }).click();
		await expect(page.locator('[data-issue-row]')).toHaveCount(5);
		expect(server.calls).toHaveLength(calls);
	});

	test('an answer that is gone is asked for again', async () => {
		await open(CVE);
		server.refuse = 404;
		await node(/^35 more/).click();
		await expect.poll(() => server.calls.filter((call) => call.startsWith('ask')).length).toBe(2);
		await expect(node(/^35 more/)).toHaveCount(1);
		await expect(footer().getByRole('alert')).toHaveCount(0);
		// Its node was gone for a moment, so the focus is on the answer and not lost.
		expect(
			await page.evaluate(
				() =>
					document.activeElement !== document.body &&
					document.activeElement?.querySelector('[data-answer]') !== null
			)
		).toBe(true);
	});

	test('software of another page is on the map while it is selected', async () => {
		await open(CVE, `&software=${software(1)}`);
		await page.locator('[data-pager]').getByRole('button', { name: 'Next' }).click();
		await page.locator('[data-exposure-row]').filter({ hasText: 'app-30' }).click();
		await expect(chosen()).toHaveAttribute('aria-label', /^app-30 /);
		await expect(node(/^34 more/)).toHaveCount(1);
		// It stays there when something else is selected.
		await chosen().focus();
		await page.keyboard.press('ArrowUp');
		await focused(/^app-25 /);
		await expect(node(/^app-30 /)).toHaveCount(1);
	});
});
