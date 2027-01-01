// Story 7.3 (AC 1, AC 2): Settings → Policy saves both lists and both treatments with the version that they started from, keeps
// what an admin wrote after a refusal, and lists the earlier versions. Every policy answer is a stub through `page.route`, so
// the cluster's policy does not change.
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page, type Route } from '@playwright/test';
import { closeAdmin, openAdmin, type AdminSession } from './session';

test.describe.configure({ mode: 'serial', timeout: 120_000 });

const WCAG = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];
const CHANGED = 'Another admin changed the licence policy. Read it again, then save.';
const INVALID =
	'The licence policy is not valid: “GPL3” in the deny list: GPL3 is not an SPDX licence ID; an own licence starts with LicenseRef-.';

type Rules = { allow: string[]; deny: string[]; unlisted: string; unknown: string };
type Saved = Rules & { version: number; changed_at: string; changed_by: string; changes: object };
type Refusal = { status: number; code: string; message: string; then?: () => void };

const NO_CHANGES = { allow_added: [], allow_removed: [], deny_added: [], deny_removed: [] };
const DEFAULT: Rules = { allow: [], deny: [], unlisted: 'ignore', unknown: 'warning' };

let session: AdminSession;
let page: Page;
/** What the stubbed API holds, the newest first, and each `PUT` body in order. */
const versions: Saved[] = [];
const saves: (Rules & { version: number })[] = [];
let refuseNext: Refusal | undefined;

const store = (rules: Rules, changes: object, changed_by = 'admin') => {
	const version = (versions[0]?.version ?? 0) + 1;
	const changed_at = new Date().toISOString();
	versions.unshift({ ...rules, version, changed_at, changed_by, changes });
};

test.beforeAll(async ({ browser, baseURL, request }) => {
	session = await openAdmin(browser, baseURL, request);
	page = session.page;
	await page.route('**/api/v1/license-policy', (route: Route) => {
		const current = () => versions[0] ?? { ...DEFAULT, version: 0 };
		if (route.request().method() !== 'PUT') return route.fulfill({ json: current() });
		const { version, ...rules } = route.request().postDataJSON() as (typeof saves)[number];
		saves.push({ version, ...rules });
		if (refuseNext) {
			const { status, code, message, then } = refuseNext;
			refuseNext = undefined;
			then?.();
			return route.fulfill({ status, json: { error: { code, message } } });
		}
		const { allow, deny, unlisted, unknown } = current();
		// As the API does: the same policy is no new version.
		if (JSON.stringify(rules) !== JSON.stringify({ allow, deny, unlisted, unknown }))
			store(rules, { ...NO_CHANGES, deny_added: rules.deny });
		return route.fulfill({ json: current() });
	});
	// Pages of one version, so that the older ones need a click.
	await page.route('**/api/v1/license-policy/versions?*', (route: Route) => {
		const from = Number(new URL(route.request().url()).searchParams.get('cursor') ?? 0);
		const next = from + 1 < versions.length ? { next_cursor: String(from + 1) } : {};
		const items = versions.slice(from, from + 1);
		return route.fulfill({ json: { items, page: { total: versions.length, ...next } } });
	});
	await page.goto('/settings/policy');
});

test.afterAll(async () => {
	await closeAdmin(session);
});

const panel = () => page.locator('[data-licence-policy]');
const allowed = () => panel().getByLabel('Allowed licences');
const denied = () => panel().getByLabel('Denied licences');
const save = () => panel().getByRole('button', { name: 'Save' }).click();

test('an admin saves both lists and a treatment together', async () => {
	await allowed().fill('MIT\n\nApache-2.0');
	await denied().fill('AGPL-3.0-only');
	const unlisted = panel().getByRole('group', { name: 'Licences on neither list' });
	await expect(unlisted.getByRole('radio', { name: /^Ignore:/ })).toBeChecked();
	await unlisted.getByRole('radio', { name: /^Warning:/ }).check();
	await save();
	await expect(panel().getByRole('status')).toHaveText(
		'Saved. Supply Chain now checks all licences against the new policy.'
	);
	await expect(panel().getByText(/Version 1\b/)).toBeVisible();
	await expect(panel()).toContainText('Denied: added AGPL-3.0-only.');
	expect(saves).toEqual([
		{
			version: 0,
			allow: ['MIT', 'Apache-2.0'],
			deny: ['AGPL-3.0-only'],
			unlisted: 'warning',
			unknown: 'warning'
		}
	]);

	// The same policy again is no new one.
	await save();
	await expect.poll(() => saves.length).toBe(2);
	await expect(panel().getByRole('status')).toBeEmpty();
	await expect(panel().getByText(/Version 1\b/)).toBeVisible();
});

test('a refused entry shows its reason, and the text stays', async () => {
	refuseNext = { status: 400, code: 'invalid_request', message: INVALID };
	await denied().fill('AGPL-3.0-only\nGPL3');
	await expect(panel().getByRole('status')).toBeEmpty();
	await save();
	await expect(panel().getByRole('alert')).toContainText(INVALID);
	await expect(denied()).toHaveValue('AGPL-3.0-only\nGPL3');
	await denied().fill('AGPL-3.0-only');
	await expect(panel().getByRole('alert')).toHaveCount(0);
});

test("another admin's change refuses the save one time and shows what it changed", async () => {
	refuseNext = {
		status: 409,
		code: 'license_policy_changed',
		message: CHANGED,
		then: () =>
			store({ ...DEFAULT, allow: ['ISC'] }, { ...NO_CHANGES, allow_added: ['ISC'] }, 'grace')
	};
	await denied().fill('GPL-3.0-only');
	await save();
	await expect(panel().getByRole('alert')).toContainText(CHANGED);
	await expect(panel().getByText(/Version 2 .*grace/)).toBeVisible();
	await expect(panel()).toContainText('Allowed: added ISC.');
	await expect(denied()).toHaveValue('GPL-3.0-only');
	await save();
	await expect(panel().getByText(/Version 3\b/)).toBeVisible();
	expect(saves.at(-1)).toMatchObject({ version: 2, deny: ['GPL-3.0-only'] });
	await expect(panel().getByRole('alert')).toHaveCount(0);
});

test('the earlier versions open their whole policy, and the older ones come after a click', async () => {
	const earlier = panel().locator('[data-licence-policy-version]');
	const older = panel().getByRole('button', { name: 'Show older versions' });
	await page.reload();
	await expect(panel().getByText(/Version 3\b/)).toBeVisible();
	// The first page has only the current version.
	await older.click();
	await expect(earlier).toHaveCount(1);
	await older.click();
	await expect(earlier).toHaveCount(2);
	await expect(older).toHaveCount(0);
	await earlier.last().getByText('All of version 1').click();
	await expect(earlier.last().getByText('Apache-2.0')).toBeVisible();
	const { violations } = await new AxeBuilder({ page })
		.include('[data-licence-policy]')
		.withTags(WCAG)
		.analyze();
	expect(violations).toEqual([]);
});
