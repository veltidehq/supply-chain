// Story 7.2 (AC 1 to 3): Settings → Policy saves the source of the licences with the version that it replaces; the upload of an
// archive keeps the file after a refusal and links to the new software; Software shows two results beside each other.
// Every changed answer is a stub through `page.route`, so the cluster's setting and software do not change.
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page, type Route } from '@playwright/test';
import { closeAdmin, openAdmin, type AdminSession } from './session';

test.describe.configure({ mode: 'serial', timeout: 120_000 });

const WCAG = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];
const ID = '01930000-0000-7000-8000-0000000000f1';
const CHANGED = 'Another admin changed the licence source. Read it again, then save.';
const REFUSED = 'The archive was refused: the link bin/sh -> /bin/busybox leaves the folder.';

let session: AdminSession;
let page: Page;

test.beforeAll(async ({ browser, baseURL, request }) => {
	session = await openAdmin(browser, baseURL, request);
	page = session.page;
});

test.afterAll(async () => {
	await closeAdmin(session);
});

test('an admin saves the image as the source; another admin has changed it at the next save', async () => {
	type Setting = { version: number; source: string; changed_by?: string };
	let stored: Setting = { version: 0, source: 'sbom' };
	let refuse = false;
	const saves: unknown[] = [];
	await page.route('**/api/v1/license-source', (route: Route) => {
		if (route.request().method() !== 'PUT') return route.fulfill({ json: stored });
		const body = route.request().postDataJSON() as Setting;
		saves.push(body);
		if (refuse) {
			stored = { version: 5, source: 'image', changed_by: 'grace' };
			const error = { code: 'license_source_changed', message: CHANGED };
			return route.fulfill({ status: 409, json: { error } });
		}
		stored = { version: body.version + 1, source: body.source, changed_by: 'admin' };
		return route.fulfill({ json: stored });
	});
	await page.goto('/settings/policy');
	const setting = page.locator('[data-licence-source-setting]');
	const image = setting.getByRole('radio', { name: /^Image:/ });
	const sbom = setting.getByRole('radio', { name: /^Stored SBOM:/ });
	await expect(sbom).toBeChecked();
	await image.check();
	await setting.getByRole('button', { name: 'Save' }).click();
	await expect(setting.getByText(/Version 1\b/)).toBeVisible();
	await expect(image).toBeChecked();
	expect(saves).toEqual([{ version: 0, source: 'image' }]);

	refuse = true;
	await sbom.check();
	await setting.getByRole('button', { name: 'Save' }).click();
	await expect(setting.getByRole('alert')).toContainText(CHANGED);
	// The next save replaces the version that is read again.
	await expect(setting.getByText(/Version 5 .*grace/)).toBeVisible();
	const { violations } = await new AxeBuilder({ page })
		.include('[data-licence-source-setting]')
		.withTags(WCAG)
		.analyze();
	expect(violations).toEqual([]);
	await page.unroute('**/api/v1/license-source');
});

test('a refused archive stays for another try, and a good one links to its software', async () => {
	let refuse = true;
	const sent: string[] = [];
	await page.route('**/api/v1/filesystems?*', (route: Route) => {
		sent.push(new URL(route.request().url()).search);
		if (refuse) {
			const error = { code: 'archive_refused', message: REFUSED };
			return route.fulfill({ status: 400, json: { error } });
		}
		const json = { artifact_id: ID, name: 'web-build', version: '1.4', digest: 'sha256:0' };
		return route.fulfill({ status: 201, json: { ...json, package_count: 12 } });
	});
	await page.goto('/settings/connections');
	const upload = page.locator('[data-filesystem-upload]');
	const file = upload.getByLabel('Archive');
	await file.setInputFiles({
		name: 'build.tar.gz',
		mimeType: 'application/gzip',
		buffer: Buffer.from([31, 139, 8])
	});
	await upload.getByLabel('Name').fill('web-build');
	await upload.getByLabel('Version (optional)').fill('1.4');
	await upload.getByRole('button', { name: 'Upload' }).click();
	await expect(upload.getByRole('alert')).toContainText(REFUSED);
	await expect(file).toHaveValue(/build\.tar\.gz$/);

	refuse = false;
	await upload.getByRole('button', { name: 'Upload' }).click();
	await expect(upload.getByRole('status')).toContainText('web-build 1.4: 12 packages found.');
	await expect(file).toHaveValue('');
	await expect(upload.getByRole('link', { name: 'Open it in Software' })).toHaveAttribute(
		'href',
		`/software?software=${ID}`
	);
	expect(sent).toEqual(['?name=web-build&version=1.4', '?name=web-build&version=1.4']);
	await page.unroute('**/api/v1/filesystems?*');
});

test('Software shows what each source says of a package, and the source of its line', async () => {
	const software = {
		id: ID,
		name: 'payments-api',
		version: '1.0.0',
		type: 'image',
		source: { kind: 'registry', connection_id: ID, host: 'ghcr.io' },
		state: 'checked',
		issues: 0,
		package_count: 1
	};
	const mit = [{ value: 'MIT', spdx: true }];
	const none = { in_scope: 1, sbomd: 1, scanned: 1, failed: 0, unsupported: 0, no_database: 0 };
	const at = '2026-12-07T11:00:00Z';
	const detail = {
		...software,
		digest: `sha256:${'1'.repeat(64)}`,
		tags: [],
		packages: { count: 1 },
		issues_trend: [],
		provenance: { sources: [], coverage: { ...none, waiting: 0 }, freshness: [], caveats: [] },
		signature: { state: 'pending' },
		licenses: {
			state: 'checked',
			source: 'image',
			unknown: 1,
			policy: { version: 1, violations: 0, warnings: 0 },
			others: [
				{
					source: 'sbom',
					unknown: 0,
					policy: { version: 1, violations: 0, warnings: 0 },
					grant_version: '0.8.1',
					evaluated_at: at,
					differing: 1
				}
			]
		}
	};
	const item = {
		name: 'golang.org/x/net',
		version: 'v0.1.0',
		type: 'go-module',
		end_of_life: { status: 'unknown' },
		license_results: [
			{ source: 'image', listed: false, licenses: [] },
			{ source: 'sbom', listed: true, licenses: mit }
		]
	};
	const list = (items: unknown[]) => ({ items, page: { total: items.length } });
	await page.route(/\/api\/v1\/artifacts(\?|$)/, (route) =>
		route.fulfill({ json: list([software]) })
	);
	await page.route(new RegExp(`/api/v1/artifacts/${ID}$`), (route) =>
		route.fulfill({ json: detail })
	);
	await page.route(new RegExp(`/api/v1/artifacts/${ID}/packages`), (route) =>
		route.fulfill({ json: list([item]) })
	);
	await page.goto(`/software?software=${ID}&tab=packages`);
	const results = page.locator('[data-licence-results]');
	await expect(results).toContainText('1 package has no licence that we know. · From the image');
	await expect(results).toContainText('All licences are fine to use. · From the SBOM');
	await expect(results).toContainText('1 package has different licences in the two results.');
	const licences = page.locator('[data-package-licences]');
	await expect(licences.locator('[data-licence-source="image"]')).toContainText('Not listed');
	await expect(licences.locator('[data-licence-source="sbom"]')).toContainText('MIT');
	const { violations } = await new AxeBuilder({ page })
		.include('[data-software-detail]')
		.withTags(WCAG)
		.analyze();
	expect(violations).toEqual([]);
});
