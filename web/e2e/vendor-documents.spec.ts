// Story 5.7 (FR15): the import of a vendor's document with stubs, a refusal, and one import on the real data that matches nothing. axe passes.
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import { closeAdmin, openAdmin, type AdminSession } from './session';
import { vendorDocuments } from './vendor-server';

test.describe.configure({ mode: 'serial', timeout: 120_000 });

const WCAG = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];

let session: AdminSession;
let page: Page;

test.beforeAll(async ({ browser, baseURL, request }) => {
	// NOTE: reading the credential through kubectl can take 10-20 s against a remote cluster.
	test.setTimeout(120_000);
	session = await openAdmin(browser, baseURL, request);
	page = session.page;
});

test.afterAll(async () => {
	await closeAdmin(session);
});

async function accessible() {
	// A colour halfway through its transition has another contrast.
	await page.waitForFunction(() =>
		document.getAnimations().every((animation) => !(animation instanceof CSSTransition))
	);
	expect((await new AxeBuilder({ page }).withTags(WCAG).analyze()).violations).toEqual([]);
}

const vendorVex = () => page.getByRole('region', { name: 'Vendor statements (VEX)' });
const documents = () => vendorVex().locator('[data-vex-document]');
const statements = () => vendorVex().locator('[data-vex-statement]');
/** Chooses `document` as the file and imports it. */
async function importVex(document: object) {
	await vendorVex()
		.getByLabel('VEX document')
		.setInputFiles({
			name: 'vex.json',
			mimeType: 'application/json',
			buffer: Buffer.from(JSON.stringify(document))
		});
	await vendorVex().getByRole('button', { name: 'Import', exact: true }).click();
}

test('a vendor document: a refusal keeps the file, an import says what matches, and its row opens its statements', async () => {
	await page.unrouteAll({ behavior: 'ignoreErrors' });
	await page.setViewportSize({ width: 1440, height: 900 });
	const sent = await vendorDocuments(page);

	await page.goto('/settings/sources');
	await expect(vendorVex()).toContainText('No vendor statements yet.');
	await importVex({ a: 1 });
	await expect(vendorVex().getByRole('alert')).toHaveText(
		'Nothing was imported. The document has no statement.'
	);
	// The chosen file stays for another try.
	await vendorVex().getByRole('button', { name: 'Import', exact: true }).click();
	await expect(vendorVex().locator('[data-vex-imported]')).toHaveText(
		'Imported from Acme Security: 2 statements. 1 matches your software, 1 has no fleet match.'
	);
	expect(sent).toEqual(['{"a":1}', '{"a":1}']);
	await expect(vendorVex().getByRole('alert')).toHaveCount(0);
	await expect(vendorVex().getByLabel('VEX document')).toHaveValue('');

	await expect(documents()).toHaveCount(1);
	await expect(documents()).toContainText('2 statements · OpenVEX · 12 Nov 2026');
	await documents().focus();
	await page.keyboard.press('Enter');
	await expect(documents()).toHaveAttribute('aria-expanded', 'true');
	await expect(statements()).toHaveCount(2);
	await expect(statements().first()).toContainText('pkg:npm/lib@1.0.0 in pkg:oci/app@sha256:9f');
	await expect(statements().first()).toContainText('3 pieces of software, matched by image digest');
	await expect(statements().nth(1)).toContainText('No fleet match');
	await accessible();
	await page.setViewportSize({ width: 320, height: 800 });
	// The layout follows the new width a moment later.
	const overflow = () =>
		page.evaluate(
			() => document.documentElement.scrollWidth - document.documentElement.clientWidth
		);
	await expect.poll(overflow, 'horizontal page scroll').toBeLessThanOrEqual(0);
	await page.setViewportSize({ width: 1440, height: 900 });
	await documents().click();
	await expect(statements()).toHaveCount(0);
});

// NOTE: a document is never deleted, so each run leaves one; its new version replaces that of the last run.
test('a real import that matches nothing is stored, listed and in the audit trail, and changes no count', async ({
	request
}) => {
	const { headers } = session;
	await page.unrouteAll({ behavior: 'ignoreErrors' });
	const counts = async () =>
		(await (await request.get('/api/v1/findings?limit=1', { headers })).json()).page.counts;
	const before = await counts();
	const now = new Date();
	const vendor = 'Supply Chain e2e';
	const vex = {
		'@context': 'https://openvex.dev/ns/v0.2.0',
		'@id': 'https://e2e.supply-chain.example/vex',
		author: vendor,
		timestamp: now.toISOString(),
		version: now.getTime(),
		statements: [
			{
				vulnerability: { name: 'CVE-1999-0000' },
				products: [{ '@id': 'pkg:generic/supply-chain-e2e/not-in-any-fleet@0.0.0' }],
				status: 'not_affected',
				justification: 'component_not_present'
			}
		]
	};
	await page.goto('/settings/sources');
	await importVex(vex);
	await expect(vendorVex().locator('[data-vex-imported]')).toHaveText(
		`Imported from ${vendor}: 1 statement. 1 has no fleet match.`
	);
	await expect(documents().first()).toContainText(vendor);
	await expect(documents().first()).not.toContainText('Replaced');
	await documents().first().click();
	await expect(statements()).toHaveCount(1);
	await expect(statements()).toContainText('CVE-1999-0000 · Not impacted');
	await expect(statements()).toContainText('No fleet match');

	// The same bytes again store nothing.
	await importVex(vex);
	await expect(vendorVex().getByRole('alert')).toContainText('Nothing was imported.');
	const trail = '/api/v1/evidence/entries?subject_kind=vendor_vex&limit=1';
	const [entry] = (await (await request.get(trail, { headers })).json()).items;
	expect(entry.entry_type).toBe('triage.vendor_vex_imported');
	expect(entry.subject_name).toBe(vendor);
	// NOTE: the scans of a fresh install can add findings meanwhile; a claim could only change the reviewed ones.
	expect((await counts()).reviewed).toBe(before.reviewed);
});
