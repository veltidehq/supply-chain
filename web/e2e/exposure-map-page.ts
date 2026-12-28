// What the two map specs of Exposure share (Story 6.4): the signed-in page with the stubbed server, the parts of the map and what the browser drew.
import { expect, test, type Page } from '@playwright/test';
import { reset, serveExposure } from './exposure-server';
import { closeAdmin, openAdmin, type AdminSession } from './session';

let session: AdminSession;
export let page: Page;

export const preferences = (theme: 'light' | 'dark') =>
	page.route('**/api/v1/me/preferences', (route) =>
		route.fulfill({ json: { theme, single_key_shortcuts: true } })
	);
/** What the page threw, for example while the map goes away. */
let thrown: string[] = [];
export const open = async (q: string, more = '') => {
	await page.goto(`/exposure?q=${encodeURIComponent(q)}${more}`);
	// The first load reads every script, which takes seconds through the tunnel of `mise run dev`.
	await expect(page.locator('[data-exposure-map]')).toBeVisible({ timeout: 30_000 });
};
export const nodes = (tier: string) => page.locator(`[data-map-node][data-tier="${tier}"]`);
export const node = (name: string | RegExp) =>
	page.locator('[data-map-node]').and(page.getByLabel(name));
export const chosen = () => page.locator('[data-map-node][aria-current]');
export const inspector = () => page.locator('[data-inspector]');
export const edges = (kind: 'solid' | 'dashed') => page.locator(`[data-map-edge="${kind}"]`);
export const tiers = () => page.locator('[data-map-tier]');
export const footer = () => page.locator('[data-map-footer]');
export const scale = () =>
	page
		.locator('.svelte-flow__viewport')
		.evaluate((element) => new DOMMatrix(getComputedStyle(element).transform).a);

export const transform = () =>
	page.locator('.svelte-flow__viewport').evaluate((element) => getComputedStyle(element).transform);
export const reading = (name: 'Graph' | 'Table') =>
	page.getByRole('button', { name, exact: true }).click();
/** Every node is between the top and the bottom of the pane. */
export const allInside = () =>
	page.locator('[data-map-pane]').evaluate((pane) => {
		const { top, bottom } = pane.getBoundingClientRect();
		return [...pane.querySelectorAll('[data-map-node]')].every((one) => {
			const box = one.getBoundingClientRect();
			return box.top >= top - 1 && box.bottom <= bottom + 1;
		});
	});
/** A colour of the theme, as the browser computes it. */
export const token = (name: string) =>
	page.evaluate((of) => {
		const probe = document.body.appendChild(document.createElement('i'));
		probe.style.color = `var(--${of})`;
		const { color } = getComputedStyle(probe);
		probe.remove();
		return color;
	}, name);
export const drawn = (selector: string) =>
	page
		.locator(selector)
		.first()
		.evaluate((element) => {
			const { stroke, strokeWidth, fill } = getComputedStyle(element);
			return { stroke, width: parseFloat(strokeWidth), fill };
		});

/** The focused node is the selected one, and the pane shows all of it. */
export async function focused(name: RegExp) {
	const here = page.locator('[data-map-node]:focus');
	await expect(here).toHaveAttribute('aria-label', name);
	await expect(chosen()).toHaveAttribute('aria-label', name);
	const inside = await here.evaluate((element) => {
		const box = element.getBoundingClientRect();
		const pane = element.closest('[data-map-pane]')?.getBoundingClientRect();
		return (
			pane !== undefined &&
			box.top >= pane.top - 0.5 &&
			box.bottom <= pane.bottom + 0.5 &&
			box.left >= pane.left - 0.5 &&
			box.right <= pane.right + 0.5
		);
	});
	expect(inside, `${name} is in the pane`).toBe(true);
}

/** One signed-in page for the tests of a spec, with the stubbed server; a test fails on an error that the page throws. */
export function onTheMap() {
	test.describe.configure({ mode: 'serial', timeout: 120_000 });
	test.beforeAll(async ({ browser, baseURL, request }) => {
		// NOTE: the timeout above does not reach a hook, and kubectl can take 10-20 s for the credential.
		test.setTimeout(120_000);
		session = await openAdmin(browser, baseURL, request);
		page = session.page;
	});
	test.afterAll(async () => {
		await closeAdmin(session);
	});
	test.beforeEach(async () => {
		reset();
		thrown = [];
		page.removeAllListeners('pageerror');
		page.on('pageerror', (error) => thrown.push(error.message));
		await page.unrouteAll({ behavior: 'ignoreErrors' });
		await preferences('light');
		await serveExposure(page);
	});

	test.afterEach(() => expect(thrown).toEqual([]));
}
