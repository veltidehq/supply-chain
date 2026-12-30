// What the two export specs share (Stories 6.5, 6.10): the signed-in page, the stubbed exports of the server with each call that was sent, and the parts of the Export row.
import { test, type Page, type Route } from '@playwright/test';
import { readFile } from 'node:fs/promises';
import type { Export, ExportInput } from '../src/lib/exports/exports';
import { exportOf } from '../src/lib/exports/exports-fixtures';
import { reset } from './exposure-server';
import { closeAdmin, openAdmin, type AdminSession } from './session';

export const EXPORTS = '/api/v1/exports';
export let session: AdminSession;
export let page: Page;

/** What the stub was asked for, and how it answers the next calls. */
export const server: {
	sent: ExportInput[];
	stored: Export[];
	files: number;
	refuse: number[];
	refuseFile: number[];
	hold?: Promise<void>;
} = { sent: [], stored: [], files: 0, refuse: [], refuseFile: [] };

const refusal = (route: Route, status: number) => {
	const code = status === 404 ? 'not_found' : 'internal';
	return route.fulfill({ status, json: { error: { code, message: `Refused: ${status}.` } } });
};
export async function serveExports() {
	await page.route(/\/api\/v1\/exports(?:[/?].*)?$/, async (route) => {
		const request = route.request();
		const { pathname } = new URL(request.url());
		if (request.method() === 'POST') {
			const input = request.postDataJSON() as ExportInput;
			server.sent.push(input);
			await server.hold;
			const status = server.refuse.shift();
			if (status) return refusal(route, status);
			const id = `019c0000-0000-7000-8000-${String(server.stored.length + 1).padStart(12, '0')}`;
			const { view, format = 'csv', paper } = input;
			const made = exportOf({ id, view, format, paper, rows: 60 });
			server.stored.unshift(made);
			return route.fulfill({ status: 201, json: made });
		}
		if (pathname.endsWith('/file')) {
			const status = server.refuseFile.shift();
			if (status) return refusal(route, status);
			server.files += 1;
			return route.fulfill({ contentType: 'text/csv', body: 'software\r\n' });
		}
		const one = server.stored.find(({ id }) => pathname.endsWith(id));
		if (pathname !== EXPORTS) return one ? route.fulfill({ json: one }) : refusal(route, 404);
		const items = server.stored;
		return route.fulfill({ json: { items, page: { total: items.length } } });
	});
}
export const preferences = (theme: 'light' | 'dark') =>
	page.route('**/api/v1/me/preferences', (route) =>
		route.fulfill({ json: { theme, single_key_shortcuts: true } })
	);

export const row = () => page.locator('[data-export-row]');
export const result = () => page.locator('[data-export-result]');
export const button = (name: string) => row().getByRole('button', { name, exact: true });
export const alert = () => row().getByRole('alert');
export async function saved(start: () => Promise<unknown>) {
	const event = page.waitForEvent('download');
	await start();
	const file = await event;
	return { name: file.suggestedFilename(), bytes: await readFile(await file.path()) };
}

/** One signed-in page for the tests of a spec, without a stub that the test before had. */
export function onTheExports() {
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
		Object.assign(server, {
			sent: [],
			stored: [],
			files: 0,
			refuse: [],
			refuseFile: [],
			hold: undefined
		});
		await page.unrouteAll({ behavior: 'ignoreErrors' });
		await page.setViewportSize({ width: 1280, height: 800 });
		await preferences('light');
	});
}
