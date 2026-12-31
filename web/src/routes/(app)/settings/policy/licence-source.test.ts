// Story 7.2 (AC 1): Settings → Policy shows the source of the licences to every role, only an admin chooses it, and a save sends the version that it replaces.
import { QueryClient } from '@tanstack/svelte-query';
import type { Component } from 'svelte';
import { render } from 'svelte/server';
import { expect, test } from 'vitest';
import type { User } from '$lib/auth/session';
import { controls, text } from '$lib/design/rendered';
import { ApiError } from '$lib/envelope';
import { section } from '../../home-fixtures';
import Harness from '../../query-harness.svelte';
import Page from './+page.svelte';
import { licenceSourceKey, saveLicenceSource, type LicenceSetting } from './licence-source';

const SBOM_WORDS = 'Stored SBOM: no image download.';
const IMAGE_WORDS =
	'Image: Grant downloads and reads each image. It can find more licences, but it takes longer.';

/** The licence source of the Policy panel for `role`. */
function setting(role: User['role'], shown: LicenceSetting): string {
	const client = new QueryClient();
	client.setQueryData(licenceSourceKey, shown);
	const page = Page as unknown as Component<{ data: unknown }>;
	const data = { user: { username: 'ada', role } };
	const { body } = render(Harness, { props: { client, page, data } });
	return section(body, 'data-licence-source-setting').split('</section>')[0];
}

test('an admin chooses between the two sources, and the saved one is checked', () => {
	const html = setting('admin', { version: 0, source: 'sbom' });
	expect(text(html)).toContain('Licence source');
	expect(text(html)).toContain(SBOM_WORDS);
	expect(text(html)).toContain(IMAGE_WORDS);
	const checked = (of: string) =>
		[...of.matchAll(/<input\b[^>]*>/g)]
			.filter(([input]) => /\bchecked\b/.test(input))
			.map(([input]) => input.match(/value="([^"]*)"/)?.[1]);
	expect(checked(html)).toEqual(['sbom']);
	expect(checked(setting('admin', { version: 1, source: 'image' }))).toEqual(['image']);
	expect(controls(html)).toEqual(['input:', 'input:', 'button:Save']);
});

test('an analyst and an auditor read the one that is set, without a control', () => {
	const shown: LicenceSetting = {
		version: 2,
		source: 'image',
		changed_at: '2026-12-07T11:55:00Z',
		changed_by: 'ada'
	};
	for (const role of ['analyst', 'auditor'] as const) {
		const html = setting(role, shown);
		expect(controls(html), role).toEqual([]);
		expect(text(html), role).toContain(IMAGE_WORDS);
		expect(text(html), role).not.toContain(SBOM_WORDS);
		expect(text(html), role).toContain('An admin changes the licence source.');
		expect(text(html), role).toMatch(/Version 2 · .* · ada/);
	}
});

test("a save sends the version that it replaces; another admin's change shows its reason", async () => {
	const requests: Request[] = [];
	const answering = (status: number, body: unknown) =>
		(async (input: RequestInfo | URL, init?: RequestInit) => {
			requests.push(new Request(new URL(String(input), 'http://localhost'), init));
			return new Response(JSON.stringify(body), { status });
		}) as typeof globalThis.fetch;
	const saved = { version: 1, source: 'image' };
	const input = { version: 0, source: 'image' } as const;
	expect(await saveLicenceSource(input, answering(200, saved))).toEqual(saved);
	expect(requests[0].method).toBe('PUT');
	expect(new URL(requests[0].url).pathname).toBe('/api/v1/license-source');
	expect(await requests[0].json()).toEqual(input);

	const message = 'Another admin changed the licence source. Read it again, then save.';
	const error = { error: { code: 'license_source_changed', message } };
	const refused = saveLicenceSource(input, answering(409, error));
	await expect(refused).rejects.toBeInstanceOf(ApiError);
	await expect(refused).rejects.toMatchObject({ status: 409, message });
});
