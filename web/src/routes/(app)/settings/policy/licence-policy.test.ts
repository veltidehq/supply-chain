// Story 7.3 (AC 1, AC 2, AC 4): Settings → Policy shows the licence policy and its earlier versions to every role, only an admin edits it, and a save sends both lists with the version that it replaces.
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
import {
	changeLines,
	draftOf,
	inputOf,
	licencePolicyKey,
	licenceVersionsKey,
	saveLicencePolicy,
	type LicencePolicy,
	type LicencePolicyVersion
} from './licence-policy';
import { DEFAULT_POLICY } from './licence-policy-fixtures';

const NO_CHANGES = { allow_added: [], allow_removed: [], deny_added: [], deny_removed: [] };
const version = (of: number, more: Partial<LicencePolicyVersion>): LicencePolicyVersion => ({
	...DEFAULT_POLICY,
	version: of,
	changed_at: '2026-12-07T11:55:00Z',
	changed_by: 'priya',
	changes: NO_CHANGES,
	...more
});
const THREE = version(3, {
	allow: ['MIT'],
	deny: ['AGPL-3.0-only'],
	unlisted: 'warning',
	changes: { ...NO_CHANGES, deny_added: ['AGPL-3.0-only'], unlisted_before: 'ignore' },
	changed_by: 'ada'
});
const TWO = version(2, {
	allow: ['MIT'],
	deny: ['ISC'],
	changes: { ...NO_CHANGES, allow_added: ['MIT'] }
});

/** The licence policy of the Policy panel for `role`; without `versions`, while they are read. */
function panel(role: User['role'], shown: LicencePolicy, versions?: LicencePolicyVersion[]) {
	const client = new QueryClient();
	client.setQueryData(licencePolicyKey, shown);
	if (versions) {
		const more = versions.length > 0 ? { next_cursor: 'Mg' } : {};
		client.setQueryData(licenceVersionsKey, {
			pages: [{ items: versions, page: { total: 3, ...more } }],
			pageParams: [undefined]
		});
	}
	const page = Page as unknown as Component<{ data: unknown }>;
	const data = { user: { username: 'ada', role } };
	const { body } = render(Harness, { props: { client, page, data } });
	return section(body, 'data-licence-policy=').split('signature-policy-title')[0];
}

test('the default install: an admin gets empty lists, unlisted ignored and unknown a warning', () => {
	const html = panel('admin', DEFAULT_POLICY);
	const words = text(html);
	for (const copy of [
		'Licence policy',
		'One policy for all software. Supply Chain checks the licences of each package against it.',
		'GPL-3.0-only and GPL-3.0-or-later are two licences.',
		'Violation: someone must decide.',
		'Warning: shown, no decision needed.',
		'Ignore: not shown.'
	])
		expect(words).toContain(copy);
	const checked = [...html.matchAll(/<input\b[^>]*>/g)]
		.filter(([input]) => /\bchecked\b/.test(input))
		.map(
			([input]) => `${input.match(/name="([^"]*)"/)?.[1]} ${input.match(/value="([^"]*)"/)?.[1]}`
		);
	expect(checked).toEqual(['licence-policy-unlisted ignore', 'licence-policy-unknown warning']);
	expect(controls(html)).toEqual([
		'textarea:',
		'textarea:',
		...Array<string>(6).fill('input:'),
		'button:Save'
	]);
	expect(words).not.toContain('Version 0');
	expect(words).not.toContain('Earlier versions');
});

test('an analyst and an auditor read the policy and its history, without an edit control', () => {
	for (const role of ['analyst', 'auditor'] as const) {
		const html = panel(role, THREE, [THREE, TWO]);
		const words = text(html);
		expect(controls(html), role).toEqual(['button:Show older versions']);
		expect(words, role).toContain('Allowed licences MIT Denied licences AGPL-3.0-only');
		expect(words, role).toContain('Licences on neither list Warning: shown, no decision needed.');
		expect(words, role).toContain('An admin changes the licence policy.');
		expect(words, role).toMatch(
			/Version 3 · .* · ada Denied: added AGPL-3\.0-only\. Licences on neither list: from ignore to warning\. Earlier versions Version 2 · .* · priya Allowed: added MIT\. All of version 2 .*ISC/
		);
		expect(text(panel(role, DEFAULT_POLICY)), role).toContain(
			'Allowed licences No licences on this list. Denied licences No licences on this list.'
		);
	}
});

test('the versions show that they are still read', () => {
	expect(panel('auditor', THREE)).toContain('aria-busy="true"');
	expect(panel('auditor', THREE, [THREE])).not.toContain('aria-busy="true"');
});

test('an admin also reads the earlier versions', () => {
	const html = panel('admin', THREE, [THREE, TWO]);
	expect(text(html)).toContain('Earlier versions');
	expect(controls(html).slice(-2)).toEqual(['button:Save', 'button:Show older versions']);
});

test('each kind of change has its sentence', () => {
	const one = version(4, {
		unlisted: 'violation',
		unknown: 'ignore',
		changes: {
			allow_added: ['MIT', 'ISC'],
			allow_removed: ['Zlib'],
			deny_added: ['GPL-3.0-only'],
			deny_removed: ['AGPL-3.0-only'],
			unlisted_before: 'ignore',
			unknown_before: 'warning'
		}
	});
	expect(changeLines(one)).toEqual([
		'Allowed: added MIT, ISC.',
		'Allowed: removed Zlib.',
		'Denied: added GPL-3.0-only.',
		'Denied: removed AGPL-3.0-only.',
		'Licences on neither list: from ignore to violation.',
		'Unknown licences: from warning to ignore.'
	]);
});

test('a save sends one entry for each line with the version that it replaces; a refusal shows its reason', async () => {
	const draft = { ...draftOf(TWO), deny: ' GPL-3.0-only \n\nMIT OR\n' };
	const input = inputOf(draft);
	expect(input).toEqual({
		version: 2,
		allow: ['MIT'],
		deny: ['GPL-3.0-only', 'MIT OR'],
		unlisted: 'ignore',
		unknown: 'warning'
	});
	const requests: Request[] = [];
	const answering = (status: number, body: unknown) =>
		(async (request: RequestInfo | URL, init?: RequestInit) => {
			requests.push(new Request(new URL(String(request), 'http://localhost'), init));
			return new Response(JSON.stringify(body), { status });
		}) as typeof globalThis.fetch;
	expect(await saveLicencePolicy(input, answering(200, THREE))).toEqual(THREE);
	expect(requests[0].method).toBe('PUT');
	expect(new URL(requests[0].url).pathname).toBe('/api/v1/license-policy');
	expect(await requests[0].json()).toEqual(input);
	const message = '“MIT OR” in the deny list: a licence is missing at its end';
	const refused = saveLicencePolicy(
		input,
		answering(400, { error: { code: 'invalid_request', message } })
	);
	await expect(refused).rejects.toBeInstanceOf(ApiError);
	await expect(refused).rejects.toMatchObject({ status: 400, message });
});
