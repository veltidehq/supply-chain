// Story 7.2 (AC 2): the upload of a filesystem archive: who has the form, what it sends, and how a refusal reads.
import { QueryClient } from '@tanstack/svelte-query';
import type { Component } from 'svelte';
import { render } from 'svelte/server';
import { expect, test } from 'vitest';
import type { User } from '$lib/auth/session';
import { controls, text } from '$lib/design/rendered';
import { NO_ANSWER } from '$lib/envelope';
import Harness from '../../query-harness.svelte';
import Page from './+page.svelte';
import { limitWords, uploadFilesystem, uploadLimitKey } from './filesystem-upload';

const GIB = 1024 ** 3;

function page(role: User['role']): string {
	const client = new QueryClient();
	client.setQueryData(uploadLimitKey, 2 * GIB);
	const data = { user: { username: 'ada', role } };
	const props = { client, page: Page as unknown as Component<{ data: unknown }>, data };
	const { body } = render(Harness, { props });
	return body.split('data-filesystem-upload')[1]?.split('</section>')[0] ?? '';
}

function answering(status: number, body: string) {
	const requests: Request[] = [];
	const fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
		requests.push(new Request(new URL(String(input), 'http://localhost'), init));
		return new Response(body, { status });
	};
	return { requests, fetch: fetch as typeof globalThis.fetch };
}

const file = new File([new Uint8Array([31, 139, 8])], 'build.tar.gz');
const input = { file, name: ' team/web-build ', version: '1.4+b' };

test('an analyst and an admin get the form with the limit; an auditor gets none', () => {
	for (const role of ['analyst', 'admin'] as const) {
		const html = page(role);
		expect(controls(html), role).toEqual(['input:', 'input:', 'input:', 'button:Upload']);
		expect(text(html), role).toContain('A .tar, .tar.gz or .zip file, at most 2 GiB.');
	}
	expect(page('auditor')).toBe('');
});

test('the file goes as the body itself, and the name and version in the query', async () => {
	const stored = { artifact_id: 'a', name: 'team/web-build', digest: 'sha256:b', package_count: 2 };
	const { requests, fetch } = answering(201, JSON.stringify(stored));
	expect(await uploadFilesystem(input, 2 * GIB, fetch)).toEqual(stored);
	const url = new URL(requests[0].url);
	expect(url.pathname).toBe('/api/v1/filesystems');
	// A bare `+` in a query means a space.
	expect(url.search).toBe('?name=team%2Fweb-build&version=1.4%2Bb');
	expect(requests[0].headers.get('content-type')).toBe('application/octet-stream');
	expect([...new Uint8Array(await requests[0].arrayBuffer())]).toEqual([31, 139, 8]);

	await uploadFilesystem({ ...input, version: ' ' }, undefined, fetch);
	expect(new URL(requests[1].url).search).toBe('?name=team%2Fweb-build');
});

test('a file over the limit is refused before it is sent', async () => {
	const { requests, fetch } = answering(201, '{}');
	await expect(uploadFilesystem(input, 2, fetch)).rejects.toMatchObject({
		status: 413,
		message: 'The archive is larger than 2 bytes.'
	});
	expect(requests).toEqual([]);
});

test('a refusal shows its reason; a gateway answer says that the upload can still finish', async () => {
	const message = 'The archive was refused: the link bin/sh -> /bin/busybox leaves the folder.';
	const refusal = JSON.stringify({ error: { code: 'archive_refused', message } });
	const refused = uploadFilesystem(input, undefined, answering(400, refusal).fetch);
	await expect(refused).rejects.toMatchObject({ status: 400, message });
	const lost = uploadFilesystem(input, undefined, answering(504, '<html>').fetch);
	await expect(lost).rejects.toMatchObject({
		message: expect.stringContaining('The upload can still finish')
	});
	const bare = uploadFilesystem(input, undefined, answering(500, '').fetch);
	await expect(bare).rejects.toMatchObject({ message: NO_ANSWER });
});

test('a limit reads in whole GiB or MiB, else in bytes', () => {
	expect(limitWords(2 * GIB)).toBe('2 GiB');
	expect(limitWords(500 * 1024 ** 2)).toBe('500 MiB');
	expect(limitWords(4_097)).toBe('4,097 bytes');
});
