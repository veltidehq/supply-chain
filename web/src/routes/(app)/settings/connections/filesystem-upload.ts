// Settings → Connections: the upload of a filesystem archive (Story 7.2) and its limit.
import createClient from 'openapi-fetch';
import type { QueryClient } from '@tanstack/svelte-query';
import type { components, paths } from '$lib/api/schema';
import { ApiError, NO_ANSWER, apiError } from '$lib/envelope';
import { uploads as words } from '$lib/messages/connections';
import { postureKey } from '$lib/posture/posture';

export type FilesystemUpload = components['schemas']['FilesystemUpload'];
export type UploadInput = { file: File; name: string; version: string };

const UPLOADS = '/api/v1/filesystems';
const INSTANCE = '/api/v1/instance';
/** A proxy's answer when the control plane did not answer in time or at all. */
const GATEWAY = [502, 503, 504];

export const uploadLimitKey = ['instance', 'filesystem-upload-limit'] as const;

export async function loadUploadLimit(fetch: typeof globalThis.fetch): Promise<number> {
	const api = createClient<paths>({ fetch: (request) => fetch(request) });
	const { data, error, response } = await api.GET(INSTANCE);
	if (!data) throw apiError('GET', INSTANCE, error, response);
	return data.filesystem_upload_limit_bytes;
}

/** "2 GiB", "500 MiB", else the bytes: as the control plane's refusal names a whole GiB. */
export function limitWords(bytes: number): string {
	for (const [unit, size] of [
		['GiB', 1024 ** 3],
		['MiB', 1024 ** 2]
	] as const) {
		if (bytes >= size && bytes % size === 0) return `${bytes / size} ${unit}`;
	}
	return `${bytes.toLocaleString('en-GB')} bytes`;
}

/** Uploads the file as the request body itself, never read into memory; a refusal throws the API reason. */
export async function uploadFilesystem(
	{ file, name, version }: UploadInput,
	limit: number | undefined,
	fetch: typeof globalThis.fetch
): Promise<FilesystemUpload> {
	const request = `POST ${UPLOADS}`;
	// A browser loses the 413 of a large upload (DW-175), so the size is checked first.
	if (limit !== undefined && file.size > limit) {
		throw new ApiError(413, words.tooLarge(limitWords(limit)), request);
	}
	const query = new URLSearchParams({
		name: name.trim(),
		...(version.trim() ? { version: version.trim() } : {})
	});
	let response: Response;
	try {
		response = await fetch(`${UPLOADS}?${query}`, {
			method: 'POST',
			headers: { 'content-type': 'application/octet-stream' },
			body: file
		});
	} catch {
		throw new ApiError(0, words.lostAnswer, request);
	}
	const body: unknown = await response.json().catch(() => undefined);
	if (response.ok && body) return body as FilesystemUpload;
	const refused = apiError('POST', UPLOADS, body, response);
	// Only a gateway answer can hide an upload that goes on.
	throw refused.message === NO_ANSWER && GATEWAY.includes(response.status)
		? new ApiError(response.status, words.lostAnswer, request)
		: refused;
}

/** After an upload, Home and Software show the new software, and the one that it replaced is gone. */
export const refreshSoftware = (client: QueryClient) =>
	Promise.all(
		[postureKey, ['artifacts'], ['artifact']].map((queryKey) =>
			client.invalidateQueries({ queryKey })
		)
	);
