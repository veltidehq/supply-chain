// Settings → Policy: the fleet's source of licences (Story 7.2) and its save, which sends the version that it replaces.
import createClient from 'openapi-fetch';
import type { components, paths } from '$lib/api/schema';
import { ApiError, NO_ANSWER, apiError } from '$lib/envelope';

export type LicenceSource = components['schemas']['LicenseSource'];
export type LicenceSetting = components['schemas']['LicenseSourceSetting'];
export type LicenceSourceInput = components['schemas']['LicenseSourceInput'];

const SOURCE = '/api/v1/license-source';

export const licenceSourceKey = ['license-source'] as const;

export async function loadLicenceSource(fetch: typeof globalThis.fetch): Promise<LicenceSetting> {
	const api = createClient<paths>({ fetch: (request) => fetch(request) });
	const { data, error, response } = await api.GET(SOURCE);
	if (!data) throw apiError('GET', SOURCE, error, response);
	return data;
}

/** Saves the source; a refusal (another admin's change) throws the API reason. */
export async function saveLicenceSource(
	body: LicenceSourceInput,
	fetch: typeof globalThis.fetch
): Promise<LicenceSetting> {
	let response: Response;
	try {
		response = await fetch(SOURCE, {
			method: 'PUT',
			headers: { 'content-type': 'application/json' },
			body: JSON.stringify(body)
		});
	} catch {
		throw new ApiError(0, NO_ANSWER, `PUT ${SOURCE}`);
	}
	const answer: unknown = await response.json().catch(() => undefined);
	if (!response.ok) throw apiError('PUT', SOURCE, answer, response);
	return answer as LicenceSetting;
}
