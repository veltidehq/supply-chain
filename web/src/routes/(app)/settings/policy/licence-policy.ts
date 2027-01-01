// Settings → Policy: the fleet's licence policy (Story 7.3), its save with the version that it replaces, its versions and what each changed in words.
import createClient from 'openapi-fetch';
import type { components, paths } from '$lib/api/schema';
import { ApiError, NO_ANSWER, apiError } from '$lib/envelope';
import { licencePolicy as words } from '$lib/messages/policy';

type Schemas = components['schemas'];
export type LicencePolicy = Schemas['LicensePolicy'];
export type LicencePolicyInput = Schemas['LicensePolicyInput'];
export type LicencePolicyVersion = Schemas['LicensePolicyVersion'];
export type LicencePolicyVersions = Schemas['LicensePolicyVersionList'];
export type Treatment = Schemas['LicenseTreatment'];

const POLICY = '/api/v1/license-policy';
const VERSIONS = '/api/v1/license-policy/versions';
const PAGE_SIZE = 10;

export const TREATMENTS: readonly Treatment[] = ['violation', 'warning', 'ignore'];

export const licencePolicyKey = ['license-policy', 'current'] as const;
export const licenceVersionsKey = ['license-policy', 'versions'] as const;

const client = (fetch: typeof globalThis.fetch) =>
	createClient<paths>({ fetch: (request) => fetch(request) });

export async function loadLicencePolicy(fetch: typeof globalThis.fetch): Promise<LicencePolicy> {
	const { data, error, response } = await client(fetch).GET(POLICY);
	if (!data) throw apiError('GET', POLICY, error, response);
	return data;
}

export async function loadLicenceVersions(
	fetch: typeof globalThis.fetch,
	cursor?: string
): Promise<LicencePolicyVersions> {
	const { data, error, response } = await client(fetch).GET(VERSIONS, {
		params: { query: { limit: PAGE_SIZE, cursor } }
	});
	if (!data) throw apiError('GET', VERSIONS, error, response);
	return data;
}

/** Saves the policy; a refusal (an invalid entry, another admin's change) throws the API reason. */
export async function saveLicencePolicy(
	body: LicencePolicyInput,
	fetch: typeof globalThis.fetch
): Promise<LicencePolicy> {
	let response: Response;
	try {
		response = await fetch(POLICY, {
			method: 'PUT',
			headers: { 'content-type': 'application/json' },
			body: JSON.stringify(body)
		});
	} catch {
		throw new ApiError(0, NO_ANSWER, `PUT ${POLICY}`);
	}
	const answer: unknown = await response.json().catch(() => undefined);
	if (!response.ok) throw apiError('PUT', POLICY, answer, response);
	return answer as LicencePolicy;
}

/** The form as a person edits it: each list as its text, and the version that it started from. */
export type Draft = Omit<LicencePolicyInput, 'allow' | 'deny'> & { allow: string; deny: string };

export const draftOf = ({ version, allow, deny, unlisted, unknown }: LicencePolicy): Draft => ({
	version,
	allow: allow.join('\n'),
	deny: deny.join('\n'),
	unlisted,
	unknown
});

const entries = (text: string): string[] =>
	text
		.split('\n')
		.map((line) => line.trim())
		.filter(Boolean);

export const inputOf = (draft: Draft): LicencePolicyInput => ({
	...draft,
	allow: entries(draft.allow),
	deny: entries(draft.deny)
});

/** What a version changed in the one before it, one sentence for each list and treatment. */
export function changeLines({ changes, unlisted, unknown }: LicencePolicyVersion): string[] {
	const listed: [string[], (entries: string[]) => string][] = [
		[changes.allow_added, words.allowAdded],
		[changes.allow_removed, words.allowRemoved],
		[changes.deny_added, words.denyAdded],
		[changes.deny_removed, words.denyRemoved]
	];
	const { unlisted_before, unknown_before } = changes;
	return [
		...listed.filter(([list]) => list.length > 0).map(([list, say]) => say(list)),
		...(unlisted_before ? [words.unlistedChanged(unlisted_before, unlisted)] : []),
		...(unknown_before ? [words.unknownChanged(unknown_before, unknown)] : [])
	];
}
