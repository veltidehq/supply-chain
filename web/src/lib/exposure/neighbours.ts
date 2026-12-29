// The neighbours that no answer holds (FR18): the packages of a piece of software without a finding, and the running copies by name. They belong to one answer, so a new answer reads them again.
import createClient from 'openapi-fetch';
import type { components, paths } from '$lib/api/schema';
import { apiError } from '$lib/envelope';
import { abortable } from '$lib/issues/issues';
import { copiesOf, reported } from './answer';
import type { Answer } from './ask';
import { softwareForm } from './centre';
import { TIER_LIMIT } from './map';

type Schemas = components['schemas'];
export type Neighbours = Schemas['GraphNeighbours'];
export type NeighbourTier = Schemas['GraphTier'];
export type RunningCopy = Schemas['GraphCopy'];
type Fetch = typeof globalThis.fetch;

const PATH = '/api/v1/graph/neighbours';

async function readNeighbours(
	fetch: Fetch,
	node: string,
	tier: NeighbourTier,
	cursor?: string
): Promise<Neighbours> {
	const client = createClient<paths>({ fetch: (request) => fetch(request) });
	const { data, error, response } = await client.GET(PATH, {
		params: { query: { node, tier, limit: TIER_LIMIT, ...(cursor ? { cursor } : {}) } }
	});
	if (!data) throw apiError('GET', PATH, error, response);
	return data;
}

/** The node of `answer` whose neighbours a map draws; none for the map of a package or a vulnerability. */
export function neighboursOf(answer: Answer | undefined): string | undefined {
	const [centre] = answer?.software.items ?? [];
	if (!answer || !centre) return undefined;
	if (answer.query.kind === 'digest') return softwareForm(centre.software.name, centre.digest);
	return answer.query.kind === 'place' ? answer.query.text : undefined;
}

/** Whether the map of `answer` draws this tier: the names of more copies than a tier has are in the map of their place. */
export function draws(answer: Answer | undefined, tier: NeighbourTier): boolean {
	const node = neighboursOf(answer);
	if (!answer || node === undefined) return false;
	const [centre] = answer.software.items;
	if (answer.query.kind === 'place') return tier === 'copies';
	if (tier === 'packages') return (centre.software.package_count ?? 0) > 0;
	const copies = reported(answer) ? copiesOf(centre) : 0;
	return copies > 0 && copies <= TIER_LIMIT;
}

export const neighboursQuery = (
	answer: Answer | undefined,
	tier: NeighbourTier,
	cursor?: string
) => {
	const node = neighboursOf(answer);
	return {
		queryKey: ['exposure', 'neighbours', answer?.id, node, tier, cursor ?? null] as const,
		queryFn: ({ signal }: { signal: AbortSignal }) =>
			readNeighbours(abortable(signal), node ?? '', tier, cursor),
		enabled: draws(answer, tier),
		// One answer never changes.
		staleTime: Infinity,
		refetchOnWindowFocus: false
	};
};
