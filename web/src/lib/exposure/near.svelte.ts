// The first pages of the neighbours of the software or the place that an answer is about (FR18), for its map and its table, and why one of them could not be read.
import { createQuery } from '@tanstack/svelte-query';
import { errorMessage } from '$lib/envelope';
import { exposureMap } from '$lib/messages/exposure-map';
import type { Answer } from './ask';
import { neighboursQuery } from './neighbours';

/** `input` gives the complete answer; nothing while there is none. */
export function nearby(input: () => Answer | undefined) {
	const packages = createQuery(() => neighboursQuery(input(), 'packages'));
	const copies = createQuery(() => neighboursQuery(input(), 'copies'));
	const failure = $derived.by(() => {
		const [failed, words] = copies.isError
			? [copies, exposureMap.copiesFailed]
			: [packages, exposureMap.packagesFailed];
		if (!failed.isError) return undefined;
		return { message: words(errorMessage(failed.error)), retry: () => void failed.refetch() };
	});
	return {
		get packages() {
			return packages.data;
		},
		get copies() {
			return copies.data;
		},
		get reading() {
			return packages.isLoading || copies.isLoading;
		},
		/** The message, and the call that reads it again. */
		get failure() {
			return failure;
		}
	};
}
