// The pages of one list of an answer (EXPERIENCE Exposure): the page that shows, its cursors, and what follows when it cannot be read.
import { createQuery, useQueryClient } from '@tanstack/svelte-query';
import { answerPageQuery, askAgain, isBadCursor, isGone, type Answer, type Order } from './ask';

type Pages = { of: string; cursor?: string; visited: (string | undefined)[] };
type Input = {
	q: string;
	answer?: Answer;
	/** The answer does not grow any more, so it has pages. */
	complete: boolean;
	list: 'software' | 'findings';
	/** Of the software only. */
	order?: Order;
};

export function listPages(input: () => Input) {
	const queryClient = useQueryClient();
	const { q, answer, complete, list, order } = $derived(input());
	const key = $derived(`${answer?.id} ${order?.by} ${order?.descending}`);
	let turned = $state.raw<Pages>({ of: '', visited: [] });
	const pages = $derived<Pages>(turned.of === key ? turned : { of: key, visited: [] });

	const page = createQuery(() =>
		answerPageQuery(complete ? answer?.id : undefined, { order, [list]: pages.cursor })
	);
	const onFirst = $derived(!pages.cursor && !order);
	const failed = $derived(
		!onFirst && page.isError && !isGone(page.error) && !isBadCursor(page.error)
	);
	// The rows of the first page never stand under the position or the order of one that failed.
	const paged = $derived(onFirst ? answer : (page.data ?? (failed ? undefined : answer)));
	$effect(() => {
		if (onFirst || !page.error) return;
		if (isGone(page.error)) void askAgain(queryClient, q);
		else if (isBadCursor(page.error) && pages.cursor) turned = { of: key, visited: [] };
	});

	return {
		/** The answer with the rows of the page that shows. */
		get paged() {
			return paged;
		},
		get pages() {
			return pages;
		},
		turn: (next: Partial<Pages>) => void (turned = { ...pages, ...next }),
		get busy() {
			return !onFirst && page.isFetching;
		},
		/** Why the page could not be read, and the call that reads it again. */
		get failure() {
			return failed
				? { error: page.error, retry: () => void page.refetch({ cancelRefetch: false }) }
				: undefined;
		}
	};
}

export type ListPages = ReturnType<typeof listPages>;
