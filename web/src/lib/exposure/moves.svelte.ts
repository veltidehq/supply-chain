// How the page of Exposure goes on (EXPERIENCE "First version of the moving map", UX-DR24): a selection replaces the history entry; a move asks a node as the next question and adds a step; Back and each step lead to the map before.
import { beforeNavigate, goto } from '$app/navigation';
import { resolve } from '$app/paths';
import { useQueryClient } from '@tanstack/svelte-query';
import { onDestroy } from 'svelte';
import { useRegistry } from '$lib/command/registry';
import { exposureMap } from '$lib/messages/exposure-map';
import { questionKey, type Answer } from './ask';
import { formIn, stepWords } from './centre';
import { MOST_STEPS, parseExposure, stateQuery, type ExposureState } from './question';

export type Step = { name: string; version?: string; href: string };

export const link = (to: ExposureState): string => `${resolve('/exposure')}${stateQuery(to)}`;

/** The links to the steps before `url`, oldest first; each has the node selected that the reader left it by. */
export function stepsOf(url: ExposureState, answered: (q: string) => Answer | undefined): Step[] {
	const { from = [], q, view } = url;
	return from.map((step, at) => {
		const next = from[at + 1] ?? q;
		const node = formIn(next) ? next : undefined;
		return {
			...stepWords(step, answered(step)),
			href: link({ q: step, view, node, from: from.slice(0, at) })
		};
	});
}

/** Whether going from `here` to `to` stays on one trail, so that the new map takes the focus. */
export const isOnTrail = (here: ExposureState, to: ExposureState): boolean =>
	here.q !== to.q && (to.from?.at(-1) === here.q || (here.from ?? []).includes(to.q));

/** A new map takes the focus from what a move leaves behind, and never from a dialog or a control that the reader went to meanwhile. */
export function canTakeFocus(): boolean {
	const here = document.activeElement;
	return (
		here === null ||
		here === document.body ||
		here.closest('[data-exposure-map], [data-map-trail], [data-inspector]') !== null
	);
}

export function moves(input: () => { url: ExposureState }) {
	const queryClient = useQueryClient();
	const registry = useRegistry();
	const url = $derived(input().url);
	/** The question whose map takes the focus, once it is drawn. */
	let arriving = $state<string>();
	/** Where a navigation goes that has not arrived: the next change keeps what it chose. */
	let ahead: ExposureState | undefined;

	// NOTE: `goto` and `link` navigations differ from the browser's Back only here; a first load has no hook yet.
	beforeNavigate(({ to, type }) => {
		if (to?.url.pathname !== resolve('/exposure')) return;
		const next = parseExposure(to.url.searchParams);
		if (next.q === url.q) return;
		arriving = type === 'popstate' || isOnTrail(url, next) ? next.q : undefined;
	});

	/** Changes what the URL has of this question. */
	async function go(change: Partial<ExposureState>) {
		const next = { ...(ahead ?? url), ...change };
		ahead = next;
		// eslint-disable-next-line svelte/no-navigation-without-resolve -- `link` resolves the path
		await goto(link(next), { noScroll: true, keepFocus: true, replaceState: true });
		if (ahead === next) ahead = undefined;
	}

	/** Asks the node with the form `q`: the step that it leaves keeps its selection in the history. */
	async function move(q: string) {
		const { view, from = [] } = url;
		ahead = undefined;
		const next = { q, view, from: [...from, url.q].slice(-MOST_STEPS) };
		// eslint-disable-next-line svelte/no-navigation-without-resolve -- `link` resolves the path
		await goto(link(next), { noScroll: true, keepFocus: true });
	}

	const steps = $derived(stepsOf(url, (q) => queryClient.getQueryData<Answer>(questionKey(q))));
	const back = $derived(steps.at(-1)?.href);
	$effect(() => {
		const href = back;
		if (href === undefined) return;
		return registry?.register([
			{
				id: 'map.back',
				label: exposureMap.backAction,
				group: 'actions',
				// eslint-disable-next-line svelte/no-navigation-without-resolve -- `link` resolved the path
				run: () => void goto(href, { noScroll: true, keepFocus: true })
			}
		]);
	});
	onDestroy(() => (ahead = undefined));

	return {
		go,
		move,
		get steps() {
			return steps;
		},
		/** The map or the answer of this question takes the focus now. */
		get arrived() {
			return arriving !== undefined && arriving === url.q;
		},
		landed: () => void (arriving = undefined),
		/** Another answer to this question replaces a map that has the focus. */
		again: () => void (arriving = url.q)
	};
}
