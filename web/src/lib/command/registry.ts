// The one palette action registry (ARCH25): the (app) layout provides it; components add their actions and remove them on destroy.
import { getContext, setContext } from 'svelte';
import { SvelteMap } from 'svelte/reactivity';
import type { components } from '$lib/api/schema';
import type { SeverityGroup } from '$lib/messages/issues';
import { palette, personal } from '$lib/messages/catalogue';
import { MAIN_NAV, SECONDARY_NAV, goActionId } from '$lib/design/nav';

export type Role = components['schemas']['Role'];

export type Group = 'issues' | 'software' | 'exposure' | 'actions';

/** The palette's groups in their tie order (EXPERIENCE ⌘K palette). */
export const GROUPS: readonly Group[] = ['issues', 'software', 'exposure', 'actions'];

export type Action = {
	id: string;
	label: string;
	group: Group;
	keywords?: string[];
	/** The lowest role that may run it (its operation's `x-supply-chain-role`); every role when absent. */
	role?: Role;
	run: () => void;
};

/** What the server found for the palette (UX-DR6): an action with its place in the ranking and its right column. */
export type Found = Action & {
	/** Its score: `BEST` for the answer to a complete question, else `FOUND`. */
	score: number;
	/** A finding's severity and key ID, or where a piece of software runs. */
	aside?: { severity?: SeverityGroup; id?: string; exploited?: boolean; words?: string };
};

const RANK: Record<Role, number> = { auditor: 0, analyst: 1, admin: 2 };

/** True when `role` may use something that needs `needed` (DW-62); no role is let through nothing gated. */
export const permits = (role: Role | undefined, needed: Role | undefined): boolean =>
	needed === undefined || (role !== undefined && RANK[role] >= RANK[needed]);

export type Registry = {
	/** The registered actions in registration order. */
	actions: () => Action[];
	get: (id: string) => Action | undefined;
	/** Adds the actions; the returned function removes them again. */
	register: (actions: Action[]) => () => void;
};

/** A registry whose readers re-run when an action is added or removed. */
export function createRegistry(): Registry {
	const byId = new SvelteMap<string, Action>();
	return {
		actions: () => [...byId.values()],
		get: (id) => byId.get(id),
		register(actions) {
			for (const action of actions) byId.set(action.id, action);
			return () => {
				// A later registration of the same id stays.
				for (const action of actions) if (byId.get(action.id) === action) byId.delete(action.id);
			};
		}
	};
}

const KEY = Symbol('registry');

/** Provides the registry to every component below the caller. */
export const setRegistry = (registry: Registry): Registry => setContext(KEY, registry);

/** The registry, read during component setup; undefined outside the (app) layout (server-rendered tests). */
export const useRegistry = (): Registry | undefined => getContext<Registry | undefined>(KEY);

/** Adds actions to the palette; call during component setup and call the result on destroy. Outside the (app) layout (server-rendered tests) it does nothing. */
export function registerActions(actions: Action[]): () => void {
	return useRegistry()?.register(actions) ?? (() => {});
}

const OPENER = Symbol('palette opener');

/** Lets every component below the caller open the palette on its search. */
export const setPaletteOpener = (open: () => void): (() => void) => setContext(OPENER, open);

/** Opens the palette on its search; read during component setup, undefined outside the (app) layout. */
export const usePaletteOpener = (): (() => void) | undefined =>
	getContext<(() => void) | undefined>(OPENER);

export type PalettePage = 'search' | 'theme' | 'shortcuts';

/** The base actions: "Go to" each nav item, "Switch theme…" and "Keyboard shortcuts". */
export function baseActions(
	go: (href: string) => void,
	show: (page: PalettePage) => void
): Action[] {
	const surfaces: Action[] = [...MAIN_NAV, ...SECONDARY_NAV].map((item) => ({
		id: goActionId(item.href),
		label: palette.goTo(item.label),
		group: 'actions',
		run: () => go(item.href)
	}));
	return [
		...surfaces,
		{
			id: 'palette.theme',
			label: palette.switchTheme,
			group: 'actions',
			keywords: [personal.light, personal.dark],
			run: () => show('theme')
		},
		{
			id: 'palette.shortcuts',
			label: palette.shortcuts,
			group: 'actions',
			run: () => show('shortcuts')
		}
	];
}
