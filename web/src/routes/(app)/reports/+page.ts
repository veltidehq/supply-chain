// Reports opens Exports, the first group that exists (Story 6.5); audit reports arrive in Story 9.5.
import { redirect } from '@sveltejs/kit';
import { exportHref } from '$lib/exports/exports';
import type { PageLoad } from './$types';

export const load: PageLoad = () => redirect(307, exportHref());
