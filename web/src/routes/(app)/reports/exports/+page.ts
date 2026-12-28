// The state of Reports → Exports comes from the URL: the open export (none at first).
import { parseExport } from '$lib/exports/exports';
import type { PageLoad } from './$types';

export const load: PageLoad = ({ url }) => ({ open: parseExport(url.searchParams) });
