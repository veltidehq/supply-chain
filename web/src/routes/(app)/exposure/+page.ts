// The question, the reading and the selection of Exposure come from the URL (EXPERIENCE Exposure), so an answer can be shared and reloaded.
import { parseExposure } from '$lib/exposure/question';
import type { PageLoad } from './$types';

export const load: PageLoad = ({ url }) => parseExposure(url.searchParams);
