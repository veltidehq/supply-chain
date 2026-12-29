// The controls of Exposure that surfaces.test.ts lists for each role: the readings, the list, the map and the table of the shared answer.
import { exposure } from '$lib/messages/exposure';

export const READINGS = ['button:Graph', 'button:Table'];
export const EXPOSURE_ROWS = [
	'a:payments-api 3.4.1 prod-eu-west · 4 copies Critical',
	'a:billing 3.4.1 Last deployed 12 days ago Critical',
	'a:See them in Software'
];
/** Tier by tier: the vulnerability, the package, the software and the place; then the zoom. */
export const MAP = [
	'button:CVE-2021-44228',
	'button:log4j-core 2.17.0',
	'button:payments-api 3.4.1',
	'button:billing 3.4.1',
	'button:prod-eu-west/payments'
];
/** The map of a fingerprint: what is in it, the centre, the place and its copies. */
export const INSIDE = [
	MAP[0],
	'button:log4j-core 2.17.0',
	'button:payments-api 3.4.1',
	'button:prod-eu-west/payments',
	...[1, 2, 3, 4].map((n) => `button:…${n}`)
];
export const ZOOM = ['button:', 'button:', 'button:Fit'];
export const FINGERPRINT_ROW =
	'a:log4j-core 2.17.0 Critical · Actively exploited · CVE-2021-44228 Not reviewed yet';
/** The Table: its headers, then the software, the finding and the package. */
export const TABLE = [
	...Object.values(exposure.columns).map((header) => `button:${header}`),
	'a:payments-api',
	'a:billing',
	'a:CVE-2021-44228',
	'a:log4j-core 2.17.0'
];
