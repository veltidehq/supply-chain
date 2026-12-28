// The stubbed server of the Exposure and palette search specs (Story 6.3): answers for a CVE with 60 pieces of software, a fingerprint and an ID without data, with their running state, pages and orders, and each call that was sent.
import type { Page, Route } from '@playwright/test';
import type { Answer } from '../src/lib/exposure/ask';
import {
	answerTo,
	at,
	CVE,
	DIGEST,
	finding,
	row,
	software
} from '../src/routes/(app)/exposure/exposure-fixtures';

export { CVE, DIGEST, software };
export const GHSA = 'GHSA-jfh8-c2jp-5v3q';
export const UNKNOWN = 'CVE-2026-0042';
/** A fingerprint with 30 findings. */
export const LARGE = `sha256:${'0a1b2c3d'.repeat(8)}`;
const QUERIES = /\/api\/v1\/blast-radius-queries(?:\/[^?/]+)?(?:\?.*)?$/;

/** 60 pieces of software: 3 deployed, and the most copies are at the end of the first order. */
const FLEET = Array.from({ length: 60 }, (_, n) =>
	row(n + 1, `app-${String(n + 1).padStart(2, '0')}`, {
		copies: n < 3 ? n + 1 : 0,
		findings: [at('i1', { kev: true, status: n === 1 ? 'accepted' : 'untriaged' })]
	})
);
const FINDINGS = [
	finding('i1'),
	finding('i2', { kev: false, vulnerability_id: 'CVE-2021-45046' }),
	finding('i3', { kev: false, group: 'low', vulnerability_id: 'CVE-2020-9488' })
];

type State = {
	/** Each question, then each read of an answer with its parameters. */
	calls: string[];
	/** How many reads still answer `running`. */
	running: number;
	/** The status of the next call, once: an answer that is gone (404), a cursor of another order (400), a server that fails (500). */
	refuse?: number;
	/** The vulnerability data knows the unknown ID now. */
	known: boolean;
};
export const server: State = { calls: [], running: 0, known: false };
export function reset() {
	Object.assign(server, { calls: [], running: 0, refuse: undefined, known: false });
}

const refusal = (route: Route, status: number, code: string, details?: Record<string, unknown>) =>
	route.fulfill({ status, json: { error: { code, message: `Refused: ${code}.`, details } } });

function base(q: string): Answer {
	if (q === DIGEST) {
		const here = [at('i1', { status: 'accepted' }), at('i2'), at('i3', { group: 'low' })];
		const one = row(1, 'payments-api', { copies: 4, findings: here });
		return answerTo(q, { kind: 'digest', rows: [one], findings: FINDINGS });
	}
	if (q === LARGE) {
		const findings = Array.from({ length: 30 }, (_, n) =>
			finding(`l${n + 1}`, { kev: false, vulnerability_id: `CVE-2020-${1_001 + n}` })
		);
		const here = findings.map(({ id }) => at(id));
		return answerTo(q, { kind: 'digest', rows: [row(1, 'large', { findings: here })], findings });
	}
	return answerTo(q, { rows: FLEET, findings: [FINDINGS[0]] });
}

/** A page of the software in the asked order; a cursor names its order, as the server's does. */
function answer(q: string, params: URLSearchParams): Answer | undefined {
	const whole = base(q);
	if (server.running > 0) {
		server.running -= 1;
		return {
			...whole,
			status: 'running',
			completed_at: undefined,
			progress: { done: 1_204 - server.running * 100, total: 3_176 },
			software: { items: whole.software.items.slice(0, 5 - server.running), page: { total: 60 } }
		};
	}
	if (q === LARGE) {
		const from = Number(params.get('findings_cursor') ?? 0);
		const { items } = whole.findings;
		const next_cursor = from + 25 < items.length ? `${from + 25}` : undefined;
		return {
			...whole,
			findings: { items: items.slice(from, from + 25), page: { total: items.length, next_cursor } }
		};
	}
	const [by, down] = [params.get('software_sort'), params.get('software_descending') === 'true'];
	const rows = [...whole.software.items];
	const copies = (one: (typeof rows)[number]) => one.places[0]?.copies ?? 0;
	if (by === 'copies') rows.sort((a, b) => (down ? -1 : 1) * (copies(a) - copies(b)));
	if (by === 'name' && down) rows.reverse();
	const [order, from] = params.get('software_cursor')?.split('/') ?? [`${by} ${down}`, '0'];
	if (order !== `${by} ${down}`) return undefined;
	const next = Number(from) + 25;
	return {
		...whole,
		software: {
			items: rows.slice(Number(from), next),
			page: {
				total: rows.length,
				...(next < rows.length ? { next_cursor: `${by} ${down}/${next}` } : {})
			}
		}
	};
}

/** Answers the Exposure calls of `page`; each question gets an ID of its own, as from the server. */
export async function serveExposure(page: Page) {
	let last = CVE;
	let asked = 0;
	await page.route(QUERIES, (route) => {
		const request = route.request();
		const url = new URL(request.url());
		const post = request.method() === 'POST';
		if (post) last = (request.postDataJSON() as { query: string }).query;
		if (post) asked += 1;
		server.calls.push(post ? `ask ${last}` : `read ${url.search}`);
		if (server.refuse) {
			const status = server.refuse;
			server.refuse = undefined;
			return refusal(route, status, status === 404 ? 'not_found' : 'internal');
		}
		if (last === UNKNOWN && !server.known) {
			const as_of = new Date(Date.now() - 41.5 * 60_000).toISOString();
			const freshness = [{ feed: 'vulnerability_db', as_of, stale: false }];
			const details = { id: last, db_version: 'v6.1.11', freshness };
			return refusal(route, 422, 'no_vulnerability_record', details);
		}
		if (last === 'log4j') return refusal(route, 422, 'invalid_identifier');
		const json = answer(last, url.searchParams);
		return json
			? route.fulfill({ json: { ...json, id: software(900 + asked) } })
			: refusal(route, 400, 'invalid_request');
	});
}

/** The findings search of ⌘K: `i1` and `i2` for a text in their names or IDs, with 37 in all; each search is in `searched`. */
export async function serveSearch(page: Page, searched: string[], delay = 0) {
	await page.route('**/api/v1/findings?*', async (route) => {
		const params = new URL(route.request().url()).searchParams;
		const q = params.get('q');
		if (q === null || params.get('limit') !== '5') return route.fallback();
		searched.push(`${route.request().url().split('?')[1]}`);
		if (delay) await new Promise((resolve) => setTimeout(resolve, delay));
		const names = `log4j-core 2.17.0 log4j-core@2.17.0 ${CVE} ${GHSA}`.toLowerCase();
		const items = names.includes(q.toLowerCase()) ? FINDINGS.slice(0, 2) : [];
		await route
			.fulfill({ json: { items, page: { total: items.length && 37, counts: {}, matching: {} } } })
			// A superseded search is stopped before its answer.
			.catch(() => {});
	});
	await page.route('**/api/v1/artifacts?*', (route) => {
		const digest = new URL(route.request().url()).searchParams.get('digest');
		if (digest === null) return route.fallback();
		const items = digest === DIGEST ? [row(1, 'payments-api', { copies: 4 }).software] : [];
		return route.fulfill({ json: { items, page: { total: items.length } } });
	});
}
