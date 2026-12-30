// The stubbed server of the Exposure, map and palette search specs (Stories 6.3, 6.4, 6.6): answers for a CVE with 60 pieces of software, a package with 14 or 60, one with 40 findings, a fingerprint, the forms of a node and an ID without data, with their running state, pages, orders and neighbours, and each call that was sent.
import type { Page, Route } from '@playwright/test';
import type { SoftwareRow } from '../src/lib/exposure/answer';
import type { Answer } from '../src/lib/exposure/ask';
import { formIn, namesFinding, namesPackage, namesSoftware } from '../src/lib/exposure/centre';
import { ids } from '../src/lib/exposure/map';
import {
	answerTo,
	at,
	CVE,
	DIGEST,
	finding,
	neighboursIn,
	row,
	software
} from '../src/routes/(app)/exposure/exposure-fixtures';

export { CVE, DIGEST, software };
export const GHSA = 'GHSA-jfh8-c2jp-5v3q';
export const UNKNOWN = 'CVE-2026-0042';
/** A fingerprint with 30 findings. */
export const LARGE = `sha256:${'0a1b2c3d'.repeat(8)}`;
/** The approved mock: 14 pieces of software, 9 of them deployed, with two packages. */
export const MOCK = 'log4j-core@2.17.x';
/** 40 of 60 pieces of software are deployed. */
export const MANY = 'log4j-core@2.x';
const NEIGHBOURS = /\/api\/v1\/graph\/neighbours\?/;
const QUERIES = /\/api\/v1\/blast-radius-queries(?:\/[^?/]+)?(?:\?.*)?$/;

/** 60 pieces of software: 3 deployed, and the most copies are at the end of the first order. */
const FLEET = Array.from({ length: 60 }, (_, n) =>
	row(n + 1, `app-${String(n + 1).padStart(2, '0')}`, {
		copies: n < 3 ? n + 1 : 0,
		findings: [at('i1', { kev: true, status: n === 1 ? 'accepted' : 'untriaged' })]
	})
);
const NAMES =
	'payments-api checkout-web auth-service orders-api search-web mailer ledger-sync edge-proxy catalog billing-worker legacy-ftp report-runner old-gateway batch-import';
const SHIM = { name: 'logging-shim', version: '1.4.2', type: 'java-archive' };
const MOCKED = NAMES.split(' ').map((name, n) => {
	const one = row(n + 1, name, { copies: n < 9 ? 4 - (n % 3) : 0 });
	if (n === 2 || n === 10) one.packages = [{ package: SHIM, findings: [at('i4')] }];
	return one;
});
const RUNNING = Array.from({ length: 60 }, (_, n) =>
	row(n + 1, `run-${String(n + 1).padStart(2, '0')}`, { copies: n < 40 ? 1 : 0 })
);
/** A package with 40 findings in two versions; 40 of its 60 pieces of software are deployed, and no page shows one with the second version. */
export const DEEP = 'openssl@3.x';
const OPENSSL = ['3.0.7', '3.0.8'].map((version) => ({ name: 'openssl', version, type: 'deb' }));
const DEEP_FINDINGS = Array.from({ length: 40 }, (_, n) =>
	finding(`d${n + 1}`, {
		kev: false,
		vulnerability_id: `CVE-2022-${1_001 + n}`,
		package: OPENSSL[n % 2]
	})
);
/** More copies in one place than a map draws at first. */
const WIDE = row(80, 'wide', { copies: 30 });
/** A package in software that runs in 30 places, and in 6. */
export const SPREAD = 'spread@1.0.0';
const SPREADING = [30, 6].map((count, n) => {
	const one = row(81 + n, `spread-${count}`, { copies: 2 });
	one.places = Array.from({ length: count }, (_, at) => ({
		...one.places[0],
		workload_name: `web-${at + 1}`
	}));
	return one;
});
const FINDINGS = [
	finding('i1'),
	finding('i2', { kev: false, vulnerability_id: 'CVE-2021-45046' }),
	finding('i3', { kev: false, severity: 'low', vulnerability_id: 'CVE-2020-9488' })
];

type State = {
	/** Each question, then each read of an answer with its parameters. */
	calls: string[];
	/** How many reads still answer `running`. */
	running: number;
	/** The status of the next call, once: an answer that is gone (404), a cursor of another order (400), a server that fails (500). */
	refuse?: number;
	/** A read of an answer waits for this. */
	hold?: Promise<void>;
	/** The vulnerability data knows the unknown ID now. */
	known: boolean;
	/** Each read of the neighbours, and whether the copies cannot be read. */
	near: string[];
	noCopies: boolean;
};
export const server: State = { calls: [], running: 0, known: false, near: [], noCopies: false };
export function reset() {
	Object.assign(server, {
		calls: [],
		running: 0,
		refuse: undefined,
		hold: undefined,
		known: false,
		near: [],
		noCopies: false
	});
}

const refusal = (route: Route, status: number, code: string, details?: Record<string, unknown>) =>
	route.fulfill({ status, json: { error: { code, message: `Refused: ${code}.`, details } } });

/** The answer about the node with the form `q`; none for a typed question. */
function centreOf(q: string): Answer | undefined {
	const form = formIn(q);
	const everything = [...MOCKED, ...FLEET, ...RUNNING, WIDE];
	if (form?.kind === 'software') {
		const one = everything.find((each) => namesSoftware(q, each));
		if (!one) return answerTo(q, { kind: 'digest', rows: [], findings: [] });
		const inside = base(DIGEST);
		const [{ packages }] = inside.software.items;
		const centre = { ...one, packages, software: { ...one.software, package_count: 214 } };
		return {
			...inside,
			query: { ...inside.query, text: q },
			software: { items: [centre], page: { total: 1 } }
		};
	}
	if (form?.kind === 'package') {
		const has = (each: SoftwareRow) => each.packages.some((one) => namesPackage(q, one.package));
		const rows = MOCKED.filter(has);
		const [entry] = rows[0]?.packages ?? [];
		const found = answerTo(q, {
			kind: 'package',
			rows,
			findings: [finding(entry?.findings[0].id ?? 'f1', { package: entry?.package })]
		});
		if (entry) found.packages[0].package = entry.package;
		return found;
	}
	if (form?.kind === 'vulnerability')
		return answerTo(q, { rows: MOCKED, findings: [finding('f1')] });
	if (form?.kind === 'place') {
		const rows = everything.filter((each) => each.places.some((place) => ids.place(place) === q));
		const copies = rows[0]?.places[0].copies ?? 0;
		return answerTo(q, {
			kind: 'place',
			rows,
			counts: { copies },
			...(rows.length ? {} : { findings: [] })
		});
	}
	return undefined;
}

/** Only the rows of one node. */
function selected(whole: Answer, node: string): Answer {
	const id = node.replace(/^software:/, '');
	const rows = whole.software.items.filter(
		(each) =>
			each.software.id === id ||
			namesSoftware(node, each) ||
			each.places.some((place) => ids.place(place) === node)
	);
	const items = whole.findings.items.filter(
		({ issue }) => `finding:${issue.id}` === node || namesFinding(node, issue)
	);
	return {
		...whole,
		software: { items: rows.slice(0, 25), page: { total: rows.length } },
		findings: { items: items.slice(0, 25), page: { total: items.length } }
	};
}

function base(q: string): Answer {
	const centre = centreOf(q);
	if (centre) return centre;
	if (q === DIGEST) {
		const here = [at('i1', { status: 'accepted' }), at('i2'), at('i3', { severity: 'low' })];
		const one = row(1, 'payments-api', { copies: 4, findings: here });
		one.software.package_count = 214;
		return answerTo(q, { kind: 'digest', rows: [one], findings: FINDINGS });
	}
	if (q === LARGE) {
		const findings = Array.from({ length: 30 }, (_, n) =>
			finding(`l${n + 1}`, { kev: false, vulnerability_id: `CVE-2020-${1_001 + n}` })
		);
		const here = findings.map(({ id }) => at(id));
		return answerTo(q, { kind: 'digest', rows: [row(1, 'large', { findings: here })], findings });
	}
	if (q === MOCK) {
		const answer = answerTo(q, {
			kind: 'package',
			rows: MOCKED,
			findings: [finding('f1'), finding('i4', { package: SHIM })],
			counts: { packages: 2 }
		});
		answer.packages[0].software = 12;
		answer.packages.push({ package: SHIM, software: 2, findings: 1 });
		return answer;
	}
	if (q === DEEP) {
		const rows = RUNNING.map((one) => ({
			...one,
			packages: [{ package: OPENSSL[0], findings: [at('d1')] }]
		}));
		return answerTo(q, {
			kind: 'package',
			rows,
			findings: DEEP_FINDINGS,
			counts: { packages: 2 },
			answer: { packages: OPENSSL.map((one) => ({ package: one, software: 60, findings: 20 })) }
		});
	}
	if (q === SPREAD)
		return answerTo(q, { kind: 'package', rows: SPREADING, findings: [finding('f1')] });
	if (q === MANY) return answerTo(q, { kind: 'package', rows: RUNNING, findings: [finding('f1')] });
	return answerTo(q, { rows: FLEET, findings: [FINDINGS[0]] });
}

/** A page of the software in the asked order, and one of the findings; a cursor names its order, as the server's does. */
function answer(q: string, params: URLSearchParams): Answer | undefined {
	const whole = base(q);
	const node = params.get('select');
	if (node) return selected(whole, node);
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
	const first = Number(params.get('findings_cursor') ?? 0);
	const { items: issues } = whole.findings;
	const findings = {
		items: issues.slice(first, first + 25),
		page: {
			total: issues.length,
			...(first + 25 < issues.length ? { next_cursor: `${first + 25}` } : {})
		}
	};
	const [by, down] = [params.get('software_sort'), params.get('software_descending') === 'true'];
	const rows = [...whole.software.items];
	const copies = (one: (typeof rows)[number]) => one.places[0]?.copies ?? 0;
	if (by === 'copies') rows.sort((a, b) => (down ? -1 : 1) * (copies(a) - copies(b)));
	if (by === 'deployed') rows.sort((a, b) => Math.sign(copies(a)) - Math.sign(copies(b)));
	if (by === 'name' && down) rows.reverse();
	const [order, from] = params.get('software_cursor')?.split('/') ?? [`${by} ${down}`, '0'];
	if (order !== `${by} ${down}`) return undefined;
	const next = Number(from) + 25;
	return {
		...whole,
		findings,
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
	let asked = 0;
	const questions = new Map<string, string>();
	await page.route(NEIGHBOURS, async (route) => {
		const { searchParams } = new URL(route.request().url());
		const [node, tier] = [searchParams.get('node') ?? '', searchParams.get('tier')];
		const from = Number(searchParams.get('cursor') ?? 0);
		server.near.push(`${tier} ${from} ${node}`);
		if (tier === 'copies' && server.noCopies) return refusal(route, 500, 'internal');
		// The typed fingerprint asks by the name that its answer has.
		const whole = base(formIn(node) ? node : DIGEST);
		return route.fulfill({
			json: neighboursIn(whole, tier === 'copies' ? 'copies' : 'packages', from)
		});
	});
	await page.route(QUERIES, async (route) => {
		const request = route.request();
		const url = new URL(request.url());
		const post = request.method() === 'POST';
		if (post) asked += 1;
		const id = post ? software(900 + asked) : (url.pathname.split('/').at(-1) ?? '');
		if (post) questions.set(id, (request.postDataJSON() as { query: string }).query);
		const last = questions.get(id) ?? CVE;
		server.calls.push(post ? `ask ${last}` : `read ${url.search}`);
		if (!post) await server.hold;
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
		if (last === 'log4j' || last === 'place:prod') return refusal(route, 422, 'invalid_identifier');
		const json = answer(last, url.searchParams);
		return json ? route.fulfill({ json: { ...json, id } }) : refusal(route, 400, 'invalid_request');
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
