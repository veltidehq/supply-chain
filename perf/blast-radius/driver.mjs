// The in-cluster `perf:blast-radius` driver (Story 6.7): asks each question as the web app does (one POST, then a read
// each second), in sequence and then all at the same time; prints one `SAMPLE {json}` line each and one `RESULT {json}`.
import { readFileSync } from 'node:fs';

import { signIn } from './session.mjs';

const SUPPLY_CHAIN = process.env.SUPPLY_CHAIN_URL || 'http://supply-chain-control-plane:8080';
const QUERIES = '/api/v1/blast-radius-queries';
/** The poll of the web app (`web/src/lib/exposure/ask.ts`). */
const ASK_AGAIN_MS = 1000;
/** Above the 60 s gate, so that a slow question is measured and not only cut off. */
const GIVE_UP_MS = 180_000;

const count = (name) => {
	const value = Number(process.env[name]);
	if (!Number.isInteger(value) || value < 1) throw new Error(`${name} is not a positive integer`);
	return value;
};
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

let cookie = '';

async function call(method, path, giveUpAt, body) {
	const response = await fetch(`${SUPPLY_CHAIN}${path}`, {
		method,
		headers: { cookie, ...(body ? { 'content-type': 'application/json' } : {}) },
		body: body && JSON.stringify(body),
		signal: AbortSignal.timeout(Math.max(1, Math.round(giveUpAt - performance.now()))),
	});
	const text = await response.text();
	if (!response.ok) throw new Error(`${method} answered ${response.status}: ${text.slice(0, 200)}`);
	return JSON.parse(text);
}

/** One question, from its POST until the client has the completed answer; an error counts its time too. */
async function ask({ name, text }, together) {
	const started = performance.now();
	const giveUpAt = started + GIVE_UP_MS;
	const sample = { name, together, id: null };
	try {
		let answer = await call('POST', QUERIES, giveUpAt, { query: text });
		sample.id = answer.id;
		while (answer.status === 'running') {
			await sleep(ASK_AGAIN_MS);
			answer = await call('GET', `${QUERIES}/${answer.id}?limit=25`, giveUpAt);
		}
		if (answer.status !== 'completed') throw new Error(answer.failure ?? answer.status);
		sample.software = answer.counts.software;
		sample.findings = answer.counts.findings;
		sample.claims = answer.findings.items.filter((item) => item.vendor_claims.length > 0).length;
	} catch (error) {
		sample.error = error.message;
	}
	sample.ms = Math.round(performance.now() - started);
	console.log(`SAMPLE ${JSON.stringify(sample)}`);
}

/** Imports one vendor document about the image with the most findings; an earlier run on the same fleet left it. */
async function importStatements(statements) {
	const document = {
		'@context': 'https://openvex.dev/ns/v0.2.0',
		'@id': 'https://vex.example/perf',
		author: 'perf',
		timestamp: '2026-12-01T00:00:00Z',
		version: 1,
		statements: statements.map(({ id, purl }) => ({
			vulnerability: { name: id },
			products: [{ '@id': purl }],
			status: 'not_affected',
			justification: 'vulnerable_code_not_in_execute_path',
		})),
	};
	const known = await call('GET', '/api/v1/vex-documents?limit=100', performance.now() + 30_000);
	if (known.items.some(({ vendor }) => vendor === 'perf')) return;
	await call('POST', '/api/v1/vex-documents', performance.now() + 60_000, document);
}

async function main() {
	const { questions, statements } = JSON.parse(readFileSync(new URL('./questions.json', import.meta.url), 'utf8'));
	const rounds = count('BLAST_ROUNDS');
	const together = count('BLAST_TOGETHER');
	cookie = await signIn(SUPPLY_CHAIN, 30_000);
	await importStatements(statements);
	for (let round = 0; round < rounds; round += 1) {
		for (const question of questions) await ask(question, false);
	}
	for (let round = 0; round < together; round += 1) {
		await Promise.all(questions.map((question) => ask(question, true)));
	}
	const { blast_radius: latency, warnings } = await call('GET', '/api/v1/health', performance.now() + 30_000);
	console.log(`RESULT ${JSON.stringify({ rounds, together, health: { latency, warnings: warnings.map(({ code }) => code) } })}`);
}

main().catch((error) => {
	console.log(`FAIL ${error.message}`);
	process.exit(1);
});
