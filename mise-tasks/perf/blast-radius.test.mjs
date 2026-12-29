// Story 6.7: the `perf/blast-radius/measure.mjs` gates, stages and row, and `perf:blast-radius`'s rows, exits and cleanup
// through `okteto`/`kubectl` shims (SA_FAIL fails a call, SA_INTERRUPT / SA_TERMINATE signal the task).
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import * as measure from '../../perf/blast-radius/measure.mjs';

const TASK = fileURLToPath(new URL('./blast-radius', import.meta.url));
const REPO_ROOT = fileURLToPath(new URL('../..', import.meta.url));
const RECORD = readFileSync(join(REPO_ROOT, 'perf/blast-radius/record.md'), 'utf8');
const HEADER = `${RECORD.split('\n').filter((line) => /^\| (Date|---)/.test(line)).join('\n')}\n`;

const FLEET = { images: 3030, running: 3000, clusters: 10, containers: 30_500 };
const DIGEST = `sha256:${'ab'.repeat(32)}`;
const TEXTS = ['openssl@3.0.1', 'CVE-2020-0001', 'zlib@1.x', 'CVE-2021-44228', 'CVE-2024-0002', DIGEST];
const CHOSEN = {
	fleet: FLEET,
	statements: [{ id: 'CVE-2024-0002', purl: 'pkg:deb/debian/lib@1' }],
	questions: measure.QUESTIONS.map((name, i) => ({ name, text: TEXTS[i], software: [2100, 11, 2500, 0, 2900, 1][i], findings: i })),
};
const HEALTH = { latency: { questions: 180, failed: 0, p50_ms: 1200, p95_ms: 4000, longest_ms: 9000 }, warnings: [] };

/** The samples of a run; `change(sample, n)` edits the n-th sample of its question and mode. */
function samples({ rounds = 25, together = 5, change = () => {} } = {}) {
	const all = [];
	for (const [mode, count] of [[false, rounds], [true, together]]) {
		for (let n = 1; n <= count; n += 1) {
			for (const { name, software, findings } of CHOSEN.questions) {
				const sample = { name, together: mode, id: `${name}-${mode}-${n}`, software, findings, claims: 1, ms: n * 100 };
				change(sample, n);
				all.push(sample);
			}
		}
	}
	return all;
}
const driverLog = (all, { rounds = 25, together = 5, health = HEALTH } = {}) => [
	'2026-12-29T00:00:00Z progress',
	...all.map((sample) => `SAMPLE ${JSON.stringify(sample)}`),
	`RESULT ${JSON.stringify({ rounds, together, health })}`,
];
const logLine = (message, fields) => JSON.stringify({ level: 'INFO', fields: { message, ...fields } });
const stageLog = (all) => [
	logLine('Grype DB activated', { version: 'v' }),
	'not json: blast-radius question ended',
	...all.map(({ id, ms }) => logLine('blast-radius question ended', { id, kind: 'package', outcome: 'completed', total_ms: ms, graph_ms: ms / 2, provenance_ms: ms / 10 })),
];
const RUN = { date: 'D', revision: 'R', configured: { repositories: 300, tags: 10, bases: 30, expected: 3030 }, same: false, evaluated_s: 6600, health: { restarts: 0, ooms: 0 } };

/** The report of a run whose samples `change` edited. */
function report({ change, chosen = CHOSEN, run = RUN, log = stageLog, ...sizes } = {}) {
	const all = samples({ ...sizes, change });
	return measure.report(driverLog(all, sizes), log(all), chosen, run);
}
const alone = (name, edit) => (sample, n) => sample.name === name && !sample.together && edit(sample, n);
const atOnce = (name, edit) => (sample, n) => sample.name === name && sample.together && edit(sample, n);
const takes = (ms, from) => (sample, n) => n >= from && Object.assign(sample, { ms });

test('blast-radius measure times each question and stage, and gives every missed gate its name', () => {
	const pass = report();
	assert.equal(pass.status, 'pass');
	const cells = pass.row.split(' | ');
	assert.equal(cells.length, 9);
	assert.equal(cells[2], '300 × 10 + 30 bases (3,030) · 10 clusters, 30,500 containers');
	assert.match(cells[4], /^25 rounds: package 1\.3 s \/ 2\.4 s \/ 2\.5 s · rare vulnerability /);
	assert.match(cells[5], /^5 rounds: package 500 ms \/ 500 ms · /);
	// 30 samples: 100 to 500 ms twice, then 600 to 2,500 ms.
	assert.match(cells[6], /^package 500 ms \/ 1\.2 s, 100 ms \/ 240 ms · rare vulnerability /);
	assert.match(cells[7], /^package openssl@3\.0\.1: 2,100 software, 0 findings · .* · largest image sha256:abababababab…: 1 software, 5 findings$/);
	assert.match(cells[8], /^evaluated in 1\.8 h · 3,030 images checked, 3,000 of them running, 1 vendor statements · health signal: 180 questions, 0 failed, p50 1\.2 s, p95 4\.0 s, longest 9\.0 s, warnings none · restarts 0, OOM 0 \|$/);

	// Each gate at its edge: 5 s and 30 s pass, 60 s does not.
	const statusOf = (change) => report({ change }).status;
	assert.equal(statusOf(alone('package', takes(5_000, 1))), 'pass');
	assert.equal(statusOf(alone('package', takes(5_001, 13))), 'miss: package p50');
	assert.equal(statusOf(alone('version range', takes(30_000, 24))), 'pass');
	assert.equal(statusOf(alone('version range', takes(30_001, 24))), 'miss: version range p95');
	assert.equal(statusOf(alone('no match', takes(59_999, 25))), 'pass');
	assert.equal(statusOf(alone('no match', takes(60_000, 25))), 'miss: no match longest');
	assert.equal(statusOf(atOnce('largest image', takes(30_000, 5))), 'pass');
	assert.equal(statusOf(atOnce('largest image', takes(31_000, 5))), 'miss: largest image p95 at the same time');
	assert.equal(statusOf(atOnce('largest image', takes(60_000, 5))), 'miss: largest image p95 at the same time, largest image longest at the same time');

	// A wrong count, an error and a question that the log does not name are misses, however fast they are.
	const wrong = report({ change: alone('version range', (sample, n) => n === 3 && Object.assign(sample, { software: 2498 })) });
	assert.equal(wrong.status, 'miss: version range answer');
	assert.match(wrong.row, /zlib@1\.x: 2,500 software, 2 findings, but an answer had 2,498 and 2/);
	assert.equal(report({ change: alone('largest image', (sample) => Object.assign(sample, { findings: 4 })) }).status, 'miss: largest image answer');
	const failed = report({ change: alone('no match', (sample, n) => n === 3 && Object.assign(sample, { software: undefined, error: 'POST answered 422:\n a | b' })) });
	assert.equal(failed.status, 'miss: no match errors');
	assert.match(failed.row, /3 findings, 1 errors \(POST answered 422: a \/ b\)/);
	// Every answer about the largest image shows what the vendor says.
	assert.equal(statusOf(alone('largest image', (sample, n) => n === 2 && Object.assign(sample, { claims: 0 }))), 'miss: largest image vendor claims');
	assert.equal(statusOf(alone('package', (sample) => Object.assign(sample, { claims: 0 }))), 'pass');
	assert.equal(report({ log: (all) => stageLog(all.filter(({ id }) => id !== 'package-true-2')) }).status, 'miss: package stage times');
	const unasked = samples().filter(({ id }) => id !== 'package-false-25');
	assert.equal(measure.report(driverLog(unasked), stageLog(unasked), CHOSEN, RUN).status, 'miss: package not measured');
});

test('blast-radius measure gives smoke and never pass below the scale anchor', () => {
	const smaller = (fleet) => report({ chosen: { ...CHOSEN, fleet: { ...FLEET, ...fleet } } }).status;
	assert.deepEqual([smaller({ images: 3029 }), smaller({ running: 2999 }), smaller({ clusters: 9 })], ['smoke', 'smoke', 'smoke']);
	assert.equal(report({ rounds: 19 }).status, 'smoke');
	assert.equal(report({ rounds: 20 }).status, 'pass');
	assert.equal(report({ rounds: 19, change: alone('package', takes(6_000, 1)) }).status, 'smoke miss: package p50');
	const same = report({ run: { ...RUN, same: true, evaluated_s: null, health: null } });
	assert.equal(same.status, 'pass');
	assert.match(same.row, /30,500 containers · same fleet \| pass \|.*\| 3,030 images checked.* · restarts -, OOM - \|$/);

	assert.equal(measure.unasked(CHOSEN), '');
	const none = CHOSEN.questions.map((one) => (one.name === 'no match' ? { ...one, text: null } : one));
	assert.equal(measure.unasked({ ...CHOSEN, questions: none }), 'the fleet gives no question for: no match');
	assert.match(measure.unasked({ ...CHOSEN, statements: null }), /no finding that a vendor can name/);
	assert.match(measure.unasked(null), /: package, rare vulnerability, /);
});

const SHIM = (tool) =>
	[
		'#!/bin/sh',
		'stdin=$(cat)',
		`printf '%s %s\\n' "${tool}" "$*" >> "$SA_CALLS"`,
		'case "$*" in *psql*) ;; *) [ -z "$stdin" ] || echo "$*" >> "$SA_CALLS.stdin" ;; esac',
		`call="${tool} $1"`,
		'if [ "$call" = "$SA_INTERRUPT" ]; then kill -INT "$PPID"; exit 130; fi',
		'if [ "$call" = "$SA_TERMINATE" ]; then kill -TERM "$PPID"; exit 143; fi',
		'if [ "$call" = "$SA_FAIL" ]; then exit 1; fi',
		`if [ "${tool}" = kubectl ]; then`,
		'  case "$*" in',
		'    logs*blast-driver*) cat "$SA_DIR/blast-driver.log" ;;',
		'    logs*scale-driver*) cat "$SA_DIR/scale-driver.log" ;;',
		'    logs*supply-chain-control-plane*) cat "$SA_DIR/control-plane.log" ;;',
		'    "get pod/blast-driver"*) echo "$SA_BLAST_PHASE" ;;',
		'    "get pod/scale-driver"*) echo "$SA_SCALE_PHASE" ;;',
		'    "get pods"*) echo "supply-chain-control-plane-0 0 " ;;',
		'    "get configmap fleet-size"*repositories*) echo 300 ;;',
		'    "get configmap fleet-size"*tags*) echo 10 ;;',
		'    "exec -i supply-chain-postgres-age-0"*)',
		'      case "$stdin" in',
		'        *graph.changes*)',
		'          if [ -n "$SA_UNSETTLED" ] && [ ! -f "$SA_DIR/settling" ]; then touch "$SA_DIR/settling"; echo f; else echo t; fi ;;',
		'        *"INSERT INTO agentgw.containers"*) echo "$*" > "$SA_DIR/running" ;;',
		'        *jsonb_build_object*)',
		'          if [ -f "$SA_DIR/asked" ] && [ -n "$SA_CHANGED" ]; then echo "{}"; else cat "$SA_DIR/questions.json"; fi',
		'          touch "$SA_DIR/asked" ;;',
		'      esac ;;',
		'  esac',
		'fi',
		'exit 0',
		'',
	].join('\n');

function shimBin(dir) {
	const bin = join(dir, 'bin');
	mkdirSync(bin);
	for (const tool of ['okteto', 'kubectl']) {
		writeFileSync(join(bin, tool), SHIM(tool));
		chmodSync(join(bin, tool), 0o755);
	}
	return bin;
}

function runTask(dir, bin, { change, chosen = CHOSEN, evaluation = { done_s: 6600, stop: 'done' }, driver, ...extra } = {}) {
	const workdir = mkdtempSync(join(dir, 'run-'));
	const file = (name) => join(workdir, name);
	const all = samples({ change });
	writeFileSync(file('record.md'), HEADER);
	writeFileSync(file('scale-driver.log'), `connected\nRESULT ${JSON.stringify(evaluation)}\n`);
	writeFileSync(file('blast-driver.log'), `${(driver ?? driverLog(all)).join('\n')}\n`);
	writeFileSync(file('control-plane.log'), `${stageLog(all).join('\n')}\n`);
	writeFileSync(file('questions.json'), `${JSON.stringify(chosen)}\n`);
	const run = spawnSync(TASK, [], {
		cwd: workdir,
		encoding: 'utf8',
		input: 'yes\n',
		timeout: 60_000,
		env: {
			PATH: `${bin}${delimiter}${process.env.PATH}`,
			HOME: workdir,
			TMPDIR: workdir,
			VELTIDE_OKTETO_CONTEXT: 'sa-okteto-context',
			VELTIDE_KUBE_CONTEXT: 'sa-kube-context',
			SUPPLY_CHAIN_BLAST_RECORD: file('record.md'),
			SUPPLY_CHAIN_BLAST_POLL_S: '1',
			SA_CALLS: file('calls.log'),
			SA_DIR: workdir,
			SA_BLAST_PHASE: 'Succeeded',
			SA_SCALE_PHASE: 'Succeeded',
			...extra,
		},
	});
	const calls = existsSync(file('calls.log')) ? readFileSync(file('calls.log'), 'utf8').split('\n').filter(Boolean) : [];
	return {
		status: run.status,
		output: `${run.stdout}${run.stderr}`,
		rows: readFileSync(file('record.md'), 'utf8').slice(HEADER.length).split('\n').filter(Boolean),
		calls,
		readStdin: existsSync(file('calls.log.stdin')) ? readFileSync(file('calls.log.stdin'), 'utf8') : '',
		created: calls.find((call) => call.startsWith('okteto namespace create '))?.split(' ')[3],
		deleted: calls.filter((call) => call.startsWith('okteto namespace delete ')).map((call) => call.split(' ')[3]),
	};
}

const row = (result, rest = '.+') =>
	new RegExp(`^\\| \\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}Z \\| ([0-9a-f]{12}|unknown) \\| [^|]+ \\| ${result} \\| ${rest} \\|$`);
const failed = (step) => row(`fail at ${step}`, '- \\| - \\| - \\| - \\| -');

test('perf:blast-radius records pass, miss, smoke and fail rows, adds none on interrupt and deletes only its own namespace', (t) => {
	const dir = mkdtempSync(join(tmpdir(), 'blast-radius-'));
	t.after(() => rmSync(dir, { recursive: true, force: true }));
	const bin = shimBin(dir);
	const slow = { change: alone('largest image', takes(6_000, 1)) };
	const small = { ...CHOSEN, fleet: { images: 50, running: 20, clusters: 10, containers: 1500 } };
	const runs = {
		pass: [runTask(dir, bin), 0, row('pass')],
		miss: [runTask(dir, bin, slow), 1, row('miss: largest image p50')],
		smoke: [runTask(dir, bin, { chosen: small, SUPPLY_CHAIN_SCALE_REPOSITORIES: '10', SUPPLY_CHAIN_SCALE_TAGS: '2' }), 0, row('smoke')],
		seedFails: [runTask(dir, bin, { SA_FAIL: 'kubectl wait' }), 1, failed('seed')],
		buildFails: [runTask(dir, bin, { SA_FAIL: 'okteto build' }), 1, failed('build')],
		deployFails: [runTask(dir, bin, { SA_FAIL: 'okteto deploy' }), 1, failed('deploy')],
		evaluationFails: [runTask(dir, bin, { SA_SCALE_PHASE: 'Failed' }), 1, failed('evaluate')],
		evaluationStops: [runTask(dir, bin, { evaluation: { done_s: null, stop: 'throughput' } }), 1, failed('evaluate')],
		runningFails: [runTask(dir, bin, { SA_FAIL: 'kubectl exec' }), 1, failed('running')],
		noQuestion: [runTask(dir, bin, { chosen: { ...CHOSEN, questions: CHOSEN.questions.slice(1) } }), 1, failed('questions')],
		fleetChanged: [runTask(dir, bin, { SA_CHANGED: '1' }), 1, failed('questions')],
		driverFails: [runTask(dir, bin, { SA_BLAST_PHASE: 'Failed', driver: ['FAIL sign-in answered 500'] }), 1, failed('driver')],
		interrupt: [runTask(dir, bin, { SA_INTERRUPT: 'okteto deploy' }), 130, null],
		terminate: [runTask(dir, bin, { SA_TERMINATE: 'okteto deploy' }), 143, null],
	};
	for (const [name, [run, status, want]] of Object.entries(runs)) {
		const rowMatches = want === null ? run.rows.length === 0 : run.rows.length === 1 && want.test(run.rows[0]);
		const why = `${name}: ${run.rows.join('\n')}\n${run.output}`;
		assert.deepEqual({ status: run.status, rowMatches, readStdin: run.readStdin }, { status, rowMatches: true, readStdin: '' }, why);
		assert.match(run.created, /^supply-chain-perf-/, why);
		assert.deepEqual(run.deleted, [run.created], why);
		assert.doesNotMatch(`${run.rows.join('\n')}\n${run.calls.join('\n')}`, /password/i, name);
	}
	assert.match(runs.miss[0].output, /blocking finding: raise it .* severity high and the row, then try the mitigations/);
	assert.match(runs.driverFails[0].output, /blast-driver failed: sign-in answered 500/);
	assert.match(runs.fleetChanged[0].output, /the fleet changed while the questions ran/);
	assert.match(runs.smoke[0].rows[0], /\| 10 × 2 \+ 30 bases \(50\) · 10 clusters, 1,500 containers \|/);

	const { calls, created } = runs.pass[0];
	const first = (pattern) => calls.findIndex((call) => pattern.test(call));
	const order = [/^okteto deploy /, /^kubectl create .*scale-driver\.yaml/, /psql .*-v clusters=10 -v copies=10 -v tags=10$/, /^kubectl create .*blast-driver\.yaml/].map(first);
	assert.ok(order[0] >= 0 && order.every((at, i) => i === 0 || at > order[i - 1]), calls.join('\n'));
	const unscoped = calls.filter((call) => call.startsWith('kubectl ') && !call.includes(`--context sa-kube-context --namespace ${created}`));
	assert.deepEqual(unscoped, []);
	// Each driver Pod has every module that its driver imports.
	for (const [pod, driver] of [['scale-driver', 'scale-anchor'], ['blast-driver', 'blast-radius']]) {
		const mounted = calls.find((call) => call.includes(`create configmap ${pod} `));
		for (const [, module] of readFileSync(join(REPO_ROOT, `perf/${driver}/driver.mjs`), 'utf8').matchAll(/from '\.\/(.+)'/g)) {
			assert.ok(mounted.includes(`--from-file=${module}=`), `${pod}: ${module}`);
		}
	}
	// A fleet that is not settled is not asked yet.
	const waited = runTask(dir, bin, { SA_UNSETTLED: '1' });
	assert.equal(waited.status, 0, waited.output);
	const psql = (run) => run.calls.filter((call) => / psql /.test(call)).length;
	assert.ok(psql(waited) >= psql(runs.pass[0]) + 2, waited.calls.join('\n'));
	// The evaluation runs the scale-anchor driver itself.
	assert.ok(calls.some((call) => call.includes('create configmap scale-driver ') && call.includes('perf/scale-anchor/driver.mjs')));
});

test('perf:blast-radius keeps its namespace on request and asks a kept one again without an evaluation', (t) => {
	const dir = mkdtempSync(join(tmpdir(), 'blast-radius-same-'));
	t.after(() => rmSync(dir, { recursive: true, force: true }));
	const bin = shimBin(dir);
	const kept = runTask(dir, bin, { SUPPLY_CHAIN_BLAST_KEEP: '1' });
	assert.deepEqual([kept.status, kept.deleted], [0, []], kept.output);
	assert.ok(kept.output.includes(`kept namespace ${kept.created};`), kept.output);

	const name = 'supply-chain-perf-261229010203-42';
	// The size of the kept fleet counts, not the size that the caller names.
	const same = runTask(dir, bin, { SUPPLY_CHAIN_BLAST_NAMESPACE: name, SUPPLY_CHAIN_SCALE_REPOSITORIES: '7' });
	assert.equal(same.status, 0, same.output);
	assert.match(same.rows[0], /\| 300 × 10 \+ 30 bases \(3,030\) · 10 clusters, 30,500 containers · same fleet \| pass \|/);
	assert.deepEqual([same.created, same.deleted], [undefined, []]);
	assert.ok(['build', 'deploy'].every((step) => same.calls.some((call) => call.startsWith(`okteto ${step} `) && call.includes(`--namespace ${name}`))));
	assert.ok(!same.calls.some((call) => /scale-driver|fleet-registry/.test(call)), same.calls.join('\n'));
	const failing = runTask(dir, bin, { SUPPLY_CHAIN_BLAST_NAMESPACE: name, SA_FAIL: 'okteto deploy' });
	assert.deepEqual([failing.status, failing.rows.length, failing.deleted], [1, 1, []]);
	assert.match(failing.rows[0], /· same fleet \| fail at deploy \|/);

	const unclear = runTask(dir, bin, { SUPPLY_CHAIN_BLAST_KEEP: 'false' });
	assert.deepEqual([unclear.status, unclear.calls], [2, []]);
	for (const refused of ['supply-chain-dev', 'default', 'supply-chain-perf-1-2 --all']) {
		const run = runTask(dir, bin, { SUPPLY_CHAIN_BLAST_NAMESPACE: refused });
		assert.deepEqual([run.status, run.calls, run.rows], [2, [], []], refused);
	}
});

test('perf:blast-radius is in no check, CI or e2e task', () => {
	const files = (folder) => readdirSync(join(REPO_ROOT, folder), { recursive: true, withFileTypes: true }).filter((entry) => entry.isFile() && !/\.test\.mjs$/.test(entry.name)).map((entry) => join(entry.parentPath, entry.name));
	const gate = [...['mise-tasks/check', 'mise-tasks/ci', '.github/workflows'].flatMap(files), join(REPO_ROOT, 'mise-tasks/e2e'), join(REPO_ROOT, 'mise.toml')];
	assert.ok(gate.length > 10);
	assert.deepEqual(gate.filter((file) => /perf:|mise-tasks\/perf/.test(readFileSync(file, 'utf8'))), []);
	assert.match(readFileSync(TASK, 'utf8'), /not part of check, ci or e2e/);
});
