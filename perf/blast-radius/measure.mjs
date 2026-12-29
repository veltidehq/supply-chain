// The `perf:blast-radius` arithmetic (Story 6.7), pure: the samples of the driver with the stage times of the control-plane
// log, the gates, the verdict and the record row.
import { fleetText, percentile, row, seconds, trackHealth } from '../scale-anchor/measure.mjs';

export { fleetText, trackHealth };

/** The gates (NFR2) in ms: `p50` and `p95` are the highest that pass, and every question takes less than `longest`. */
export const GATES = { p50: 5_000, p95: 30_000, longest: 60_000 };
/** The full fleet: below any of these the run is a smoke run. `running` are the images that a cluster runs. */
export const FULL = { images: 3030, running: 3000, clusters: 10, rounds: 20 };
/** Of `questions.sql`, in the order of the row. */
export const QUESTIONS = ['package', 'rare vulnerability', 'version range', 'no match', 'widest vulnerability', 'largest image'];

/** Empty when each question of `questions.sql` has a text and a count and a vendor has statements; else why not. */
export function unasked(chosen) {
	const missing = QUESTIONS.filter((name) => {
		const question = chosen?.questions?.find((one) => one.name === name);
		return !question?.text || !Number.isInteger(question.software);
	});
	if (missing.length) return `the fleet gives no question for: ${missing.join(', ')}`;
	return chosen.statements?.length ? '' : 'the fleet gives no finding that a vendor can name';
}

const parsed = (line) => {
	try {
		return JSON.parse(line);
	} catch {
		return null;
	}
};

/** The samples and the result in the lines of the driver. */
export function driverLines(lines) {
	const of = (word) => lines.filter((line) => line.startsWith(`${word} `)).map((line) => parsed(line.slice(word.length + 1)));
	return { samples: of('SAMPLE').filter(Boolean), result: of('RESULT').at(-1) ?? null };
}

/** The times of each question that the control plane logged, by its ID. */
export function stageTimes(lines) {
	const stages = new Map();
	for (const line of lines) {
		const fields = line.includes('blast-radius question ended') ? parsed(line)?.fields : null;
		if (fields?.message !== 'blast-radius question ended' || !fields.id) continue;
		stages.set(fields.id, { graph: Number(fields.graph_ms), provenance: Number(fields.provenance_ms) });
	}
	return stages;
}

const summary = (values) => ({ count: values.length, p50: percentile(values, 50), p95: percentile(values, 95), longest: percentile(values, 100) });

/** One question with its times alone and at the same time as the others, and the stages of all its samples. */
function measured(name, chosen, samples, stages) {
	const own = samples.filter((sample) => sample.name === name);
	const times = (together) => summary(own.filter((sample) => sample.together === together).map(({ ms }) => ms));
	const staged = own.map(({ id }) => stages.get(id)).filter((one) => one && Number.isFinite(one.graph) && Number.isFinite(one.provenance));
	const expected = chosen.questions.find((one) => one.name === name);
	const answered = own.filter(({ error }) => error === undefined);
	return {
		...expected,
		alone: times(false),
		together: times(true),
		graph: summary(staged.map(({ graph }) => graph)),
		provenance: summary(staged.map(({ provenance }) => provenance)),
		errors: own.length - answered.length,
		lastError: own.findLast(({ error }) => error !== undefined)?.error,
		wrong: answered.find(({ software, findings }) => software !== expected.software || findings !== expected.findings),
		unstaged: own.length - staged.length,
		unclaimed: name === 'largest image' && answered.some(({ claims }) => !claims),
	};
}

/** The missed gates; a question that was not asked in each round is a miss. */
export function misses(questions, { rounds, together }) {
	const missed = [];
	for (const one of questions) {
		const miss = (what) => missed.push(`${one.name} ${what}`);
		if (one.alone.count !== rounds || one.together.count !== together) miss('not measured');
		if (one.alone.p50 > GATES.p50) miss('p50');
		if (one.alone.p95 > GATES.p95) miss('p95');
		if (one.alone.longest >= GATES.longest) miss('longest');
		if (one.together.p95 > GATES.p95) miss('p95 at the same time');
		if (one.together.longest >= GATES.longest) miss('longest at the same time');
		if (one.wrong !== undefined) miss('answer');
		if (one.errors > 0) miss('errors');
		if (one.unstaged > 0) miss('stage times');
		if (one.unclaimed) miss('vendor claims');
	}
	return missed;
}

export function isSmoke({ images, running, clusters }, { rounds }) {
	return images < FULL.images || running < FULL.running || clusters < FULL.clusters || rounds < FULL.rounds;
}

const time = (ms) => (ms === null || ms === undefined ? '-' : ms >= 1000 ? `${(ms / 1000).toFixed(1)} s` : `${Math.round(ms)} ms`);
const number = (value) => Number(value ?? 0).toLocaleString('en-GB');
const list = (questions, text) => questions.map((one) => `${one.name} ${text(one)}`).join(' · ');

/** The Fleet cell; `configured` is `{repositories, tags, bases, expected}` and `same` marks a kept namespace. */
export function fleetCell(configured, { clusters, containers }, same) {
	const running = containers === undefined ? '' : `, ${number(containers)} containers`;
	return `${fleetText(configured)} · ${clusters} clusters${running}${same ? ' · same fleet' : ''}`;
}

/** The verdict and the row of a run. `run` has `date`, `revision`, `configured`, `same`, `evaluated_s` and `health`. */
export function report(driver, log, chosen, run) {
	const { samples, result } = driverLines(driver);
	const stages = stageTimes(log);
	const questions = QUESTIONS.map((name) => measured(name, chosen, samples, stages));
	const missed = misses(questions, result);
	const smoke = isSmoke(chosen.fleet, result);
	const miss = missed.length ? `miss: ${missed.join(', ')}` : '';
	const status = smoke ? `smoke ${miss}`.trim() : miss || 'pass';
	const { latency, warnings } = result.health;
	const answers = list(questions, (one) => {
		const wrong = one.wrong === undefined ? '' : `, but an answer had ${number(one.wrong.software)} and ${number(one.wrong.findings)}`;
		const error = one.errors ? `, ${one.errors} errors (${one.lastError.replaceAll(/\s+/g, ' ')})` : '';
		return `${one.text.replace(/^(sha256:.{12}).*/, '$1…')}: ${number(one.software)} software, ${number(one.findings)} findings${wrong}${error}`;
	});
	const other = [
		...(run.evaluated_s ? [`evaluated in ${seconds(run.evaluated_s)}`] : []),
		`${number(chosen.fleet.images)} images checked, ${number(chosen.fleet.running)} of them running, ${number(chosen.statements.length)} vendor statements`,
		`health signal: ${number(latency.questions)} questions, ${latency.failed} failed, p50 ${time(latency.p50_ms)}, p95 ${time(latency.p95_ms)}, longest ${time(latency.longest_ms)}, warnings ${warnings.join(', ') || 'none'}`,
		`restarts ${run.health?.restarts ?? '-'}, OOM ${run.health?.ooms ?? '-'}`,
	].join(' · ');
	const cells = [
		run.date,
		run.revision,
		fleetCell(run.configured, chosen.fleet, run.same),
		status,
		`${result.rounds} rounds: ${list(questions, ({ alone }) => `${time(alone.p50)} / ${time(alone.p95)} / ${time(alone.longest)}`)}`,
		`${result.together} rounds: ${list(questions, ({ together }) => `${time(together.p95)} / ${time(together.longest)}`)}`,
		list(questions, ({ graph, provenance }) => `${time(graph.p50)} / ${time(graph.p95)}, ${time(provenance.p50)} / ${time(provenance.p95)}`),
		answers,
		other,
	];
	return { status, row: row(cells) };
}
