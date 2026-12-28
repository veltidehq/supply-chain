// Story 6.3 (AC 10, ARCH33): one query for one question: it posts, reads a running answer again each second and never faster, and posts again when the answer is gone.
import { environmentManager, QueryClient, QueryObserver } from '@tanstack/svelte-query';
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import { answerTo, ID } from '../../routes/(app)/exposure/exposure-fixtures';
import {
	answerPageQuery,
	ask,
	askAgain,
	isBadCursor,
	isGone,
	isRefused,
	questionKey,
	questionQuery,
	readAnswer,
	type Answer
} from './ask';

type Reply = { status: number; body: unknown };
const ok = (body: Answer): Reply => ({ status: 200, body });
const refusal = (status: number, code: string): Reply => ({
	status,
	body: { error: { code, message: 'No.', details: { id: 'CVE-1' } } }
});
const running = answerTo('CVE-1', { answer: { status: 'running', completed_at: undefined } });
const done = answerTo('CVE-1');

let replies: Reply[] = [];
let calls: string[] = [];
beforeEach(() => {
	// Node reads as a server, where a query never polls.
	environmentManager.setIsServer(() => false);
	vi.useFakeTimers();
	replies = [];
	calls = [];
	vi.stubGlobal(
		'Request',
		class extends Request {
			constructor(input: RequestInfo | URL, init?: RequestInit) {
				super(new URL(String(input), 'http://localhost'), init);
			}
		}
	);
	vi.stubGlobal('fetch', async (request: Request) => {
		const { pathname, search } = new URL(request.url);
		calls.push(
			`${request.method} ${pathname.replace('/api/v1/blast-radius-queries', '')}${search}`
		);
		const { status, body } = replies.shift() ?? ok(done);
		return new Response(JSON.stringify(body), {
			status,
			headers: { 'content-type': 'application/json' }
		});
	});
});
afterEach(() => {
	vi.useRealTimers();
	vi.unstubAllGlobals();
	environmentManager.setIsServer(() => true);
});

function watch(q: string) {
	const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
	const observer = new QueryObserver(client, questionQuery(client, q));
	const stop = observer.subscribe(() => {});
	return { client, now: () => observer.getCurrentResult(), stop };
}
const pass = (ms: number) => vi.advanceTimersByTimeAsync(ms);

test('it posts once, reads the running answer each second, and stops when it is complete', async () => {
	replies = [ok(running), ok(running), ok(done)];
	const { now, stop } = watch('CVE-1');
	await pass(0);
	expect(calls).toEqual(['POST ']);
	expect(now().data?.status).toBe('running');
	await pass(900);
	expect(calls).toHaveLength(1);
	await pass(100);
	await pass(1_000);
	expect(calls).toEqual(['POST ', `GET /${ID}?limit=25`, `GET /${ID}?limit=25`]);
	expect(now().data?.status).toBe('completed');
	await pass(30_000);
	expect(calls).toHaveLength(3);
	stop();
});

test('an answer that is gone is asked for again', async () => {
	replies = [ok(running), refusal(404, 'not_found'), ok(done)];
	const { now, stop } = watch('CVE-1');
	await pass(1_000);
	expect(calls).toEqual(['POST ', `GET /${ID}?limit=25`, 'POST ']);
	expect(now().data?.status).toBe('completed');
	stop();
});

test('an ID without data, found while it runs, ends the polling; Check again posts it', async () => {
	replies = [ok(running), refusal(422, 'no_vulnerability_record'), ok(done)];
	const { client, now, stop } = watch('CVE-1');
	await pass(1_000);
	expect(now().error).toMatchObject({ code: 'no_vulnerability_record', details: { id: 'CVE-1' } });
	await pass(30_000);
	expect(calls).toHaveLength(2);
	await askAgain(client, 'CVE-1');
	expect(calls[2]).toBe('POST ');
	expect(now().data?.status).toBe('completed');
	stop();
});

test('one lost read does not end a running question; when each one fails, the polling ends', async () => {
	replies = [ok(running), refusal(500, 'internal'), ok(done)];
	const one = watch('CVE-1');
	await pass(1_000);
	expect(one.now().error).toBeNull();
	await pass(1_000);
	expect(one.now().data?.status).toBe('completed');
	one.stop();

	calls = [];
	replies = [ok(running), ...Array(10).fill(refusal(500, 'internal'))];
	const all = watch('CVE-2');
	await pass(60_000);
	expect(all.now().error).toMatchObject({ status: 500 });
	expect(calls).toHaveLength(5);
	all.stop();
});

test('a complete answer stays until the new one is complete', async () => {
	replies = [ok(done), ok({ ...running, id: 'new' }), ok({ ...done, id: 'new' })];
	const { client, now, stop } = watch('CVE-1');
	await pass(0);
	void client.invalidateQueries({ queryKey: questionKey('CVE-1') });
	await pass(500);
	expect(calls).toHaveLength(2);
	expect(now().data).toMatchObject({ id: ID, status: 'completed' });
	await pass(1_000);
	expect(now().data).toMatchObject({ id: 'new', status: 'completed' });
	expect(calls[2]).toBe('GET /new?limit=25');
	stop();
});

test('no question asks nothing', async () => {
	const { stop } = watch('');
	await pass(5_000);
	expect(calls).toEqual([]);
	stop();
});

test('a page names its order and cursor; the first one is the answer itself', async () => {
	const fetch = globalThis.fetch;
	await readAnswer(fetch, ID, { order: { by: 'copies', descending: true }, software: 'c1' });
	await readAnswer(fetch, ID, { findings: 'c2' });
	expect(calls).toEqual([
		`GET /${ID}?limit=25&software_sort=copies&software_descending=true&software_cursor=c1`,
		`GET /${ID}?limit=25&findings_cursor=c2`
	]);
	expect(answerPageQuery(ID, {}).enabled).toBe(false);
	expect(answerPageQuery(undefined, { software: 'c1' }).enabled).toBe(false);
	expect(answerPageQuery(ID, { order: { by: 'name', descending: false } }).enabled).toBe(true);
	// The rows of another answer never stand in for this one's.
	expect(answerPageQuery(ID, { software: 'c1' }).placeholderData(done)).toBe(done);
	expect(answerPageQuery('other', { software: 'c1' }).placeholderData(done)).toBeUndefined();
	expect(questionKey('a')).not.toEqual(questionKey('b'));
});

test('the refusals tell what to do next', async () => {
	const error = async (reply: Reply) => {
		replies = [reply];
		return ask(globalThis.fetch, 'x').catch((caught: unknown) => caught);
	};
	expect(isGone(await error(refusal(404, 'not_found')))).toBe(true);
	expect(isBadCursor(await error(refusal(400, 'invalid_request')))).toBe(true);
	expect(isRefused(await error(refusal(422, 'invalid_identifier')))).toBe(true);
	expect(isRefused(new TypeError('Failed to fetch'))).toBe(false);
});
