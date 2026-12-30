// Stories 6.6 and 6.10 (FR17, FR18, UX-DR18, UX-DR24, UX-DR40): moving the Exposure map to a node: each centre, the trail and the ways back, the marker, the focus, the inspector and the ring. Every answer is a stub.
import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';
import {
	chosen,
	focused,
	footer,
	inspector,
	node,
	nodes,
	onTheMap,
	open,
	page,
	preferences,
	reading,
	tiers
} from './exposure-map-page';
import { CVE, DIGEST, MANY, MOCK, server, software } from './exposure-server';

onTheMap();

const PAYMENTS = `software:payments-api@${DIGEST}`;
const LOG4J = 'package:java-archive/log4j-core@2.17.0';
const PLACE = 'place:prod-eu-west/payments/workload/payments-api';
const trail = () => page.getByRole('navigation', { name: 'How you got here' });
const steps = () => trail().getByRole('listitem');
const cameFrom = () => page.locator('[data-came-from]');
const summary = () => page.locator('[data-summary]');
/** The question and the steps before it, as the URL has them. */
const asked = () => {
	const { searchParams } = new URL(page.url());
	return [...searchParams.getAll('from'), searchParams.get('q')];
};
const arrived = (...questions: string[]) => expect.poll(asked).toEqual(questions);

test('without a question: the prompt, the examples, and the button opens ⌘K (AC 1)', async () => {
	await page.goto('/');
	await page.getByRole('link', { name: 'Exposure', exact: true }).click();
	await expect(page.locator('[data-answer="none"]')).toHaveText(
		/Ask about a vulnerability, a package or a fingerprint\.\s*CVE-2026-23012\s*·\s*log4j-core@2\.17\.0\s*·\s*sha256:…/
	);
	await page.locator('[data-query]').click();
	await expect(page.getByRole('dialog')).toBeVisible();
	await page.keyboard.press('Escape');
	await expect(page.getByRole('dialog')).toHaveCount(0);
});

test('a click moves the map to a piece of software; everything follows, and a reload restores it (AC 2)', async () => {
	await open(MOCK);
	await node(/^payments-api /).click();
	await arrived(MOCK, PAYMENTS);
	await focused(/^payments-api 3\.4\.1, .*Centre of the map/);
	const everything = async () => {
		await expect(tiers()).toHaveText([
			'Vulnerabilities · 3',
			'Packages · 214',
			'payments-api',
			'Where it runs · 1',
			'Copies · 4'
		]);
		await expect(summary()).toHaveText('What is in payments-api 3.4.1, and where does it run?');
		await expect(page.locator('[data-query]')).toContainText('payments-api 3.4.1');
		await expect(page.locator('[data-answer-words]')).toContainText(
			'It runs in 1 place, with 4 copies.'
		);
		await expect(page.locator('[data-issue-row]')).toHaveCount(3);
		await expect(cameFrom()).toHaveText(/^\s*Came from here/);
		await expect(node(/^log4j-core .*Came from here$/)).toHaveCount(1);
		await expect(page.getByRole('list', { name: 'Legend' })).toContainText('Came from');
		await expect(page.locator('[data-map-note]')).toContainText(
			'Packages in Software lists them all.'
		);
		await expect(steps()).toHaveText([/log4j-core\s+2\.17\.x/, /payments-api\s+3\.4\.1/]);
	};
	await everything();
	expect(server.calls.filter((call) => call.startsWith('ask'))).toEqual([
		`ask ${MOCK}`,
		`ask ${PAYMENTS}`
	]);
	expect(decodeURIComponent(page.url())).toContain(`?q=${PAYMENTS}&from=${MOCK}`);
	expect(server.near.toSorted()).toEqual([`copies 0 ${PAYMENTS}`, `packages 0 ${PAYMENTS}`]);
	await page.reload();
	await everything();
	// A map that a link opens takes no focus.
	await expect(page.locator('[data-map-node]:focus')).toHaveCount(0);
	// The export is of the centre.
	const [sent] = await Promise.all([
		page.waitForRequest((request) => request.url().endsWith('/api/v1/exports')),
		page.getByRole('button', { name: 'Export', exact: true }).click()
	]);
	expect((sent.postDataJSON() as { query_id: string }).query_id).toBe(software(903));
});

test('Enter moves to a package, a place, its copies and a vulnerability, each in its layout (AC 2, 4)', async () => {
	await open(MOCK);
	const pane = async () =>
		(await page.locator('[data-map-pane]').boundingBox()) ?? { x: 0, width: 0 };
	const middle = async () => {
		const [frame, box] = [await pane(), await chosen().boundingBox()];
		return box ? box.x + box.width / 2 - (frame.x + frame.width / 2) : NaN;
	};
	await node(/^log4j-core /).focus();
	await page.keyboard.press('Enter');
	await arrived(MOCK, LOG4J);
	await focused(/^log4j-core 2\.17\.0, .*Centre of the map/);
	await expect(tiers()).toHaveText([
		'Vulnerabilities · 1',
		'log4j-core',
		'Software · 12',
		/^Where it runs/
	]);
	await expect(page.locator('[data-map-rule]')).toHaveText('Not deployed');
	expect(Math.abs(await middle())).toBeLessThan(3);

	await node(/payments-api, Where it runs/).focus();
	await page.keyboard.press('Enter');
	await arrived(MOCK, LOG4J, PLACE);
	await focused(/^prod-eu-west\/payments\/payments-api, Where it runs, Centre of the map/);
	await expect(tiers()).toHaveText(['Software · 1', 'payments-api', 'Copies · 4']);
	await expect(summary()).toHaveText('What runs in prod-eu-west/payments/payments-api?');
	await expect(nodes('copies')).toHaveText([
		'payments-api-1',
		'payments-api-2',
		'payments-api-3',
		'payments-api-4'
	]);
	// The map of a place has no package, so nothing claims to be where the reader came from.
	await expect(cameFrom()).toHaveCount(0);
	expect(Math.abs(await middle())).toBeLessThan(3);
	// The answer is about this place already.
	await node(/^payments-api-2, Copies/).click();
	await expect(inspector()).toContainText('payments-api-2');
	expect(asked()).toHaveLength(3);

	await node(/^payments-api 3\.4\.1, Software/).click();
	await arrived(MOCK, LOG4J, PLACE, PAYMENTS);
	await expect(node(/^prod-eu-west\/payments.*Came from here$/)).toHaveCount(1);
	await node(/^payments-api-3, Copies/).click();
	await arrived(MOCK, LOG4J, PLACE, PAYMENTS, PLACE);

	await open(MOCK);
	await node(new RegExp(`^${CVE}`)).click();
	await arrived(MOCK, `vulnerability:${CVE}`);
	await focused(/^CVE-2021-44228, .*Centre of the map/);
	await expect(tiers().first()).toHaveText('Vulnerability · 1');
	await expect(page.locator('[data-centre-ring]')).toHaveCount(1);
});

test.describe('the ways back (AC 3)', () => {
	const back: [string, () => Promise<unknown>][] = [
		['Back', () => trail().getByRole('link', { name: 'Back' }).click()],
		['Backspace', () => page.keyboard.press('Backspace')],
		['a step', () => steps().first().getByRole('link').click()],
		['the browser', () => page.goBack()]
	];
	for (const [name, go] of back)
		test(`${name} returns to the map with its selection and its focus`, async () => {
			await open(MOCK);
			await node(/^auth-service /).click();
			await focused(/^auth-service .*Centre of the map/);
			await go();
			await arrived(MOCK);
			await focused(/^auth-service 3\.4\.1, Software, deployed/);
			await expect(inspector()).toContainText('auth-service');
			await expect(trail()).toHaveCount(0);
			await expect(page.locator('[data-exposure-row][aria-current="true"]')).toContainText(
				'auth-service'
			);
		});

	const COPY = /^payments-api-3, Copies/;
	const ITS_PLACE = /^prod-eu-west\/payments\/payments-api, Where it runs, deployed/;
	for (const [name, go] of back)
		test(`${name} from the map of a copy selects ${name === 'the browser' ? 'the copy' : 'its place'}`, async () => {
			await open(PAYMENTS);
			await node(COPY).click();
			await arrived(PAYMENTS, PLACE);
			await focused(/Centre of the map/);
			await go();
			await arrived(PAYMENTS);
			await focused(name === 'the browser' ? COPY : ITS_PLACE);
		});

	test('only the current step is bold', async () => {
		await open(PLACE, `&from=${MOCK}&from=${encodeURIComponent(PAYMENTS)}`);
		await expect(steps()).toHaveText([/log4j-core/, /payments-api/, /payments-api/]);
		const weights = await steps().evaluateAll((all) =>
			all.map((step) => getComputedStyle(step.querySelector('span') ?? step).fontWeight)
		);
		expect(weights).toEqual(['500', '500', '600']);
	});

	test('the new answer is read out, politely', async () => {
		await open(MOCK);
		await node(/^payments-api /).click();
		await expect(page.locator('[role="status"][aria-atomic="true"]')).toContainText(
			'payments-api 3.4.1 has 3 open findings.'
		);
	});

	test('software of page 2 is selected again, also after a reload, on the map, the list and the table', async () => {
		await open(CVE, `&node=${encodeURIComponent(`software:app-40@${DIGEST}`)}`);
		const selected = async () => {
			await expect(chosen()).toHaveAttribute('aria-label', /^app-40 /);
			await expect(page.locator('[data-exposure-row][aria-current="true"]')).toContainText(
				'app-40'
			);
			await expect(inspector()).toContainText('app-40');
		};
		await selected();
		await chosen().click();
		await arrived(CVE, `software:app-40@${DIGEST}`);
		await expect(node(/^log4j-core /)).toHaveCount(1);
		await page.goBack();
		await arrived(CVE);
		await selected();
		await expect(page).toHaveURL(new RegExp(`software=${software(40)}|node=software`));
		await page.reload();
		await selected();
		await reading('Table');
		await expect(page.locator('[data-exposure-row] [aria-current]')).toHaveText('app-40');
	});

	test('a selection that cannot be read leaves the first row', async () => {
		await page.route(/select=/, (route) =>
			route.fulfill({ status: 500, json: { error: { code: 'internal', message: 'No.' } } })
		);
		await open(CVE, `&software=${software(40)}`);
		await expect(chosen()).toHaveAttribute('aria-label', /^app-01 /, { timeout: 20_000 });
	});

	test('a step of a later page is read, drawn and marked; a package without a finding marks its group', async () => {
		const step = `software:app-40@${DIGEST}`;
		await open(CVE, `&from=${encodeURIComponent(step)}`);
		await expect(node(/^app-40 .*Came from here$/)).toHaveCount(1);
		expect(server.calls.map(decodeURIComponent)).toContainEqual(
			expect.stringContaining(`select=${step}`)
		);
		await open(DIGEST, `&from=${encodeURIComponent('package:npm/clean-9@1.0')}`);
		await expect(node(/^213 more packages.*Came from here$/)).toHaveCount(1);
	});

	test('a node that a roll-up drew is selected without a new map: the focus stays', async () => {
		await open(MANY);
		await node(/^15 more, Software/).click();
		await expect(node(/, Software, deployed/)).toHaveCount(40);
		await page.evaluate(() => {
			document.querySelector('[data-map-pane]')?.setAttribute('data-same', '');
		});
		await node(/run-31, Where it runs/).focus();
		await expect(page).toHaveURL(/node=place/);
		await focused(/run-31, Where it runs/);
		await page.waitForTimeout(300);
		await focused(/run-31, Where it runs/);
		await expect(page.locator('[data-same]')).toHaveCount(1);
	});

	test('a move without a map gives the focus to the answer, and never takes it from ⌘K', async () => {
		const onAnswer = () =>
			page.evaluate(() => {
				const here = document.activeElement;
				return here !== document.body && here?.querySelector(':scope > [data-answer]') !== null;
			});
		await open(MOCK);
		await page.route('**/api/v1/blast-radius-queries', (route) =>
			route.fulfill({
				status: 422,
				json: { error: { code: 'invalid_identifier', message: 'No question.' } }
			})
		);
		await node(/^payments-api /).click();
		await expect(page.locator('[data-answer="not-a-question"]')).toBeVisible();
		await expect.poll(onAnswer).toBe(true);

		await page.unroute('**/api/v1/blast-radius-queries');
		await open(MOCK);
		let release = () => {};
		const held = new Promise<void>((done) => (release = done));
		await page.route('**/api/v1/blast-radius-queries', async (route) => {
			await held;
			await route.fallback();
		});
		await node(/^payments-api /).click();
		await arrived(MOCK, PAYMENTS);
		await page.keyboard.press('ControlOrMeta+k');
		await expect(page.getByRole('combobox')).toBeFocused();
		release();
		await expect(page.locator('[data-exposure-map]')).toHaveCount(1);
		await page.waitForTimeout(300);
		await expect(page.getByRole('combobox')).toBeFocused();
		await page.keyboard.press('Escape');
	});

	test('nine moves keep the last 8 steps; a new question with ⌘K starts a new trail', async () => {
		await open(MOCK);
		for (let at = 0; at < 9; at += 1) {
			const name = at % 2 === 0 ? /^payments-api 3\.4\.1, Software/ : /^log4j-core /;
			await node(name).click();
			await expect.poll(() => asked().at(-1)).toBe(at % 2 === 0 ? PAYMENTS : LOG4J);
			await focused(/Centre of the map/);
		}
		expect(asked()).toHaveLength(9);
		expect(asked()[0]).toBe(PAYMENTS);
		await expect(steps()).toHaveCount(9);
		const wide = await page.evaluate(
			() => document.documentElement.scrollWidth - document.documentElement.clientWidth
		);
		expect(wide).toBeLessThanOrEqual(0);
		await page.keyboard.press('ControlOrMeta+k');
		await page.getByRole('combobox').fill(CVE);
		await page.keyboard.press('Enter');
		await arrived(CVE);
		await expect(trail()).toHaveCount(0);
	});

	test('a step that is no question keeps the trail', async () => {
		await page.goto(`/exposure?q=place:prod&from=${MOCK}`);
		await expect(page.locator('[data-answer="not-a-question"]')).toBeVisible();
		await trail().getByRole('link', { name: 'Back' }).click();
		await expect(chosen()).toHaveCount(1);
	});

	test('with the single-key shortcuts off, Backspace does nothing and has no hint', async () => {
		await open(PAYMENTS, `&from=${MOCK}`);
		await expect(page.locator('[data-map-keys]')).toHaveText(/↵\s*Move the map\s*⌫\s*Back/);
		await page.route('**/api/v1/me/preferences', (route) =>
			route.fulfill({ json: { theme: 'light', single_key_shortcuts: false } })
		);
		await page.reload();
		await expect(page.locator('[data-map-keys]')).toHaveText(/↵\s*Move the map\s*$/);
		await page.keyboard.press('Backspace');
		await page.waitForTimeout(200);
		expect(asked()).toEqual([MOCK, PAYMENTS]);
	});
});

test('the inspector: one lime action, Show only this, and Esc unpins (AC 5)', async () => {
	await open(PAYMENTS, `&from=${MOCK}`);
	const lime = inspector().locator('a.bg-primary');
	await expect(lime).toHaveText(/Open software/);
	await expect(inspector()).toContainText('Findings');
	await expect(inspector()).toContainText('Click any node to move the map to it.');
	await expect(inspector()).toContainText('How we know: Syft');
	await node(/^log4j-core /).focus();
	await expect(inspector()).toContainText('Selected on the map');
	await expect(inspector()).toContainText('log4j-core');
	await page.keyboard.press('Escape');
	await focused(/Centre of the map/);
	expect(new URL(page.url()).searchParams.has('node')).toBe(false);
	// The palette keeps its own `Esc`.
	await node(/^log4j-core /).focus();
	await expect(page).toHaveURL(/node=/);
	await page.keyboard.press('ControlOrMeta+k');
	await expect(page.getByRole('dialog')).toBeVisible();
	await page.keyboard.press('Escape');
	await expect(page.getByRole('dialog')).toHaveCount(0);
	await expect(page).toHaveURL(/node=/);
	await focused(/^log4j-core /);
	await page.keyboard.press('Escape');
	await focused(/Centre of the map/);

	await inspector().getByRole('link', { name: 'Show only this' }).click();
	await arrived(PAYMENTS);
	await expect(trail()).toHaveCount(0);
	await expect(cameFrom()).toHaveCount(0);
	await expect(page.locator('[data-show-only]')).toHaveCount(0);
	// On an answer, Esc goes back to its first piece of software.
	await open(MOCK);
	await node(/^mailer /).focus();
	await page.keyboard.press('Escape');
	await focused(/^payments-api /);
});

test('the pointer shows the path of a node, and the inspector keeps the selected one', async () => {
	await open(MOCK);
	const path = () => page.locator('[data-map-edge][data-selected]').count();
	const before = await path();
	await node(new RegExp(`^${CVE}`)).hover();
	await expect.poll(path).toBeGreaterThan(before);
	await expect(inspector()).toContainText('payments-api');
	await page.locator('[data-query]').hover();
	await expect.poll(path).toBe(before);
});

test('copies that cannot be read leave one node, and Try again gives the names', async () => {
	server.noCopies = true;
	await page.goto(`/exposure?q=${PAYMENTS}`);
	await expect(footer().getByRole('alert')).toContainText(
		'The names of the copies could not be read',
		{
			timeout: 30_000
		}
	);
	await expect(node(/^4 copies, Copies/)).toHaveCount(1);
	server.noCopies = false;
	await page.evaluate(() => {
		document.querySelector('[data-map-pane]')?.setAttribute('data-same', '');
	});
	await footer().getByRole('button', { name: 'Try again' }).click();
	await expect(nodes('copies')).toHaveCount(4);
	// The map stayed while the names were read.
	await expect(page.locator('[data-same]')).toHaveCount(1);
	await expect(footer().getByRole('alert')).toHaveCount(0);
});

test('the ring of the centre comes in once, and not at all under reduced motion', async () => {
	const motion = () =>
		page.evaluate(() => (window as unknown as { seen: string[] }).seen.join(' '));
	await page.addInitScript(() => {
		const seen: string[] = [];
		Object.assign(window, { seen });
		document.addEventListener('animationstart', ({ target, animationName }) => {
			if (target instanceof Element && target.closest('[data-map-pane]')) seen.push(animationName);
		});
	});
	await open(MOCK);
	await node(/^payments-api /).click();
	await focused(/Centre of the map/);
	await expect.poll(motion).toBe('centre-ring');
	await page.keyboard.press('ArrowLeft');
	await page.keyboard.press('ArrowRight');
	await page.waitForTimeout(300);
	expect(await motion()).toBe('centre-ring');
	try {
		await page.emulateMedia({ reducedMotion: 'reduce' });
		await open(MOCK);
		await node(/^payments-api /).click();
		await focused(/Centre of the map/);
		await page.waitForTimeout(300);
		expect(await motion()).toBe('');
	} finally {
		await page.emulateMedia({ reducedMotion: null });
	}
});

const WCAG = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];
test('each centre passes axe in Light and Dark, and nothing scrolls sideways at 390px', async () => {
	const from = `&from=${encodeURIComponent(MOCK)}`;
	const states = [PAYMENTS, LOG4J, PLACE, `vulnerability:${CVE}`];
	for (const theme of ['light', 'dark'] as const) {
		await preferences(theme);
		for (const q of states) {
			await open(q, from);
			// The colours of the theme come in with a transition.
			await page.waitForFunction(() =>
				document.getAnimations().every((animation) => !(animation instanceof CSSTransition))
			);
			const { violations } = await new AxeBuilder({ page }).withTags(WCAG).analyze();
			expect(
				violations.map(
					({ id, nodes: at }) => `${id}: ${at.map(({ target }) => target).join(' | ')}`
				),
				`${theme} ${q}`
			).toEqual([]);
		}
	}
	try {
		await page.setViewportSize({ width: 390, height: 844 });
		for (const q of states) {
			await open(q, from);
			const overflow = await page.evaluate(
				() => document.documentElement.scrollWidth - document.documentElement.clientWidth
			);
			expect(overflow, q).toBeLessThanOrEqual(0);
		}
	} finally {
		await page.setViewportSize({ width: 1280, height: 800 });
	}
});
