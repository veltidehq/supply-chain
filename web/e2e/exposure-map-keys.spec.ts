// Story 6.4 (UX-DR7, UX-DR34): the keys, the zoom and the view of the Exposure map, without motion; axe in both themes and no horizontal scroll at 390 px. Every answer is a stub.
import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';
import {
	allInside,
	chosen,
	focused,
	inspector,
	node,
	nodes,
	onTheMap,
	open,
	page,
	preferences,
	reading,
	scale,
	tiers,
	transform
} from './exposure-map-page';
import { CVE, DEEP, DIGEST, MANY, MOCK, server, software } from './exposure-server';

onTheMap();

test.describe('keys and views (AC 4)', () => {
	test('Tab goes tier by tier, arrows follow the lines, and the inspector follows the focus', async () => {
		await open(MOCK);
		await nodes('vulnerability').focus();
		await focused(/^CVE-2021-44228, Vulnerability, Critical, actively exploited, CVSS 9\.8$/);
		await expect(inspector()).toContainText('Selected on the map');
		await page.keyboard.press('Tab');
		await focused(/^logging-shim 1\.4\.2, Package, in 2 pieces of software, deployed$/);
		await page.keyboard.press('ArrowDown');
		await focused(/^log4j-core 2\.17\.0, Package/);
		await expect(inspector()).toContainText('Software with it');
		await page.keyboard.press('ArrowRight');
		await focused(/, Software, deployed, /);
		await page.keyboard.press('ArrowRight');
		await focused(/, Where it runs, deployed, /);
		await expect(inspector()).toContainText('Workload');
		await page.keyboard.press('ArrowLeft');
		await focused(/, Software, deployed, /);
		// Down to the last one, which the pane does not show at first.
		for (let at = 0; at < 14; at += 1) await page.keyboard.press('ArrowDown');
		await focused(/^batch-import 3\.4\.1, Software, not deployed, Last deployed 12 days ago$/);
		await expect(inspector()).toContainText('batch-import');
	});

	test('a key that is faster than the URL leaves the focus and the selection on one node', async () => {
		await open(MOCK);
		await node(/^checkout-web /).focus();
		await focused(/^checkout-web /);
		for (const key of ['ArrowDown', 'ArrowUp', 'ArrowDown', 'ArrowUp', 'ArrowUp'])
			await page.keyboard.press(key);
		await focused(/^payments-api /);
		await expect(inspector()).toContainText('payments-api');
	});

	test('a package says that nobody knows yet if it is deployed (Story 6.8)', async () => {
		await open(DEEP);
		await expect(node(/^openssl 3\.0\.7, Package, .*, deployed$/)).toBeVisible();
		await expect(
			node(/^openssl 3\.0\.8, Package, .*, Not known yet if it is deployed$/)
		).toBeVisible();
	});

	test('a screen reader hears the node that is selected, not the software', async () => {
		await open(MOCK);
		await node(/^log4j-core /).focus();
		await expect(page.locator('[role="status"][aria-atomic="true"]')).toContainText(
			'log4j-core 2.17.0'
		);
	});

	test('+ and − zoom while a node has the focus, and the footer has both and Fit', async () => {
		await open(MOCK);
		const first = await scale();
		await nodes('software').first().focus();
		await page.keyboard.press('+');
		await expect.poll(scale).toBeCloseTo(first * 1.25);
		await page.keyboard.press('-');
		await expect.poll(scale).toBeCloseTo(first);
		const zoom = page.getByRole('group', { name: 'Zoom' });
		await zoom.getByRole('button', { name: 'Zoom in' }).click();
		await expect.poll(scale).toBeCloseTo(first * 1.25);
		await zoom.getByRole('button', { name: 'Zoom out' }).click();
		await expect.poll(scale).toBeCloseTo(first);
		await zoom.getByRole('button', { name: 'Zoom in' }).click();
		await expect.poll(scale).toBeCloseTo(first * 1.25);
		await zoom.getByRole('button', { name: 'Fit' }).click();
		await expect.poll(allInside).toBe(true);
	});

	test('drag moves the map with its tier names, and the wheel scrolls the page', async () => {
		await open(MOCK);
		const pane = await page.locator('[data-map-pane]').boundingBox();
		if (!pane) throw new Error('no pane');
		const [x, y] = [pane.x + 60, pane.y + 60];
		const name = async () => (await tiers().first().boundingBox())?.x ?? 0;
		const before = await name();
		await page.mouse.move(x, y);
		await page.mouse.down();
		await page.mouse.move(x + 50, y + 30, { steps: 5 });
		await page.mouse.up();
		expect((await name()) - before).toBeCloseTo(50, 0);
		const zoom = await scale();
		await page.mouse.wheel(0, 200);
		await expect.poll(() => page.evaluate(() => window.scrollY)).toBeGreaterThan(0);
		expect(await scale()).toBe(zoom);
	});

	test('the map stays where the reader put it: after a resize, and under the pointer', async () => {
		// The copies of the centre are only selected, so a click on one does not move the map away.
		await open('place:prod-eu-west/payments/workload/wide');
		const pane = await page.locator('[data-map-pane]').boundingBox();
		if (!pane) throw new Error('no pane');
		await page.mouse.move(pane.x + 60, pane.y + 60);
		await page.mouse.down();
		await page.mouse.move(pane.x + 60, pane.y + 12, { steps: 5 });
		await page.mouse.up();
		const moved = await transform();
		const cut = await page.locator('[data-map-pane]').evaluate((element) => {
			const { bottom } = element.getBoundingClientRect();
			const all = [...element.querySelectorAll<HTMLElement>('[data-tier="copies"]')];
			return all.findIndex((one) => {
				const box = one.getBoundingClientRect();
				return box.top < bottom - 15 && box.bottom > bottom;
			});
		});
		expect(cut).toBeGreaterThan(0);
		await nodes('copies')
			.nth(cut)
			.click({ position: { x: 18, y: 8 } });
		await expect(nodes('copies').nth(cut)).toHaveAttribute('aria-current', 'true');
		expect(await transform()).toBe(moved);
		try {
			await page.setViewportSize({ width: 1500, height: 800 });
			await page.waitForTimeout(200);
			expect(await transform()).toBe(moved);
		} finally {
			await page.setViewportSize({ width: 1280, height: 800 });
		}
	});

	test('Graph and Table keep the answer and the selection', async () => {
		await open(MOCK);
		await node(/^checkout-web /).focus();
		await expect(page).toHaveURL(new RegExp(`software=${software(2)}$`));
		await reading('Table');
		await expect(page.locator('[data-exposure-map]')).toHaveCount(0);
		await expect(page.locator('[data-exposure-row] [aria-current]')).toHaveText('checkout-web');
		await reading('Graph');
		await expect(chosen()).toHaveAttribute('aria-label', /^checkout-web /);
		// A node that is no software comes back too, and the link to it can be shared.
		await node(/^log4j-core /).focus();
		await reading('Table');
		await expect(page.locator('[data-exposure-row] [aria-current]')).toHaveText(
			'log4j-core 2.17.0'
		);
		await reading('Graph');
		await expect(chosen()).toHaveAttribute('aria-label', /^log4j-core /);
		await page.reload();
		await expect(chosen()).toHaveAttribute('aria-label', /^log4j-core /);
		await expect(page.getByRole('application')).toHaveAccessibleName(
			/^14 pieces of software have it\. .*Selected: log4j-core 2\.17\.0, Package/
		);
		expect(server.calls.filter((call) => call.startsWith('ask'))).toHaveLength(2);
	});

	test('nothing on the map moves by itself', async () => {
		// Before the page, so that a motion at the start of the map is seen too.
		await page.addInitScript(() => {
			const seen: string[] = [];
			Object.assign(window, { seen });
			for (const kind of ['transitionrun', 'animationstart'])
				document.addEventListener(kind, ({ target, type }) => {
					if (target instanceof Element && target.closest('[data-map-pane], [data-map-tiers]'))
						seen.push(type);
				});
		});
		await open(MOCK);
		await nodes('package').first().focus();
		await page.keyboard.press('ArrowRight');
		await page.keyboard.press('+');
		// The view is at its end two frames after the button.
		const soon = await page.getByRole('button', { name: 'Fit' }).evaluate(async (button) => {
			(button as HTMLElement).click();
			for (let at = 0; at < 2; at += 1) await new Promise(requestAnimationFrame);
			const view = document.querySelector('.svelte-flow__viewport');
			return view && getComputedStyle(view).transform;
		});
		await page.waitForTimeout(300);
		expect(await transform()).toBe(soon);
		expect(await page.evaluate(() => (window as unknown as { seen: string[] }).seen)).toEqual([]);
	});
});

const WCAG = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];
test('the map passes axe in Light and Dark, and nothing scrolls sideways at 390px', async () => {
	const states = [
		[MOCK, ''],
		[MANY, '&node=more%3Adeployed'],
		[MOCK, `&node=${encodeURIComponent(`vulnerability:${CVE}`)}`],
		[DIGEST, '']
	];
	for (const theme of ['light', 'dark'] as const) {
		await preferences(theme);
		for (const [q, more] of states) {
			await open(q, more);
			await expect(page.locator('html')).toHaveClass(
				theme === 'dark' ? /\bdark\b/ : /^(?!.*\bdark\b)/
			);
			await page.waitForFunction(() =>
				document.getAnimations().every((animation) => !(animation instanceof CSSTransition))
			);
			const { violations } = await new AxeBuilder({ page }).withTags(WCAG).analyze();
			expect(
				violations.map(
					({ id, nodes: found }) => `${id}: ${found.map(({ target }) => target).join(' | ')}`
				),
				`${theme} ${q} ${more}`
			).toEqual([]);
		}
	}
	try {
		await page.setViewportSize({ width: 390, height: 844 });
		for (const [q, more] of states) {
			await open(q, more);
			const overflow = await page.evaluate(
				() => document.documentElement.scrollWidth - document.documentElement.clientWidth
			);
			expect(overflow, q).toBeLessThanOrEqual(0);
		}
		// The centre is open as any other node is: the list stays away.
		await open(DIGEST);
		await node(/^CVE-2020-9488/).focus();
		await expect(page.locator('[data-exposure-list]')).toBeHidden();
		await nodes('software').focus();
		await focused(/Centre of the map/);
		await expect(page.locator('[data-exposure-list]')).toBeHidden();
	} finally {
		await page.setViewportSize({ width: 1280, height: 800 });
	}
});
