// Story 7.1 (AC 4, AC 5): the licence line of the Packages cell, the markers of the Packages tab, and a failure with its reason and retry, never "no licence".
import { afterAll, beforeAll, describe, expect, test, vi } from 'vitest';
import { text } from '$lib/design/rendered';
import { readingLicences } from '$lib/software/licences';
import type { ArtifactDetail, PackageList } from '$lib/software/software';
import { AS_OF, auditor, section } from '../home-fixtures';
import { DETAIL, softwareView } from './software-fixtures';

beforeAll(() => {
	vi.useFakeTimers({ toFake: ['Date'], now: Date.parse(AS_OF) });
});
afterAll(() => {
	vi.useRealTimers();
});

type Licences = ArtifactDetail['licenses'];
const FAILED: Licences = {
	state: 'failed',
	reason: 'Grant left out 2 of the 14 packages of the SBOM',
	failed_at: '2026-12-07T11:58:00Z',
	attempt: 2,
	next_attempt_at: '2026-12-07T12:02:00Z'
};
const FAILED_WORDS =
	'Couldn’t read the licences: Grant left out 2 of the 14 packages of the SBOM. Tried 2 times; trying again in 2 min.';

/** The licence line of the Packages cell; none when it has none. */
function line(licenses: Licences, more: Partial<ArtifactDetail> = {}): string | undefined {
	const body = softwareView(auditor, { detail: { ...DETAIL, ...more, licenses } });
	const cell = section(body, 'data-packages').split('</section>')[0];
	return cell.includes('data-licences')
		? text(section(cell, 'data-licences').split('</p>')[0])
		: undefined;
}

describe('the Packages cell', () => {
	test.each<[Licences, string]>([
		[{ state: 'checked', unknown: 0 }, 'All licences are fine to use.'],
		[{ state: 'checked', unknown: 1 }, '1 package has no licence that we know.'],
		[{ state: 'checked', unknown: 1_203 }, '1,203 packages have no licence that we know.'],
		[{ state: 'waiting' }, 'Licences not read yet.'],
		[FAILED, FAILED_WORDS],
		[
			{ ...FAILED, attempt: undefined, next_attempt_at: undefined },
			'Couldn’t read the licences: Grant left out 2 of the 14 packages of the SBOM. Trying again soon.'
		]
	])('%o reads "%s"', (licenses, words) => {
		expect(line(licenses)).toBe(words);
	});

	test('no line without packages or without an SBOM', () => {
		const none = { package_count: 0, packages: { count: 0 } };
		expect(line({ state: 'checked', unknown: 0 }, none)).toBeUndefined();
		expect(line({ state: 'not_checked' }, { package_count: undefined })).toBeUndefined();
	});
});

describe('the Packages tab', () => {
	const one = (name: string, licenses?: string[]): PackageList['items'][number] => ({
		name,
		version: '1.0',
		type: 'npm',
		end_of_life: { status: 'unknown' },
		licenses: licenses?.map((value) => ({ value, spdx: value !== 'Expat' }))
	});
	const tab = (items: PackageList['items'], licenses: Licences = DETAIL.licenses) => {
		const packages: PackageList = { items, page: { total: items.length } };
		const body = softwareView(auditor, {
			tab: 'packages',
			detail: { ...DETAIL, licenses },
			parts: { packages }
		});
		return section(body, 'data-software-detail').split('</nav>').slice(1).join('');
	};

	test('each licence has the scale icon and text-2, and no severity colour', () => {
		const html = tab([one('a', ['MPL-2.0 AND MIT']), one('b', ['Expat'])]);
		const markers = [
			...html.matchAll(/<span class="([^"]*)" data-licence="">([\s\S]*?)<\/span>\s*<!/g)
		];
		expect(html.match(/data-licence=""/g)).toHaveLength(2);
		expect(html.match(/lucide-scale/g)).toHaveLength(2);
		for (const [, classes] of markers) expect(classes.split(' ')).toContain('text-text-2');
		expect(text(html)).toContain('MPL-2.0 AND MIT');
		expect(text(html)).toContain('Expat');
		expect(html.replace(/<nav[\s\S]*/, '')).not.toMatch(
			/\b(?:text|bg)-(?:clay|amber|red|crimson|critical|high|medium|low)\b|data-severity/
		);
	});

	test('a package without a licence says so; before the licences are read, nothing is said of a package', () => {
		expect(text(tab([one('a', [])]))).toContain('No licence found');
		const waiting = text(tab([one('a')], { state: 'waiting' }));
		expect(waiting).toContain('Licences not read yet.');
		const failed = text(tab([one('a')], FAILED));
		expect(failed).toContain(FAILED_WORDS);
		for (const words of [waiting, failed]) expect(words).not.toContain('No licence found');
	});

	test('more than 3 licences show 3 and the rest behind a click; a long text is one line until then', () => {
		const html = tab([one('a', ['L1', 'L2', 'L3', 'L4', 'L5'])]);
		const [shown, rest] = section(html, 'data-package-licences').split('<details');
		expect(text(shown)).toMatch(/L1 L2 L3$/);
		expect(rest).toMatch(/<summary[^>]*>2 more licences<\/summary>/);
		expect(text(rest)).toContain('L4 L5');
		const long = 'x'.repeat(5_000);
		const clamped = section(tab([one('a', [long])]), 'data-licence=""');
		expect(clamped).toMatch(new RegExp(`<summary class="[^"]*line-clamp-1[^"]*">\\s*${long}`));
	});
});

test('the detail polls while its licences are read, not while a failure waits for its retry', () => {
	const reading = (licenses: Licences) => readingLicences({ licenses });
	expect(reading({ state: 'waiting' })).toBe(true);
	expect(reading({ ...FAILED, next_attempt_at: undefined })).toBe(true);
	expect(reading(FAILED)).toBe(false);
	expect(reading({ state: 'checked', unknown: 0 })).toBe(false);
	expect(reading({ state: 'not_checked' })).toBe(false);
});
