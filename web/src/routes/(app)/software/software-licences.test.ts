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
/** What the licence policy says of a result with nothing against it. */
const CLEAN = { version: 1, violations: 0, warnings: 0 };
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
		[{ state: 'checked', unknown: 0, policy: CLEAN }, 'All licences are fine to use.'],
		[{ state: 'checked', unknown: 1, policy: CLEAN }, '1 package has no licence that we know.'],
		[
			{ state: 'checked', unknown: 1_203, policy: CLEAN },
			'1,203 packages have no licence that we know.'
		],
		// Story 7.3: "fine" needs a judgement by the current policy, and nothing that it finds.
		[{ state: 'checked', unknown: 0 }, 'Licences not checked against the policy yet.'],
		[{ state: 'checked', unknown: 3 }, 'Licences not checked against the policy yet.'],
		[
			{ state: 'checked', unknown: 0, policy: { ...CLEAN, violations: 1 } },
			'1 package is against the licence policy.'
		],
		[
			{ state: 'checked', unknown: 0, policy: { ...CLEAN, warnings: 2 } },
			'2 packages have a licence warning.'
		],
		[
			{ state: 'checked', unknown: 3, policy: { version: 1, violations: 2, warnings: 1 } },
			'2 packages are against the licence policy. 1 package has a licence warning. 3 packages have no licence that we know.'
		],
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
		expect(line({ state: 'checked', unknown: 0, policy: CLEAN }, none)).toBeUndefined();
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

describe('more than one result (Story 7.2, AC 3)', () => {
	const mit = [{ value: 'MIT', spdx: true }];
	const gpl = [{ value: 'GPL-3.0-only', spdx: true }];
	const IMAGE: Licences = {
		state: 'checked',
		source: 'image',
		unknown: 12,
		policy: CLEAN,
		not_in_sbom: {
			count: 2,
			items: [{ name: 'bundled', version: '1.0', type: 'npm', licenses: gpl }]
		},
		others: [
			{
				source: 'sbom',
				unknown: 0,
				policy: CLEAN,
				grant_version: '0.8.1',
				evaluated_at: '2026-12-07T11:00:00Z',
				differing: 12
			}
		]
	};
	const item = (more: Partial<PackageList['items'][number]>): PackageList['items'][number] => ({
		name: 'a',
		version: '1.0',
		type: 'npm',
		end_of_life: { status: 'unknown' },
		...more
	});
	const tab = (licenses: Licences, items: PackageList['items'] = [item({})]) => {
		const packages: PackageList = { items, page: { total: items.length } };
		const body = softwareView(auditor, {
			tab: 'packages',
			detail: { ...DETAIL, licenses },
			parts: { packages }
		});
		return section(body, 'data-software-detail').split('</nav>').slice(1).join('');
	};

	test('the Packages cell names the source of its line', () => {
		expect(line(IMAGE)).toBe('12 packages have no licence that we know. · From the image');
		const sbom: Licences = { state: 'checked', source: 'sbom', unknown: 0, policy: CLEAN };
		expect(line(sbom)).toBe('All licences are fine to use. · From the SBOM');
		// The image can have packages when the SBOM has none.
		const none = { package_count: 0, packages: { count: 0 } };
		expect(line(IMAGE, none)).toContain('From the image');
	});

	test('the tab has a line for each result, how many packages differ, and what only the image has', () => {
		const html = section(tab(IMAGE), 'data-licence-results');
		const lines = [...html.matchAll(/<p[^>]*data-licences=""[^>]*>([\s\S]*?)<\/p>/g)];
		expect(lines.map(([, inner]) => text(inner))).toEqual([
			'12 packages have no licence that we know. · From the image',
			'All licences are fine to use. · From the SBOM'
		]);
		expect(text(html)).toContain('12 packages have different licences in the two results.');
		expect(text(html)).toContain('2 packages are not in the SBOM.');
		expect(text(html)).toContain('The first 1:');
		expect(text(html)).toMatch(/bundled 1\.0 · npm GPL-3\.0-only/);
	});

	test('each result has what the policy says of it', () => {
		const others = IMAGE.others?.map((other) => ({
			...other,
			policy: { ...CLEAN, violations: 4 }
		}));
		const words = text(
			section(tab({ ...IMAGE, policy: undefined, others }), 'data-licence-results')
		);
		expect(words).toContain('Licences not checked against the policy yet. · From the image');
		expect(words).toContain('4 packages are against the licence policy. · From the SBOM');
	});

	test('a failed image reading keeps its reason beside the result of the SBOM', () => {
		const failed: Licences = {
			...FAILED,
			reason: 'Grant could not read the image and gave no reason',
			source: 'image',
			others: IMAGE.others?.map((other) => ({ ...other, differing: undefined }))
		};
		const words = text(section(tab(failed), 'data-licence-results'));
		expect(words).toContain(
			'gave no reason. Tried 2 times; trying again in 2 min. · From the image'
		);
		expect(words).toContain('All licences are fine to use. · From the SBOM');
		expect(words).not.toContain('different licences');
	});

	test('the result of the SBOM alone shows as before', () => {
		const html = tab({ state: 'checked', source: 'sbom', unknown: 0 }, [item({ licenses: mit })]);
		expect(html).not.toContain('data-licence-results');
		expect(html).not.toContain('data-licence-source');
	});

	/** The licences of the one package as words. */
	const shown = (more: Partial<PackageList['items'][number]>) => {
		const html = tab(IMAGE, [item(more)]);
		return text(html.split('data-package-licences')[1].split('data-pager')[0].split('</dl>')[0]);
	};
	const result = (source: 'image' | 'sbom', listed: boolean, licenses = mit) => ({
		source,
		listed,
		licenses: listed ? licenses : []
	});

	test('a package with equal results shows its licences one time', () => {
		const same = [result('image', true), result('sbom', true)];
		const words = shown({ licenses: mit, license_results: same });
		expect(words.match(/MIT/g)).toHaveLength(1);
		expect(words).not.toContain('From the');
	});

	test('else one labelled line for each source, and "Not listed" is never "No licence found"', () => {
		const differ = [result('image', true, gpl), result('sbom', true)];
		expect(shown({ licenses: gpl, license_results: differ })).toMatch(
			/From the image GPL-3\.0-only From the SBOM MIT/
		);
		const left = shown({ license_results: [result('image', false), result('sbom', true)] });
		expect(left).toMatch(/From the image Not listed From the SBOM MIT/);
		expect(left).not.toContain('No licence found');
		// Before the image is read, the result of the SBOM shows with its label.
		expect(shown({ license_results: [result('sbom', true)] })).toMatch(/From the SBOM MIT/);
	});
});

test('the detail polls while its licences are read or judged, not while a failure waits for its retry', () => {
	const reading = (licenses: Licences) => readingLicences({ licenses });
	expect(reading({ state: 'waiting' })).toBe(true);
	expect(reading({ ...FAILED, next_attempt_at: undefined })).toBe(true);
	expect(reading(FAILED)).toBe(false);
	expect(reading({ state: 'checked', unknown: 0 })).toBe(true);
	expect(reading({ state: 'checked', unknown: 0, policy: CLEAN })).toBe(false);
	expect(reading({ state: 'not_checked' })).toBe(false);
});
