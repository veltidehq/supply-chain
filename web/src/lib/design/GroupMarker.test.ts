// Story 6.9 (DESIGN.md Group heading): the marker of each finding group; Actively exploited is the pulse icon in clay, and in a heading its words have the text colour.
import { render } from 'svelte/server';
import { expect, test } from 'vitest';
import type { SeverityGroup } from '$lib/messages/issues';
import GroupMarker from './GroupMarker.svelte';
import { text } from './rendered';

const marker = (group: SeverityGroup, heading = false) =>
	render(GroupMarker, { props: { group, heading } }).body;
const outer = (html: string) => html.match(/<span class="([^"]*)"/)?.[1].split(' ') ?? [];

test('Actively exploited has its words and the pulse icon in clay, the words in text colour in a heading', () => {
	const row = marker('exploited');
	expect(text(row)).toBe('Actively exploited');
	expect(outer(row)).toContain('text-clay');
	const heading = marker('exploited', true);
	expect(outer(heading)).toContain('text-text');
	expect(heading).toMatch(/lucide-activity[^"]*\btext-clay\b[^"]*"[^>]*aria-hidden="true"/);
	expect(heading).not.toContain('data-severity');
});

test('Licences has the scale icon, and a severity its own marker', () => {
	expect(text(marker('licence'))).toBe('Licences');
	expect(marker('licence')).toContain('lucide-scale');
	expect(marker('high')).toContain('data-severity="high"');
	expect(text(marker('unrated', true))).toBe('Not rated yet');
});
