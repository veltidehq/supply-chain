// Shared fixtures of the export tests: one stored export with what a test changes.
import { VIEW_WORDS } from '$lib/messages/exports';
import type { Export } from './exports';

export const exportOf = (more: Partial<Export> = {}): Export => ({
	id: '019c0000-0000-7000-8000-000000000001',
	view: 'exposure',
	format: 'csv',
	title: `${VIEW_WORDS.exposure}: log4j-core 2.17.0`,
	query: 'log4j-core@2.17.0',
	answered_at: '2026-11-06T09:00:00Z',
	rows: 14,
	caveats: ['two of 14 pieces of software are not scanned yet.'],
	created_at: '2026-11-06T09:05:00Z',
	created_by: 'priya',
	size: 1_402,
	digest: `sha256:${'9f2c41ab'.repeat(8)}`,
	entry_id: '019c0000-0000-7000-8000-000000000002',
	...more
});
