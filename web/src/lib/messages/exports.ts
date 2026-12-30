// The message catalogue, exports part (EXPERIENCE Reports → Exports, UX-DR41, UX-DR45): the Export row of Exposure, Findings and Software, and the group Exports of Reports.
import type { components } from '$lib/api/schema';
import { shell } from './catalogue';
import { number } from './home';

type Schemas = components['schemas'];

const rows = (count: number): string => `${number(count)} ${count === 1 ? 'row' : 'rows'}`;

export const FORMAT_WORDS: Record<Schemas['ExportFormat'], string> = {
	csv: 'CSV',
	json: 'JSON',
	pdf: 'PDF'
};
export const VIEW_WORDS: Record<Schemas['ExportView'], string> = {
	exposure: shell.exposure,
	findings: shell.issues,
	software: shell.software
};
export const PAPER_WORDS: Record<Schemas['ExportPaper'], string> = {
	a4: 'A4',
	us_letter: 'US Letter'
};

/** Of 1,000 each. */
export const SIZE_UNITS = ['B', 'KB', 'MB', 'GB'] as const;

/** The Export row. */
export const exporting = {
	title: 'Export this view',
	format: 'Format',
	paper: 'Paper size',
	export: 'Export',
	report: 'Audit report for this answer',
	running: 'Exporting…',
	/** The palette actions: "Export this view as CSV". */
	action: (format: string): string => `Export this view as ${format}`,
	done: (count: number): string => `Exported ${rows(count)}.`,
	kept: 'The file is kept in Reports.',
	notMade: (reason: string): string => `The export wasn’t made: ${reason}`,
	/** No answer came, so the server can have stored it. */
	notKnown: (reason: string): string =>
		`We can’t tell if the export was made: ${reason} Look in Reports before you try again.`,
	notDownloaded: (reason: string): string =>
		`The export is kept in Reports, but the download failed: ${reason}`,
	/** A failure that came after a change of the order or the filters. */
	before: (failure: string): string => `${failure} This is about the view before it changed.`,
	tooOld: 'This answer was too old to export, so we asked again. Check it, then export it.',
	/** The page had a newer answer already. */
	tooOldNewer: 'That answer was too old to export. The one here is newer. Check it, then export it.'
} as const;

/** Reports → Exports. */
export const exported = {
	groups: 'Groups of reports',
	title: 'Exports',
	none: 'No exports yet. Make one from Exposure, Findings or Software with Export.',
	kept: 'Exports are kept for at least 24 months. Make a new one from Exposure, Findings or Software with Export.',
	neverEdited: 'Exports are never edited or removed.',
	rows,
	from: (view: string): string => `from ${view}`,
	gone: 'This export does not exist.',
	download: 'Download',
	downloading: 'Downloading…',
	notDownloaded: (reason: string): string => `The file wasn’t downloaded: ${reason}`,
	changed:
		'the stored file does not match its fingerprint, so it is not given out. Its record stays.',
	file: 'File',
	made: 'Made',
	/** "priya · 6 Nov 2026, 09:05 GMT" */
	madeBy: (name: string, at: string): string => `${name} · ${at}`,
	answered: 'Answered',
	fromTerm: 'From',
	openView: 'Open this view now',
	fingerprint: 'Fingerprint of the file',
	copyFingerprint: 'Copy the fingerprint of the file',
	notCovered: 'What it does not cover',
	noCaveats: 'The view had no caveat.',
	seeEntry: 'See its entry in the audit trail'
} as const;
