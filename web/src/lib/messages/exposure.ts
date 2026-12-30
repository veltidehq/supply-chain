// The message catalogue, Exposure part (EXPERIENCE Exposure, UX-DR23, UX-DR40): the question, the answer in words, the states without an answer, the table, the inspector and the summary on Home and Findings. A `**` marks a number that stands out.
import { number, pieces } from './home';
import { GROUP_WORDS, issues, type Severity, type SeverityGroup } from './issues';

const plural = (count: number, one: string, many: string) =>
	`${number(count)} ${count === 1 ? one : many}`;
const strong = (count: number, one: string, many: string) =>
	`**${number(count)}** ${count === 1 ? one : many}`;
const list = (names: string[], shown: number): string => {
	const rest = names.length - shown;
	return rest > 0
		? `${names.slice(0, shown).join(', ')} and ${number(rest)} more`
		: names.join(', ');
};

export const NO_AGENT = 'We don’t know where it runs: no cluster agent has reported yet.';

export const exposure = {
	where: (subject: string): string => `Where are we exposed to ${subject}?`,
	inside: (subject: string): string => `What is in ${subject}, and where does it run?`,
	runsThere: (place: string): string => `What runs in ${place}?`,
	/** The summary line without a question. */
	purpose: 'Which software has it, and where does it run?',
	queryLabel: 'Change the question',
	ask: 'Ask a question',
	vulnerability: 'Vulnerability',
	reading: 'How to read the answer',
	graph: 'Graph',
	table: 'Table',

	/** No question, and text that is not one. */
	prompt: 'Ask about a vulnerability, a package or a fingerprint.',
	examples: ['CVE-2026-23012', 'log4j-core@2.17.0', 'sha256:…'],
	asking: 'Checking which software has it…',
	askingInside: 'Checking what is in it…',
	askingThere: 'Checking what runs there…',

	/** Still running (UX-DR32): "Checking — 1,204 of 3,000 pieces of software so far". */
	checking: (done: number, total: number): string =>
		`Checking — ${number(done)} of ${pieces(total)} so far`,

	/** UX-DR40: an ID that the vulnerability data does not know is never a zero. */
	noData: (id: string): string => `Supply Chain has no data for ${id} yet.`,
	dataUpdated: (age: string): string => `Vulnerability data updated ${age}.`,
	noDataYet: (id: string): string =>
		`There is no vulnerability data yet, so nothing is known about ${id}.`,
	checkAgain: 'Check again',
	failed: 'This question has no answer.',

	/** "14 pieces of software have it. 9 are deployed, 5 are not deployed." */
	haveIt: (count: number): string =>
		`${strong(count, 'piece of software has it', 'pieces of software have it')}.`,
	split: (deployed: number, not: number): string => {
		if (deployed + not === 1) return deployed ? 'It is deployed.' : 'It is not deployed.';
		if (not === 0) return 'All are deployed.';
		if (deployed === 0) return 'None is deployed.';
		return `${strong(deployed, 'is', 'are')} deployed, ${strong(not, 'is', 'are')} not deployed.`;
	},
	/** The coverage-scoped zero. */
	nobody: (checked: number, percent: number): string =>
		`No software has it — across the ${pieces(checked)} we’ve checked (${percent}%).`,
	/** After the zero of an advisory that names several vulnerabilities; the caveat has their IDs. */
	advisoryOnly:
		'But this ID names other vulnerabilities, which this answer does not cover. See them below.',
	noSuchPackage: 'No software has a package with this name. Check the spelling.',
	otherVersions: (versions: string): string =>
		`Your software has this package only in other versions: ${versions}.`,
	nothingChecked: 'We haven’t checked any software yet, so we can’t say if any has it.',

	/** A fingerprint: "payments-api 3.4.1 has 2 open findings. It runs in 1 place, with 4 copies." */
	openFindings: (name: string, count: number): string =>
		count === 0
			? `${name} has no open findings.`
			: `${name} has ${strong(count, 'open finding', 'open findings')}.`,
	findingsUnknown: (name: string): string =>
		`${name} isn’t checked, so its findings are unknown, not absent.`,
	runs: (places: number, copies: number): string =>
		`It runs in ${strong(places, 'place', 'places')}, with ${strong(copies, 'copy', 'copies')}.`,
	notDeployed: 'It is not deployed.',
	fromPackages: (names: string[]): string =>
		`The findings come from ${plural(names.length, 'package', 'packages')}: ${list(names, 3)}.`,
	alsoIn: (names: string[]): string => `The same fingerprint is also in ${list(names, 3)}.`,
	unknownFingerprint: (count: number): string =>
		`No software we know has this fingerprint — across the ${pieces(count)} in your sources.`,
	runsUnmatched: (places: number): string =>
		`It runs in ${plural(places, 'place', 'places')}, but we can’t match it to any source, so its findings are unknown, not absent.`,
	runsNowhere: 'No connected cluster runs it now.',

	/** A place: "1 piece of software runs there, with 4 copies. It has 2 open findings." */
	runThere: (count: number, copies: number): string =>
		`${strong(count, 'piece of software runs there', 'pieces of software run there')}, with ${strong(copies, 'copy', 'copies')}.`,
	nothingThere: 'We know no software that runs there now.',
	findingsThere: (one: boolean, findings: number): string =>
		`${one ? 'It has' : 'They have'} ${findings === 0 ? 'no open findings' : strong(findings, 'open finding', 'open findings')}.`,
	/** After the findings of the software there that is checked. */
	moreThere: 'Not all of it is checked, so there can be more.',
	unknownThere: (one: boolean): string =>
		`${one ? 'It isn’t' : 'Not all of it is'} checked, so its findings are unknown, not absent.`,

	/** The meta line. */
	exploitedOf: (count: number, of: number): string =>
		`${issues.exploited} ${number(count)} of ${number(of)}`,
	/** Before the highest severity of several exploited findings, "up to Critical"; Not rated yet is no limit. */
	upTo: (severity: Severity, count: number): string =>
		count > 1 && severity !== 'unrated' ? 'up to ' : '',
	severityCount: (group: SeverityGroup, count: number): string =>
		`${GROUP_WORDS[group]} ${number(count)}`,
	cvss: (score: number): string => `CVSS ${score.toFixed(1)}`,
	answered: (age: string): string => `Answered ${age}`,

	/** Unchecked software (UX-DR15). */
	notListed: (count: number): string => `${number(count)} not checked yet, not listed`,
	gap: (map: boolean): string =>
		`We haven’t looked inside them, so we can’t say either way. They’re not ${map ? 'on the map' : 'in this list'}.`,
	covers: (unchecked: number, checked: number, map: boolean): string =>
		`${plural(unchecked, 'piece of software hasn’t', 'pieces of software haven’t')} been checked yet and ${unchecked === 1 ? 'isn’t' : 'aren’t'} ${map ? 'on the map' : 'listed'}. This answer covers the ${number(checked)} we have checked.`,
	howWeKnow: 'How we know',

	/** The list and the table. */
	softwareGroup: 'Software',
	whereUnknown: 'We don’t know where it runs',
	columns: {
		name: 'Software',
		version: 'Version',
		deployed: 'Deployed?',
		place: 'Where it runs',
		copies: 'Copies',
		severity: 'Severity',
		review: 'Review'
	},
	finding: 'Finding',
	package: 'Package',
	yes: 'Yes',
	no: 'No',
	notKnown: 'Not known',
	/** Software that was not read, or that is not checked, decides it. */
	notKnownYet: 'Not known yet',
	morePlaces: (place: string, more: number): string =>
		more === 0 ? place : `${place} and ${number(more)} more`,
	noFindings: 'No known findings',
	/** "2 of 5 not reviewed yet", "All 5 reviewed" */
	notReviewed: (waiting: number, of: number): string =>
		`${number(waiting)} of ${number(of)} not reviewed yet`,
	allReviewed: (count: number): string => `All ${number(count)} reviewed`,
	noRows: 'No findings in it.',
	/** Under the software of an answer about a package. */
	noneChecked: 'No known findings in the software that is checked.',
	pagesOfFindings: 'Pages of findings',
	/** Under a heading whose rows are not on this page. */
	onLaterPages: 'They are on the next pages.',
	next: 'Next row',
	previous: 'Previous row',

	/** The inspector. */
	howItGotIt: 'How it got it',
	placesMore: (count: number): string => plural(count, 'more place', 'more places'),
	showPlaces: (count: number): string => `Show ${plural(count, 'more place', 'more places')}`,
	morePackages: (count: number): string => plural(count, 'more package', 'more packages'),
	findings: 'Findings',
	/** "2 open: 1 Critical, 1 Low" */
	openBySeverity: (count: number, severities: string[]): string =>
		`${number(count)} open: ${severities.join(', ')}`,
	findingsMore: (count: number): string => plural(count, 'more finding', 'more findings'),
	openFindingsShort: (count: number): string => plural(count, 'finding', 'findings'),
	theFixFailed: 'The fix could not be read.',
	openSoftware: 'Open software',

	/** The Exposure tab and Home's cell. */
	summary: (places: number, deployed: number | undefined): string => {
		const have = plural(places, 'piece of software has it', 'pieces of software have it');
		return deployed === undefined
			? `${have}.`
			: `${have}: ${number(deployed)} deployed, ${number(places - deployed)} not deployed.`;
	},
	show: 'Show',
	all: 'All',
	deployed: 'Deployed',
	notDeployedFilter: 'Not deployed',
	noneHere: (deployed: boolean): string => (deployed ? 'None is deployed.' : 'All are deployed.'),
	open: 'Open Exposure',
	see: 'See exposure',
	seeAll: (count: number): string =>
		count === 1 ? 'See it on the map' : `See all ${number(count)} on the map`
} as const;

/** The palette's server results (UX-DR6). */
export const lookup = {
	searching: 'Searching findings…',
	searchingSoftware: 'Searching software…',
	searchFailed: (reason: string): string => `The findings could not be searched: ${reason}`,
	softwareFailed: (reason: string): string => `The software could not be searched: ${reason}`
} as const;

/** `text` in parts, those between `**` standing out. */
export const emphasis = (text: string): { text: string; strong: boolean }[] =>
	text
		.split('**')
		.map((part, at) => ({ text: part, strong: at % 2 === 1 }))
		.filter((part) => part.text !== '');
