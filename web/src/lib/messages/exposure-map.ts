// The message catalogue, map part of Exposure (EXPERIENCE "First version of the map", UX-DR23): the tiers, the words of a node, the legend, the zoom and the inspector of a node.
import { number } from './home';
import { GROUP_WORDS, type SeverityGroup } from './issues';
import { software } from './software';

const plural = (count: number, one: string, many: string): string =>
	`${number(count)} ${count === 1 ? one : many}`;

export const exposureMap = {
	tiers: {
		vulnerability: 'Vulnerability',
		package: 'Package',
		software: 'Software',
		place: 'Where it runs',
		copies: 'Copies'
	},
	/** The tiers of the map of a fingerprint. */
	inside: { vulnerability: 'Vulnerabilities', package: 'Packages' },
	/** "Package · 2" */
	tier: (label: string, count?: number): string =>
		count === undefined ? label : `${label} · ${number(count)}`,

	inSoftware: (count: number): string => `in ${number(count)}`,
	inSoftwareLabel: (count: number): string =>
		`in ${plural(count, 'piece of software', 'pieces of software')}`,
	copies: (count: number): string => plural(count, 'copy', 'copies'),
	more: (count: number): string => `${number(count)} more`,
	/** "1 Critical" */
	severity: (group: SeverityGroup, count: number): string =>
		`${number(count)} ${GROUP_WORDS[group]}`,
	packages: (count: number): string => plural(count, 'package', 'packages'),
	deployed: software.deployedGroup,
	notDeployed: software.notDeployedGroup,
	deployedState: 'deployed',
	notDeployedState: 'not deployed',
	exploitedState: 'actively exploited',
	centre: 'Centre of the map',

	/** The accessible name of the map: what the answer says, then the selected node. */
	label: (answer: string, selected?: string): string =>
		selected ? `${answer} Selected: ${selected}.` : answer,

	/** The footer. */
	legend: 'Legend',
	selected: 'Selected',
	/** The clay circles of the map: of its one vulnerability, or of each kind that it has. */
	vulnerability: (one: boolean): string => (one ? 'The vulnerability' : 'Vulnerability'),
	vulnerabilityExploited: (one: boolean): string =>
		one ? 'The vulnerability, actively exploited' : 'Vulnerability, actively exploited',
	zoom: 'Zoom',
	zoomIn: 'Zoom in',
	zoomOut: 'Zoom out',
	fit: 'Fit',
	notOnMap: (count: number): string =>
		`${plural(count, 'piece of software hasn’t', 'pieces of software haven’t')} been checked yet and ${count === 1 ? 'isn’t' : 'aren’t'} on the map.`,
	grouped: (shown: number, rest: number): string =>
		`Showing the ${plural(shown, 'package', 'packages')} with findings. The other ${number(rest)} ${rest === 1 ? 'has' : 'have'} none and ${rest === 1 ? 'sits' : 'sit'} in one group; Packages in Software lists them all.`,
	openFailed: (reason: string): string => `The rest could not be read: ${reason}`,

	/** The inspector. */
	selectedOnMap: 'Selected on the map',
	cluster: 'Cluster',
	namespace: 'Namespace',
	workload: 'Workload',
	type: 'Type',
	cvss: 'CVSS',
	softwareWithIt: 'Software with it',
	softwareThere: 'Software there',
	/** "payments-api (Deployment)": two kinds can have one name. */
	workloadOf: (name: string, kind: string): string => `${name} (${kind})`,
	onlyFindings: (read: number, total: number): string =>
		`From the first ${number(read)} of the ${number(total)} findings of this answer.`,
	onlyDrawn:
		'Only the software on the map is counted here. Open “more” in Software to see the rest.',
	hidden: {
		vulnerabilities: 'Vulnerabilities of the answer that are not on the map yet.',
		packages: 'Packages of the answer that are not on the map yet.',
		deployed: 'Deployed software of the answer that is not on the map yet.',
		not_deployed: 'Software of the answer that is not deployed and not on the map yet.',
		places: 'Places where software of the answer runs that are not on the map yet.'
	},
	show: (count: number): string => `Show ${number(count)} more`,
	restNone: 'These packages have no known findings, so the map shows them as one group.',
	restUnknown: 'This software isn’t checked, so the findings of these packages are unknown.',
	seePackages: 'See Packages in Software'
} as const;
