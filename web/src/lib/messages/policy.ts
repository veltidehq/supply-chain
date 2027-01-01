// The message catalogue, Settings → Policy part (UX-DR33): the licence policy (Story 7.3), the signature policy (Story 4.10, D3) and the licence source (Story 7.2).
import type { components } from '$lib/api/schema';

type Treatment = components['schemas']['LicenseTreatment'];

export const policy = {
	title: 'Signature policy',
	summary:
		'Supply Chain checks the signatures of registry images and OCI artifacts against these signers. A result is shown on each piece of software; it is never a finding.',
	empty: 'No trusted signers. Supply Chain checks no signatures until you add one.',
	helm: 'Set in Helm values (control-plane.signatures.trustedSigners). Change it there.',
	readOnly: 'An admin adds and removes trusted signers.',
	signersLabel: 'Trusted signers',
	keyKind: 'Public key',
	keylessKind: 'Keyless signer',
	keyLine: (fingerprint: string): string => fingerprint,
	keylessLine: (subject: string, issuer: string): string => `${subject} (${issuer})`,
	version: (version: number, when?: string, who?: string): string =>
		`Version ${version}${when ? ` · ${when}` : ''}${who ? ` · ${who}` : ''}`,
	remove: 'Remove',
	removeLabel: (what: string): string => `Remove ${what}`,
	addKey: 'Add a public key',
	keyField: 'Public key (PEM)',
	addKeyless: 'Add a keyless signer',
	issuerField: 'OIDC issuer',
	subjectField: 'Subject',
	add: 'Add',
	saving: 'Saving…'
} as const;

/** The fleet's source of licences (Story 7.2). */
export const licenceSource = {
	title: 'Licence source',
	summary:
		'What Supply Chain reads the licences of your images from. A registry connection can have its own choice.',
	sbom: 'Stored SBOM: no image download.',
	image:
		'Image: Grant downloads and reads each image. It can find more licences, but it takes longer.',
	save: 'Save',
	saving: 'Saving…',
	readOnly: 'An admin changes the licence source.'
} as const;

/** The fleet's licence policy (Story 7.3). */
export const licencePolicy = {
	title: 'Licence policy',
	summary:
		'One policy for all software. Supply Chain checks the licences of each package against it.',
	allow: 'Allowed licences',
	deny: 'Denied licences',
	hint: 'One entry on each line. SPDX IDs or expressions, for example MIT or GPL-2.0-only WITH Classpath-exception-2.0. GPL-3.0-only and GPL-3.0-or-later are two licences.',
	noEntries: 'No licences on this list.',
	unlisted: 'Licences on neither list',
	unknown: 'Unknown licences',
	violation: 'Violation: someone must decide.',
	warning: 'Warning: shown, no decision needed.',
	ignore: 'Ignore: not shown.',
	save: 'Save',
	saving: 'Saving…',
	saved: 'Saved. Supply Chain now checks all licences against the new policy.',
	readOnly: 'An admin changes the licence policy.',
	earlier: 'Earlier versions',
	older: 'Show older versions',
	loadingOlder: 'Loading…',
	whole: (version: number): string => `All of version ${version}`,
	allowAdded: (entries: string[]): string => `Allowed: added ${entries.join(', ')}.`,
	allowRemoved: (entries: string[]): string => `Allowed: removed ${entries.join(', ')}.`,
	denyAdded: (entries: string[]): string => `Denied: added ${entries.join(', ')}.`,
	denyRemoved: (entries: string[]): string => `Denied: removed ${entries.join(', ')}.`,
	unlistedChanged: (before: Treatment, after: Treatment): string =>
		`Licences on neither list: from ${before} to ${after}.`,
	unknownChanged: (before: Treatment, after: Treatment): string =>
		`Unknown licences: from ${before} to ${after}.`
} as const;
