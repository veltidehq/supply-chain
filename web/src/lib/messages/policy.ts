// The message catalogue, Settings → Policy part (UX-DR33): the signature policy (Story 4.10, D3) and the licence source (Story 7.2).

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
