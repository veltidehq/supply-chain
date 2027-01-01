// The licence policy of a default install (Story 7.3), for the panel's tests and the surface table.
import type { LicencePolicy } from './licence-policy';

export const DEFAULT_POLICY: LicencePolicy = {
	version: 0,
	allow: [],
	deny: [],
	unlisted: 'ignore',
	unknown: 'warning'
};
