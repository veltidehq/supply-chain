// The sign-in of the in-cluster load drivers (Stories 2.13, 4.8, 6.7): the bootstrap admin of the driver Pod's environment.

/** Signs in at `base` and gives the session cookie. */
export async function signIn(base, timeoutMs) {
	const { SUPPLY_CHAIN_USERNAME: username, SUPPLY_CHAIN_PASSWORD: password } = process.env;
	if (!username || !password) throw new Error('SUPPLY_CHAIN_USERNAME or SUPPLY_CHAIN_PASSWORD is not set');
	const response = await fetch(`${base}/api/v1/sessions`, {
		method: 'POST',
		headers: { 'content-type': 'application/json' },
		body: JSON.stringify({ username, password }),
		signal: AbortSignal.timeout(timeoutMs),
	});
	if (response.status !== 201) throw new Error(`sign-in answered ${response.status}`);
	const session = response.headers.getSetCookie().find((value) => value.startsWith('supply_chain_session='));
	if (!session) throw new Error('sign-in set no supply_chain_session cookie');
	return session.split(';')[0];
}
