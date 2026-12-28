// The API error envelope as a thrown error: the server's plain-words message survives to the inline error.
import { failures } from '$lib/messages/catalogue';

export const NO_ANSWER = failures.noAnswer;

/** A failed API call; `message` is the envelope message, `request` names the call for the logs. */
export class ApiError extends Error {
	constructor(
		readonly status: number,
		message: string,
		readonly request: string,
		/** The envelope's machine-readable `code` and `details`; absent when a proxy answered. */
		readonly code?: string,
		readonly details?: Readonly<Record<string, unknown>>
	) {
		super(message);
		this.name = 'ApiError';
	}
}

/** The envelope of an openapi-fetch `error`; a proxy can answer with text, which has none. */
function envelopeOf(error: unknown): { message?: string; code?: string; details?: object } {
	if (typeof error !== 'object' || error === null) return {};
	const { message, code, details } =
		(error as { error?: Record<string, unknown> | null }).error ?? {};
	return {
		message: typeof message === 'string' && message.trim() !== '' ? message : undefined,
		code: typeof code === 'string' ? code : undefined,
		details: typeof details === 'object' && details !== null ? details : undefined
	};
}

/** The error for a failed call: the envelope message, else no answer (a proxy page, a bare error); the status stays for the logs. */
export function apiError(
	method: string,
	path: string,
	error: unknown,
	response: Response
): ApiError {
	const { message = NO_ANSWER, code, details } = envelopeOf(error);
	return new ApiError(response.status, message, `${method} ${path}`, code, {
		...details
	});
}

/** The words to show for any failure: an API error's message, else no answer (network, parse). */
export function errorMessage(error: unknown): string {
	return error instanceof ApiError ? error.message : NO_ANSWER;
}
