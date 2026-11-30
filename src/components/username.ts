import type { AuthDanceComponent, AuthDanceComponentContext } from "../component.ts";
import { InvalidPromptValueError } from "../error.ts";
import type { AuthDanceIdentity, AuthDanceIdentityComponent, AuthDanceIdentityIdentification } from "../identity.ts";
import type { AuthDancePromptInput } from "../prompt.ts";

/** The characters of a username by default: ASCII letters and digits, with `.`, `_` and `-` inside only. */
export const DEFAULT_USERNAME_PATTERN: RegExp = /^[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?$/i;

/** Options for {@link UsernameAuthDanceComponent} and {@link normalizeUsername}. */
export interface UsernameAuthDanceComponentOptions {
	/**
	 * The fewest characters of a username, after normalization. The function counts code points.
	 * @defaultValue `3`
	 */
	minLength?: number;
	/**
	 * The most characters of a username, after normalization. The function counts code points.
	 * @defaultValue `32`
	 */
	maxLength?: number;
	/**
	 * The pattern that the normalized username must match.
	 *
	 * The default accepts ASCII letters and digits only, with `.`, `_` and `-` inside. A pattern that accepts letters of
	 * other scripts also accepts two names that look the same and are different, `аda` with a Cyrillic `а` and `ada`
	 * for example. Accept them only when you can find and refuse such look-alikes.
	 * @defaultValue {@link DEFAULT_USERNAME_PATTERN}
	 */
	pattern?: RegExp;
	/**
	 * Keeps the case of the username. Without it, `Ada` and `ada` name one identity.
	 * @defaultValue `false`
	 */
	preserveCase?: boolean;
}

/** The options of a prompt of the type `username`. The client can use them to check the value before it submits it. */
export interface UsernamePromptOptions {
	/** The fewest characters of a username. */
	minLength: number;
	/** The most characters of a username. */
	maxLength: number;
}

/**
 * Returns the username in the form the library stores, or `null` for a value that is not one username.
 *
 * The function trims the value and normalizes it to NFKC, so a full-width `Ａｄａ` and `Ada` give the same name. It
 * lower-cases the value, unless `options.preserveCase` is set. It then refuses a value that is not a string, a value
 * shorter than `minLength` or longer than `maxLength` code points, and a value that `pattern` does not match.
 *
 * @param value What the owner submitted.
 * @param options The limits, the pattern and the case of a username.
 * @returns The username to store and to look up, or `null`.
 * @example
 * ```ts
 * normalizeUsername("  Ada.Lovelace "); // "ada.lovelace"
 * normalizeUsername("ada lovelace"); // null
 * ```
 */
export function normalizeUsername(value: unknown, options: UsernameAuthDanceComponentOptions = {}): string | null {
	if (typeof value !== "string") {
		return null;
	}
	const normalized = value.trim().normalize("NFKC");
	const username = options.preserveCase ? normalized : normalized.toLowerCase();
	const length = [...username].length;
	if (length < (options.minLength ?? 3) || length > (options.maxLength ?? 32)) {
		return null;
	}
	return (options.pattern ?? DEFAULT_USERNAME_PATTERN).test(username) ? username : null;
}

/**
 * A username as the step that resolves the identity.
 *
 * The component contributes one identification record that holds the username. It has no verification, so the library
 * confirms the record at once. In a sign-in the username names an identity and proves nothing. Follow it with a step
 * that proves control, a password for example: `sequence("username", "password")`.
 *
 * The component stores and looks up each username in the form {@link normalizeUsername} gives. A sign-up with a
 * username that another identity holds fails with `IDENTIFICATION_TAKEN`.
 *
 * The prompt has the type `username`, and its `options` is a {@link UsernamePromptOptions}.
 *
 * @example
 * ```ts
 * new UsernameAuthDanceComponent({ minLength: 2, maxLength: 24 });
 * ```
 */
export class UsernameAuthDanceComponent implements AuthDanceComponent {
	/** The record the component contributes to an identity. An `identification` resolves an identity on its own. */
	readonly kind: AuthDanceIdentityComponent["kind"] = "identification";
	/** A username has no address to send a code to, so the class declares no `verificationComponent`. */
	readonly verifiable = false;
	/** Anyone can type a username, so an accepted value names an identity and proves nothing. */
	readonly proves = false;
	#options: UsernameAuthDanceComponentOptions;

	/**
	 * @param options The limits, the pattern and the case of a username.
	 * @throws {TypeError} When `minLength` is not an integer of 1 or more, or `maxLength` is not an integer of
	 * `minLength` or more.
	 */
	constructor(options: UsernameAuthDanceComponentOptions = {}) {
		const minLength = options.minLength ?? 3;
		const maxLength = options.maxLength ?? 32;
		if (!Number.isInteger(minLength) || minLength < 1) {
			throw new TypeError("minLength must be an integer of 1 or more");
		}
		if (!Number.isInteger(maxLength) || maxLength < minLength) {
			throw new TypeError("maxLength must be an integer of minLength or more");
		}
		this.#options = { ...options, minLength, maxLength };
	}

	/**
	 * Describes the username entry the client renders. The prompt is not sendable.
	 * @returns One input of the type `username`, whose `options` is a {@link UsernamePromptOptions}.
	 */
	async getPrompt(context: AuthDanceComponentContext): Promise<AuthDancePromptInput> {
		const options: UsernamePromptOptions = { minLength: this.#options.minLength!, maxLength: this.#options.maxLength! };
		return { kind: "input", name: context.name, type: "username", sendable: false, options: { ...options } };
	}

	/**
	 * Builds the identification record of a sign-up, an enroll, a rotate or a recover.
	 * @param component The component name that the record carries.
	 * @param value The username that the owner submitted.
	 * @param confirmed Whether the record starts as confirmed.
	 * @returns One identification record that holds the normalized username.
	 * @throws {InvalidPromptValueError} When the value is not one username. See {@link normalizeUsername}.
	 */
	async getIdentityComponent(component: string, value: unknown, confirmed: boolean = false): Promise<AuthDanceIdentityComponent[]> {
		const username = normalizeUsername(value, this.#options);
		if (username === null) {
			throw new InvalidPromptValueError(`${component} must be one username`);
		}
		return [{ kind: "identification", component, confirmed, identification: username }];
	}

	/**
	 * Resolves the identity a username belongs to. The identity must hold a confirmed identification under
	 * `context.name` that carries the same username. The component normalizes the value the same way
	 * `getIdentityComponent` does before the lookup.
	 * @returns The id of the identity that owns the username, or `false`. A value that is not one username gives
	 * `false`.
	 */
	async verifyPrompt(value: unknown, context: AuthDanceComponentContext): Promise<boolean | AuthDanceIdentity["id"]> {
		const username = normalizeUsername(value, this.#options);
		if (username === null) {
			return false;
		}
		const identity = await context.storage.getIdentityByIdentification(context.name, username).catch((_) => null);
		const identification = identity?.components.find(
			(c): c is AuthDanceIdentityIdentification => c.kind === "identification" && c.component === context.name,
		);
		if (!identity || identification?.identification !== username || !identification.confirmed) {
			return false;
		}
		return identity.id;
	}
}
