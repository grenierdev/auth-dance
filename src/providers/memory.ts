import type { AuthDanceChannel, AuthDanceChannelContext } from "../channel.ts";
import { ComponentAlreadyEnrolledError, IdentificationTakenError, InvalidPromptValueError } from "../error.ts";
import type { AuthDanceIdentity, AuthDanceIdentityChannel, AuthDanceIdentityIdentification } from "../identity.ts";
import type { AuthDanceMessage } from "../message.ts";
import type { AuthDanceOauth2Client } from "../oauth2/client.ts";
import { type AuthDanceOauth2ClientProvider, AuthDanceOauth2ClientStorage } from "../oauth2/storage.ts";
import type { AuthDancePromptInput } from "../prompt.ts";
import type {
	AuthDanceIdentityProvider,
	AuthDanceKvProvider,
	AuthDanceRateLimiterProvider,
	AuthDanceRateLimiterResult,
	AuthDanceStateProvider,
} from "../provider.ts";
import type { AuthDanceStoredState } from "../state.ts";
import { AuthDanceStorage } from "../storage.ts";

/**
 * An `AuthDanceIdentityProvider` that holds every identity in a `Map`. A process restart erases every identity.
 * Use this provider for tests, not for production. `set` stores a clone, and every read returns a clone.
 */
export class MemoryIdentityProvider implements AuthDanceIdentityProvider, Disposable {
	#storage: Map<string, AuthDanceIdentity>;
	#identificationIndex: Map<string, string>;

	/** Creates a provider with the identities that `storage` holds, as `[id, identity]` pairs. The provider does not clone them. */
	constructor(storage?: Iterable<[string, AuthDanceIdentity]>) {
		this.#storage = new Map(storage);
		this.#identificationIndex = new Map(
			this.#storage
				.values()
				.flatMap((identity) =>
					identity.components
						.filter((c) => c.kind === "identification")
						.map((c) => [`${c.component}:${c.identification}`, identity.id] as const),
				),
		);
	}

	/** Empties the map. */
	[Symbol.dispose](): void {
		this.#storage.clear();
	}

	/**
	 * Lists the stored identities in insertion order.
	 * @param cursor The id of the first identity of the page. An unknown id gives an empty page.
	 * @returns A clone of each identity in the range.
	 */
	list(cursor?: string, limit?: number): Promise<AuthDanceIdentity[]> {
		const identities = Array.from(this.#storage.values());
		const cursorIndex = cursor ? identities.findIndex((i) => i.id === cursor) : 0;
		if (cursorIndex === -1) {
			return Promise.resolve([]);
		}
		const results = identities.slice(cursorIndex, limit === undefined ? undefined : cursorIndex + limit).map((r) => structuredClone(r));
		return Promise.resolve(results);
	}

	/** Reads one identity by id. Returns a clone, or `undefined` when the map holds no such id. */
	get(id: string): Promise<AuthDanceIdentity | undefined> {
		const identity = this.#storage.get(id);
		return Promise.resolve(identity ? structuredClone(identity) : undefined);
	}

	/** Finds the identity that carries an identification component with this value. The match ignores the `confirmed` flag. */
	getByIdentification(component: string, identification: string): Promise<AuthDanceIdentity | undefined> {
		const identityId = this.#identificationIndex.get(`${component}:${identification}`);
		if (identityId) {
			const identity = this.#storage.get(identityId);
			if (identity) {
				return Promise.resolve(structuredClone(identity));
			}
		}
		return Promise.resolve(undefined);
	}

	/** Stores a clone of the identity under its own `id`. The provider replaces an earlier identity with the same id. */
	set(identity: AuthDanceIdentity): Promise<void> {
		if (
			identity.components.some((c, i) => identity.components.findIndex((c2) => c2.kind === c.kind && c2.component === c.component) !== i)
		) {
			throw new ComponentAlreadyEnrolledError();
		}
		const identifications = identity.components.filter((c) => c.kind === "identification");
		for (const identification of identifications) {
			const identityId = this.#identificationIndex.get(`${identification.component}:${identification.identification}`);
			if (identityId && identityId !== identity.id) {
				throw new IdentificationTakenError();
			}
		}
		this.#storage.set(identity.id, structuredClone(identity));
		for (const identification of identifications) {
			this.#identificationIndex.set(`${identification.component}:${identification.identification}`, identity.id);
		}
		return Promise.resolve();
	}

	/** Removes the identity with this id. An unknown id is not an error. */
	delete(id: string): Promise<void> {
		const identity = this.#storage.get(id);
		if (identity) {
			const identifications = identity.components.filter((c): c is AuthDanceIdentityIdentification => c.kind === "identification");
			for (const identification of identifications) {
				this.#identificationIndex.delete(`${identification.component}:${identification.identification}`);
			}
		}
		this.#storage.delete(id);
		return Promise.resolve();
	}
}

function expired(item: { expiration?: number }, now: number): boolean {
	return item.expiration !== undefined && item.expiration <= now;
}

/**
 * An `AuthDanceKvProvider` that holds every key in a `Map`. A process restart erases every entry. Use this provider for
 * tests, not for production. The provider runs no timer. An expired entry stays in the map until a read, `clearExpired`,
 * `unset` or dispose removes it. `get` and `list` ignore an expired entry.
 */
export class MemoryKvProvider implements AuthDanceKvProvider, Disposable {
	#storage = new Map<string, { value: string; expiration?: number }>();

	/** Empties the map. */
	[Symbol.dispose](): void {
		this.#storage.clear();
	}

	/** Removes every entry whose expiration already passed. The library never calls this method. */
	clearExpired(): void {
		const now = Date.now();
		for (const [key, data] of this.#storage) {
			if (expired(data, now)) {
				this.#storage.delete(key);
			}
		}
	}

	/** Reads the value of one key. A read of an expired key removes the entry. Returns `undefined` for an unknown or expired key. */
	get(key: string): Promise<string | undefined> {
		const item = this.#storage.get(key);
		if (!item) {
			return Promise.resolve(undefined);
		}
		if (expired(item, Date.now())) {
			this.#storage.delete(key);
			return Promise.resolve(undefined);
		}
		return Promise.resolve(structuredClone(item.value));
	}

	/**
	 * Lists the keys that start with `prefix`, in insertion order. The listing drops an expired key.
	 * @param limit The maximum number of keys to return.
	 */
	list(prefix: string, offset?: number, limit?: number): Promise<string[]> {
		const now = Date.now();
		const keys = Array.from(this.#storage.entries())
			.filter(([key, item]) => key.startsWith(prefix) && !expired(item, now))
			.map(([key]) => key);
		const start = offset ?? 0;
		return Promise.resolve(keys.slice(start, limit === undefined ? undefined : start + limit));
	}

	/**
	 * Writes a value under a key, and replaces an earlier value for the same key.
	 * @param ttl Lifetime of the entry in seconds. Omit `ttl` to keep the entry until `unset` or dispose.
	 */
	set(key: string, value: string, ttl?: number): Promise<void> {
		const now = Date.now();
		const expiration = ttl !== undefined ? now + ttl * 1000 : undefined;
		const item = { value, expiration };
		this.#storage.set(key, structuredClone(item));
		return Promise.resolve();
	}

	/** Removes the entry for this key. An unknown key is not an error. */
	unset(key: string): Promise<void> {
		this.#storage.delete(key);
		return Promise.resolve();
	}
}

/**
 * An `AuthDanceStateProvider` that holds every in-progress dance in a `Map`. A process restart erases every dance. Use
 * this provider for tests, not for production. Each process keeps its own dances, so it does not serve more than one
 * instance. The provider runs no timer: an expired record stays in the map until a read, `delete` or dispose removes
 * it. Every write stores a clone, and every read returns a clone.
 */
export class MemoryStateProvider implements AuthDanceStateProvider, Disposable {
	#storage = new Map<string, AuthDanceStoredState>();

	/** Empties the map. */
	[Symbol.dispose](): void {
		this.#storage.clear();
	}

	/** The number of records in the map, expired ones included. */
	get size(): number {
		return this.#storage.size;
	}

	/** Stores a clone of the record under a new random id, and returns the id. */
	create(record: AuthDanceStoredState): Promise<string> {
		const id = crypto.randomUUID();
		this.#storage.set(id, structuredClone(record));
		return Promise.resolve(id);
	}

	/** Reads one record. A read of an expired record removes it. Returns `undefined` for an unknown or expired id. */
	get(id: string): Promise<AuthDanceStoredState | undefined> {
		const record = this.#storage.get(id);
		if (!record) {
			return Promise.resolve(undefined);
		}
		if (new Date(record.expireAt).getTime() <= Date.now()) {
			this.#storage.delete(id);
			return Promise.resolve(undefined);
		}
		return Promise.resolve(structuredClone(record));
	}

	/** Stores a clone of the record under the id, over the record already there. */
	set(id: string, record: AuthDanceStoredState): Promise<void> {
		this.#storage.set(id, structuredClone(record));
		return Promise.resolve();
	}

	/** Removes the record with this id. An unknown id is not an error. */
	delete(id: string): Promise<void> {
		this.#storage.delete(id);
		return Promise.resolve();
	}
}

/**
 * An `AuthDanceRateLimiterProvider` that counts the hits of each bucket in a `Map`. A process restart erases every
 * counter. Use this provider for tests, not for production. Each process keeps its own counters.
 */
export class MemoryRateLimiterProvider implements AuthDanceRateLimiterProvider, Disposable {
	#storage = new Map<string, { count: number; expiration: number }>();

	/** Empties the map, and with it every counter. */
	[Symbol.dispose](): void {
		this.#storage.clear();
	}

	/**
	 * Counts one hit against the bucket of `key` and reports whether the caller may continue.
	 * @param limit Number of hits that one window allows.
	 * @param window Length of the window in milliseconds.
	 * @returns `allowed: false` once the bucket is full. `retryAfter` is in seconds, and is `undefined` for a `limit` of 1 or more.
	 */
	limit(key: string, limit: number, window: number): Promise<AuthDanceRateLimiterResult> {
		const now = Date.now();
		const entry = this.#storage.get(key);

		if (!entry || entry.expiration <= now) {
			this.#storage.set(key, { count: 1, expiration: now + window });
			return Promise.resolve({ allowed: true, retryAfter: undefined });
		}

		if (entry.count < limit) {
			entry.count += 1;
			return Promise.resolve({ allowed: true, retryAfter: undefined });
		}

		return Promise.resolve({
			allowed: false,
			retryAfter: entry.count > limit ? Math.ceil((entry.expiration - Date.now()) / 1000) : undefined,
		});
	}
}

/**
 * An `AuthDanceChannel` that keeps each message in an array and does not deliver it. A process restart erases every
 * message. Use this channel for tests, not for production.
 *
 * @example
 * ```ts
 * using channel = new MemoryAuthDanceChannel("email");
 * const code = channel.messages[0].content["text/x-code"];
 * ```
 */
export class MemoryAuthDanceChannel implements AuthDanceChannel, Disposable {
	#type: string;
	/** Each message that `sendMessage` received, in call order. */
	messages: AuthDanceMessage[] = [];

	/**
	 * Creates a channel with an empty `messages` array.
	 * @param type The prompt input type that `getPrompt` reports, for example `email`.
	 */
	constructor(type: string) {
		this.#type = type;
	}

	/** Replaces `messages` with an empty array. */
	[Symbol.dispose](): void {
		this.messages = [];
	}

	/** Appends the message to `messages`. The channel delivers nothing. */
	sendMessage(message: AuthDanceMessage): Promise<void> {
		this.messages.push(message);
		return Promise.resolve();
	}

	/** Builds the prompt that the client renders for this channel. The prompt is always `sendable`. */

	async getPrompt(context: AuthDanceChannelContext): Promise<AuthDancePromptInput> {
		return {
			kind: "input",
			name: context.name,
			type: this.#type,
			sendable: true,
		};
	}

	/**
	 * Builds the channel component that a flow stores on the identity. The channel writes `value` under the `sms` key of `data`.
	 * @param confirmed Whether control of the recipient is already proven. The default is `false`.
	 * @throws {InvalidPromptValueError} The value is not a string.
	 */

	async getIdentityChannel(channel: string, value: unknown, confirmed: boolean = false): Promise<AuthDanceIdentityChannel> {
		if (typeof value !== "string") {
			throw new InvalidPromptValueError(channel);
		}
		return {
			kind: "channel",
			component: channel,
			confirmed,
			data: { sms: value },
		};
	}
}

export function createAuthDanceMemoryStorage(): AuthDanceStorage {
	return new AuthDanceStorage({
		identity: new MemoryIdentityProvider(),
		kv: new MemoryKvProvider(),
		rate_limiter: new MemoryRateLimiterProvider(),
	});
}

/**
 * An `AuthDanceOauth2ClientProvider` that holds every client in a `Map`. A process restart erases every client that
 * was not seeded. Use this provider for tests, or for a fixed list of first-party clients. `set` stores a clone, and
 * every read returns a clone.
 *
 * @example
 * ```ts
 * const clients = new MemoryOauth2ClientProvider([
 * 	{ client_id: "cli_web", client_secret_hash: await hashClientSecret(process.env.WEB_SECRET!), … },
 * ]);
 * ```
 */
export class MemoryOauth2ClientProvider implements AuthDanceOauth2ClientProvider, Disposable {
	#storage: Map<string, AuthDanceOauth2Client>;

	/** Creates a provider with the clients of `clients`. The provider stores a clone of each one, and checks none. */
	constructor(clients?: Iterable<AuthDanceOauth2Client>) {
		this.#storage = new Map(Array.from(clients ?? [], (client) => [client.client_id, structuredClone(client)]));
	}

	/** Empties the map. */
	[Symbol.dispose](): void {
		this.#storage.clear();
	}

	/** Reads one client by id. Returns a clone, or `undefined` when the map holds no such id. */
	get(clientId: string): Promise<AuthDanceOauth2Client | undefined> {
		const client = this.#storage.get(clientId);
		return Promise.resolve(client ? structuredClone(client) : undefined);
	}

	/**
	 * Lists the stored clients in the order of `client_id`.
	 * @param cursor The page starts at the first id equal to it or after it.
	 * @returns A clone of each client in the range.
	 */
	list(cursor?: string, limit?: number): Promise<AuthDanceOauth2Client[]> {
		const clients = Array.from(this.#storage.values())
			.filter((client) => cursor === undefined || client.client_id >= cursor)
			.sort((a, b) => (a.client_id < b.client_id ? -1 : a.client_id > b.client_id ? 1 : 0));
		return Promise.resolve(clients.slice(0, limit).map((client) => structuredClone(client)));
	}

	/** Stores a clone of the client under its own `client_id`, and replaces an earlier client with the same id. */
	set(client: AuthDanceOauth2Client): Promise<void> {
		this.#storage.set(client.client_id, structuredClone(client));
		return Promise.resolve();
	}

	/** Removes the client with this id. An unknown id is not an error. */
	delete(clientId: string): Promise<void> {
		this.#storage.delete(clientId);
		return Promise.resolve();
	}
}

/** Builds a client storage on a `MemoryOauth2ClientProvider` seeded with `clients`. */
export function createAuthDanceMemoryOauth2ClientStorage(clients?: Iterable<AuthDanceOauth2Client>): AuthDanceOauth2ClientStorage {
	return new AuthDanceOauth2ClientStorage({ clients: new MemoryOauth2ClientProvider(clients) });
}
