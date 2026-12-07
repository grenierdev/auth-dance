/// <reference types="@cloudflare/workers-types" preserve="true" />

import { DurableObject } from "cloudflare:workers";
import { parse } from "valibot";
import type { AuthDanceChannel, AuthDanceChannelContext } from "../channel.ts";
import { normalizeEmailAddress } from "../email-address.ts";
import { InvalidPromptValueError } from "../error.ts";
import { AuthDanceIdentity, type AuthDanceIdentityChannel } from "../identity.ts";
import type { AuthDanceMessage } from "../message.ts";
import { AuthDanceOauth2Client } from "../oauth2/client.ts";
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

interface KeyMetadata {
	count: number;
	expireAt: number;
}

export class CloudflareD1IdentityProvider implements AuthDanceIdentityProvider {
	#db: D1Database;

	constructor(db: D1Database) {
		this.#db = db;
	}

	async list(cursor?: string, limit?: number): Promise<AuthDanceIdentity[]> {
		// biome-ignore format: Keep the existing table or query layout.
		const query = `SELECT "id", "data", "components" FROM identity ${cursor ? `WHERE id > ?` : ""} ORDER BY id ASC ${limit ? `LIMIT ?` : ""}`;
		const params: (string | number)[] = [];
		if (cursor) {
			params.push(cursor);
		}
		if (limit) {
			params.push(limit);
		}
		const result = await this.#db
			.prepare(query)
			.bind(...params)
			.all<{ id: string; data: string; components: string }>();

		return result.results.map((row) => {
			const identity = parse(AuthDanceIdentity, {
				id: row.id,
				data: row.data ? JSON.parse(row.data) : undefined,
				components: JSON.parse(row.components),
			});
			return identity;
		});
	}

	async get(id: string): Promise<AuthDanceIdentity | undefined> {
		// biome-ignore format: Keep the existing table or query layout.
		const result = await this.#db
			.prepare(`SELECT "id", "data", "components" FROM identity WHERE id = ?`)
			.bind(id)
			.first<{ id: string; data: string; components: string }>();
		if (!result) {
			return undefined;
		}
		const identity = parse(AuthDanceIdentity, {
			id: result.id,
			data: result.data ? JSON.parse(result.data) : undefined,
			components: JSON.parse(result.components),
		});
		return identity;
	}

	async getByIdentification(component: string, identification: string): Promise<AuthDanceIdentity | undefined> {
		// biome-ignore format: Keep the existing table or query layout.
		const result = await this.#db
			.prepare(`SELECT "id", "data", "components" FROM identity I INNER JOIN mv_identity_identification II ON I.id = II.identity_id WHERE II.component = ? AND II.identification = ?`)
			.bind(component, identification)
			.first<{ id: string; data: string; components: string }>();
		if (!result) {
			return undefined;
		}
		const identity = parse(AuthDanceIdentity, {
			id: result.id,
			data: result.data ? JSON.parse(result.data) : undefined,
			components: JSON.parse(result.components),
		});
		return identity;
	}

	async set(identity: AuthDanceIdentity): Promise<void> {
		const data = identity.data ? JSON.stringify(identity.data) : null;
		const components = JSON.stringify(identity.components);
		// biome-ignore format: Keep the existing table or query layout.
		await this.#db
			.prepare(`INSERT INTO identity (id, data, components) VALUES (?, ?, ?) ON CONFLICT(id) DO UPDATE SET data = excluded.data, components = excluded.components`)
			.bind(identity.id, data, components)
			.run();
	}

	async delete(id: string): Promise<void> {
		await this.#db.prepare(`DELETE FROM identity WHERE id = ?`).bind(id).run();
	}
}

/**
 * A key-value adapter on Workers KV.
 *
 * Workers KV is eventually consistent across locations, for up to about 60 seconds. A deleted session, after a
 * sign-out, a reset or a revocation, reaches the other locations with that delay, so a refresh token of the session
 * can still work there for that long. An access token needs no read and stays valid until `exp` anyway. A strongly
 * consistent store, a Durable Object for example, closes the window.
 */
export class CloudflareKvKvProvider implements AuthDanceKvProvider {
	#kv: KVNamespace;

	constructor(kv: KVNamespace) {
		this.#kv = kv;
	}

	async get(key: string): Promise<string | undefined> {
		const result = await this.#kv.get(key);
		return result ?? undefined;
	}

	async list(prefix: string, offset?: number, limit?: number): Promise<string[]> {
		// KV takes an opaque cursor, not a count of keys to skip. The skip happens here, so `limit` includes the skipped keys.
		const start = offset ?? 0;
		const result = await this.#kv.list({
			prefix,
			limit: limit === undefined ? undefined : start + limit,
		});
		return result.keys.map((key) => key.name).slice(start);
	}

	async set(key: string, value: string, ttl?: number): Promise<void> {
		await this.#kv.put(key, value, { expirationTtl: ttl });
	}

	async unset(key: string): Promise<void> {
		await this.#kv.delete(key);
	}
}

/**
 * A state store on Workers KV. It keeps each in-progress dance as JSON under `<prefix><id>`, with a random id.
 *
 * Workers KV is eventually consistent. A write is usually visible at once in the location that made it, but KV does
 * not promise it, and other locations can take 60 seconds or more to see it. A read can then give an earlier step of
 * the dance, or a record the library deleted when the flow completed. The library reads such a record as a state of
 * that step, the same way it reads an earlier JWE without a state store. So this store keeps the state on the server,
 * but it does not make an earlier step stop working at once. A strongly consistent store, a Durable Object for
 * example, does.
 *
 * KV refuses an expiration less than 60 seconds ahead, so a record can stay up to 60 seconds after `expireAt`. `get`
 * ignores a record past its `expireAt`.
 */
export class CloudflareKvStateProvider implements AuthDanceStateProvider {
	#kv: KVNamespace;
	#prefix: string;

	/**
	 * Creates a store on one KV namespace.
	 *
	 * @param options `prefix` starts every key of the store. @defaultValue `state/`, which no other key space of the
	 * library uses, so the store can share the namespace of `CloudflareKvKvProvider`.
	 */
	constructor(kv: KVNamespace, options?: { prefix?: string }) {
		this.#kv = kv;
		this.#prefix = options?.prefix ?? "state/";
	}

	/** Writes the record under a new random id, and returns the id. */
	async create(record: AuthDanceStoredState): Promise<string> {
		const id = crypto.randomUUID();
		await this.#put(id, record);
		return id;
	}

	/** Reads one record. Returns `undefined` for an unknown id, and for a record past its `expireAt`. */
	async get(id: string): Promise<AuthDanceStoredState | undefined> {
		const value = await this.#kv.get(this.#prefix + id);
		if (value === null) {
			return undefined;
		}
		const record = JSON.parse(value) as AuthDanceStoredState;
		return new Date(record.expireAt).getTime() <= Date.now() ? undefined : record;
	}

	/** Writes the record over the record of the id. */
	async set(id: string, record: AuthDanceStoredState): Promise<void> {
		await this.#put(id, record);
	}

	/** Deletes the record of the id. An unknown id is not an error. */
	async delete(id: string): Promise<void> {
		await this.#kv.delete(this.#prefix + id);
	}

	#put(id: string, record: AuthDanceStoredState): Promise<void> {
		// KV refuses an expiration less than 60 seconds ahead.
		const ttl = Math.max(60, Math.ceil((new Date(record.expireAt).getTime() - Date.now()) / 1000));
		return this.#kv.put(this.#prefix + id, JSON.stringify(record), { expirationTtl: ttl });
	}
}

export class CloudflareRateLimiterProvider implements AuthDanceRateLimiterProvider {
	#durableObjectNamespace: DurableObjectNamespace<RateLimiterDurableObject>;

	constructor(durableObjectNamespace: DurableObjectNamespace<RateLimiterDurableObject>) {
		this.#durableObjectNamespace = durableObjectNamespace;
	}

	limit(key: string, limit: number, window: number): Promise<AuthDanceRateLimiterResult> {
		const id = this.#durableObjectNamespace.idFromName(key);
		const stub = this.#durableObjectNamespace.get(id);
		return stub.limit(limit, window);
	}
}

/**
 * Durable Object that counts the hits of one rate-limit key over a window. The constructor loads the state once and
 * keeps it in memory. Writes back to storage go through `ctx.waitUntil`.
 */
export class RateLimiterDurableObject extends DurableObject {
	#meta: KeyMetadata;

	constructor(ctx: DurableObjectState, env: any) {
		super(ctx, env);
		this.#meta = { count: 0, expireAt: 0 };
		ctx.blockConcurrencyWhile(async () => {
			const stored = await ctx.storage.get<KeyMetadata>("meta");
			if (stored) {
				this.#meta = stored;
			}
		});
	}

	/**
	 * Counts one hit against the current window and reports whether the caller may continue.
	 * @param limit Number of hits that one window allows.
	 * @param period Length of the window in milliseconds.
	 */
	limit(limit: number, period: number): Promise<AuthDanceRateLimiterResult> {
		const now = Date.now();
		if (this.#meta.expireAt < now) {
			this.#meta = { count: 0, expireAt: now + period };
		}
		this.#meta.count++;
		const meta = this.#meta;
		this.ctx.waitUntil(
			(async () => {
				await this.ctx.storage.put("meta", meta);
				await this.ctx.storage.setAlarm(meta.expireAt);
			})(),
		);
		const result = {
			allowed: meta.count <= limit,
			retryAfter: meta.count > limit ? Math.ceil((meta.expireAt - Date.now()) / 1000) : undefined,
		} satisfies AuthDanceRateLimiterResult;
		return Promise.resolve(result);
	}

	/** Alarm handler that removes the counter after the current window ends. */
	override async alarm(): Promise<void> {
		if (this.#meta.expireAt <= Date.now()) {
			this.#meta = { count: 0, expireAt: 0 };
			await this.ctx.storage.deleteAll();
		}
	}
}

export class CloudflareSendMailAuthDanceChannel implements AuthDanceChannel {
	#sendMail: SendEmail;
	#options: Pick<EmailReplyMessageBuilder, "from" | "replyTo">;

	constructor(sendMail: SendEmail, options: Pick<EmailReplyMessageBuilder, "from" | "replyTo">) {
		this.#sendMail = sendMail;
		this.#options = options;
	}

	async sendMessage(message: AuthDanceMessage): Promise<void> {
		const email = message.recipient.data?.email;
		if (!email || typeof email !== "string") {
			throw new Error("Recipient does not have an email address");
		}
		// A record stored before the channel validated its recipients can still hold a header injection.
		if (/[\r\n]/.test(email)) {
			throw new Error("Recipient address holds a line break");
		}
		const _result = await this.#sendMail.send({
			from: this.#options.from,
			to: email,
			subject: message.subject,
			replyTo: this.#options.replyTo,
			html: message.content["text/html"]?.toString() ?? undefined,
			text: message.content["text/plain"]?.toString() ?? undefined,
		});
		return Promise.resolve();
	}

	async getPrompt(context: AuthDanceChannelContext): Promise<AuthDancePromptInput> {
		return {
			kind: "input",
			name: context.name,
			type: "email",
			sendable: true,
		};
	}

	/**
	 * Builds the channel record of one address, in the form `normalizeEmailAddress` gives, under `data.email`.
	 * @throws {InvalidPromptValueError} The value is not one address.
	 */
	async getIdentityChannel(channel: string, value: unknown, confirmed: boolean = false): Promise<AuthDanceIdentityChannel> {
		const email = normalizeEmailAddress(value);
		if (email === null) {
			throw new InvalidPromptValueError(channel);
		}
		return {
			kind: "channel",
			component: channel,
			confirmed,
			data: { email },
		};
	}
}

/**
 * Builds an `AuthDanceStorage` on the D1, KV and Durable Object adapters.
 *
 * @param options `state: true` also keeps the in-progress dances in the same KV namespace, through a
 * `CloudflareKvStateProvider`. @defaultValue No state store: the client holds the whole state in the JWE.
 */
export function createAuthDanceCloudflareStorage(
	kv: KVNamespace,
	d1: D1Database,
	don: DurableObjectNamespace<RateLimiterDurableObject>,
	options?: { state?: boolean },
): AuthDanceStorage {
	return new AuthDanceStorage({
		identity: new CloudflareD1IdentityProvider(d1),
		kv: new CloudflareKvKvProvider(kv),
		rate_limiter: new CloudflareRateLimiterProvider(don),
		state: options?.state ? new CloudflareKvStateProvider(kv) : undefined,
	});
}

/**
 * An `AuthDanceOauth2ClientProvider` on Cloudflare D1. It keeps each client as JSON in the `oauth2_client` table of
 * `sqlite.sql`, and checks each record against the `AuthDanceOauth2Client` schema when it reads it.
 */
export class CloudflareD1Oauth2ClientProvider implements AuthDanceOauth2ClientProvider {
	#db: D1Database;

	/** Creates a provider on one D1 database that holds the `oauth2_client` table. */
	constructor(db: D1Database) {
		this.#db = db;
	}

	/** Reads one client by id. Returns `undefined` when the table holds no such id. */
	async get(clientId: string): Promise<AuthDanceOauth2Client | undefined> {
		const row = await this.#db.prepare(`SELECT "metadata" FROM oauth2_client WHERE id = ?`).bind(clientId).first<{ metadata: string }>();
		return row ? parse(AuthDanceOauth2Client, JSON.parse(row.metadata)) : undefined;
	}

	/** Lists the clients in the order of `client_id`, from the first id equal to `cursor` or after it. */
	async list(cursor?: string, limit?: number): Promise<AuthDanceOauth2Client[]> {
		// biome-ignore format: Keep the existing table or query layout.
		const query = `SELECT "metadata" FROM oauth2_client ${cursor === undefined ? "" : `WHERE id >= ?`} ORDER BY id ASC ${limit === undefined ? "" : `LIMIT ?`}`;
		const params: (string | number)[] = [];
		if (cursor !== undefined) {
			params.push(cursor);
		}
		if (limit !== undefined) {
			params.push(limit);
		}
		const result = await this.#db
			.prepare(query)
			.bind(...params)
			.all<{ metadata: string }>();
		return result.results.map((row) => parse(AuthDanceOauth2Client, JSON.parse(row.metadata)));
	}

	/** Writes the client under its `client_id`, and replaces an earlier client with the same id. */
	async set(client: AuthDanceOauth2Client): Promise<void> {
		// biome-ignore format: Keep the existing table or query layout.
		await this.#db
			.prepare(`INSERT INTO oauth2_client (id, metadata) VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET metadata = excluded.metadata, updated_at = CURRENT_TIMESTAMP`)
			.bind(client.client_id, JSON.stringify(client))
			.run();
	}

	/** Deletes the client with this id. An unknown id is not an error. */
	async delete(clientId: string): Promise<void> {
		await this.#db.prepare(`DELETE FROM oauth2_client WHERE id = ?`).bind(clientId).run();
	}
}

/** Builds a client storage on a `CloudflareD1Oauth2ClientProvider`. */
export function createAuthDanceCloudflareOauth2ClientStorage(d1: D1Database): AuthDanceOauth2ClientStorage {
	return new AuthDanceOauth2ClientStorage({ clients: new CloudflareD1Oauth2ClientProvider(d1) });
}
