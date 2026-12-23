import { hex } from "@scure/base";
import type { JWTPayload } from "jose";
import { decode } from "jose/base64url";
import { jwtDecrypt } from "jose/jwt/decrypt";
import { EncryptJWT } from "jose/jwt/encrypt";
import { parse, ValiError } from "valibot";
import type { AuthDanceChannel } from "./channel.ts";
import {
	type AuthDanceChoreography,
	type AuthDanceChoreographyChoice,
	type AuthDanceChoreographyComponent,
	choice,
	peek,
	sequence,
	simplify,
	walk,
} from "./choreography.ts";
import {
	ACCOUNT_SCOPE,
	AccountScope,
	type AuthDanceClaims,
	type AuthDanceClaimsMapper,
	type AuthDanceGrantType,
	type AuthDanceScope,
	isScopeToken,
	resolveClaims,
} from "./claims.ts";
import type { AuthDanceComponent, AuthDanceComponentContext, AuthDanceFollowUp } from "./component.ts";
import { OtpAuthDanceComponent } from "./components/otp.ts";
import {
	AuthDanceError,
	AuthDanceUnknownError,
	ChannelAlreadySubscribedError,
	ChannelNotSubscribedError,
	ChoreographyEmptyError,
	ComponentAlreadyCollectedError,
	ComponentAlreadyEnrolledError,
	ComponentNotCollectedError,
	ComponentNotEnrolledError,
	ComponentNotInChoreographyError,
	ComponentNotRecoverableError,
	ComponentNotSendableError,
	ComponentNotVerifiableError,
	ConfirmationRequiredError,
	FlowDisabledError,
	FreshSignInRequiredError,
	IdentityMismatchError,
	IdentityNotFoundError,
	IdentityNotResolvedError,
	InsufficientScopeError,
	InvalidAccessTokenError,
	InvalidChoreographyError,
	InvalidPromptValueError,
	InvalidRefreshTokenError,
	InvalidStateError,
	InvalidStateForFlowError,
	InvalidValidationValueError,
	NoPreviousStepError,
	RateLimitedError,
	RecoveryNotIdentifiedError,
	SessionNotFoundError,
	UnknownChannelError,
	UnknownComponentError,
	WouldLockOutError,
} from "./error.ts";
import { ksuid } from "./id.ts";
import type {
	AuthDanceIdentity,
	AuthDanceIdentityChallenge,
	AuthDanceIdentityChannel,
	AuthDanceIdentityComponent,
	AuthDanceIdentityIdentification,
} from "./identity.ts";
import { AuthDanceKeys, type AuthDanceSigningKey } from "./keys.ts";
import type { AuthDanceMessage } from "./message.ts";
import type { AuthDancePrompt, AuthDancePromptInput } from "./prompt.ts";
import type {
	AuthDanceResponse,
	AuthDanceResponseResult,
	AuthDanceResponseState,
	AuthDanceResponseTokens,
	AuthDanceTokenResponse,
} from "./response.ts";
import type { AuthDanceSession } from "./session.ts";
import {
	AuthDanceState,
	type AuthDanceStateDelete,
	type AuthDanceStateEnroll,
	type AuthDanceStateFollowUp,
	type AuthDanceStateRecover,
	type AuthDanceStateRotate,
	type AuthDanceStateSignIn,
	type AuthDanceStateSignUp,
	type AuthDanceStateSubscribe,
	type AuthDanceStateUnenroll,
	type AuthDanceStateUnsubscribe,
} from "./state.ts";
import type { AuthDanceStorage } from "./storage.ts";

/** One fixed-window rate limit bucket. It allows `limit` hits in each `window`. */
export interface AuthDanceRateLimit {
	/** How many hits the bucket allows in one window. */
	limit: number;
	/** How long one window lasts, in seconds. */
	window: number;
}

/**
 * The buckets `AuthDanceApi` consumes. `AuthDanceApi` keys each one on the identity or the session a call belongs to,
 * and `recipient` on the recipient of a message.
 */
export interface AuthDanceIdentityRateLimits {
	/** Each answer to a prompt or to a validation. @defaultValue `{ limit: 10, window: 300 }` */
	verify?: AuthDanceRateLimit;
	/** Each prompt or validation the library delivers over a channel. @defaultValue `{ limit: 5, window: 300 }` */
	send?: AuthDanceRateLimit;
	/**
	 * Each start of a management flow, such as enroll, rotate or subscribe. A sign-out consumes this bucket too.
	 * @defaultValue `{ limit: 20, window: 300 }`
	 */
	manage?: AuthDanceRateLimit;
	/** Each exchange of a refresh token. @defaultValue `{ limit: 60, window: 300 }` */
	refresh?: AuthDanceRateLimit;
	/**
	 * Each message the library delivers to one recipient, whatever the flow, the state or the identity. The key holds
	 * a SHA-256 of the channel and the recipient, never the address itself.
	 * @defaultValue `{ limit: 5, window: 900 }`
	 */
	recipient?: AuthDanceRateLimit;
}

/** The buckets the HTTP layer consumes. The HTTP layer keys each one on the address of the caller. */
export interface AuthDanceAddressRateLimits {
	/** Every request, whatever the route. @defaultValue `{ limit: 300, window: 60 }` */
	request?: AuthDanceRateLimit;
	/**
	 * The two routes that deliver a message over a channel. The HTTP layer consumes this bucket on top of `request`.
	 * @defaultValue `{ limit: 60, window: 60 }`
	 */
	send?: AuthDanceRateLimit;
}

/** The flows that change an identity. Each one reports the change to one of the three identity hooks. */
export type AuthDanceIdentityEventFlow = "sign-up" | "enroll" | "unenroll" | "rotate" | "recover" | "subscribe" | "unsubscribe" | "delete";

/**
 * What the library hands an identity hook.
 * @typeParam TFlow The flows the hook that reads this event reports.
 */
export interface AuthDanceIdentityEvent<TFlow extends AuthDanceIdentityEventFlow = AuthDanceIdentityEventFlow> {
	/** Which flow changed the identity. */
	flow: TFlow;
	/**
	 * The identity the change produced, exactly as the library saved it. `onIdentityDeleted` gets the identity
	 * as it stood one moment before the library removed it.
	 */
	identity: AuthDanceIdentity;
	/**
	 * The component or the channel the flow acts on, under the name `options.components` or `options.channels`
	 * declares it. A recovery names the component it reset. `onIdentityCreated` and `onIdentityDeleted` name nothing.
	 */
	name?: string;
}

/**
 * The flows that create, renew or delete a session. Each one reports the change to one of the three session hooks.
 * `rotate` and `recover` delete the other sessions of an identity after a reset.
 */
export type AuthDanceSessionEventFlow = "sign-in" | "sign-up" | "refresh" | "sign-out" | "delete" | "rotate" | "recover";

/**
 * What the library hands a session hook. The event carries no token.
 * @typeParam TFlow The flows the hook that reads this event reports.
 */
export interface AuthDanceSessionEvent<TFlow extends AuthDanceSessionEventFlow = AuthDanceSessionEventFlow> {
	/** Which flow created, renewed or deleted the session. */
	flow: TFlow;
	/** The session the flow acts on. A refresh reports the record with its new `refreshCounter`. */
	session: AuthDanceSession;
	/** The identity the session signs in. */
	identity: AuthDanceIdentity;
}

/** What the library hands `onError` when another hook rejects. */
export interface AuthDanceHookErrorEvent {
	/** Which hook rejected. */
	hook: Exclude<keyof AuthDanceApiHooks, "onError">;
	/** What that hook rejected with. */
	cause: unknown;
}

/**
 * The listeners the library calls after it changes an identity or a session. The library calls a hook after the
 * write. A hook that rejects never fails the flow, and `onError` gets every rejection. The library awaits each
 * hook. Return at once, and do the long work outside the flow.
 */
export interface AuthDanceApiHooks {
	/** A sign-up completed and the store now holds a new identity. The session hook follows for the same flow. */
	onIdentityCreated?(event: AuthDanceIdentityEvent<"sign-up">): void | Promise<void>;
	/** A flow changed the components of an identity that already existed, and the store holds the change. */
	onIdentityUpdated?(event: AuthDanceIdentityEvent<Exclude<AuthDanceIdentityEventFlow, "sign-up" | "delete">>): void | Promise<void>;
	/** A delete flow removed an identity. `onSessionDeleted` reported each session of that identity before this hook. */
	onIdentityDeleted?(event: AuthDanceIdentityEvent<"delete">): void | Promise<void>;
	/** A sign-in or a sign-up minted a session, together with the first pair of tokens on it. */
	onSessionCreated?(event: AuthDanceSessionEvent<"sign-in" | "sign-up">): void | Promise<void>;
	/**
	 * A refresh minted a new pair of tokens on a session that already existed, for a dance or for a client of the
	 * oauth2 module. It keeps `auth_time` unchanged.
	 */
	onSessionRefreshed?(event: AuthDanceSessionEvent<"refresh">): void | Promise<void>;
	/**
	 * The library deleted a session. A sign-out, a delete, a completed rotate and a completed recover fire this hook
	 * one time for each session they take. A refresh with a refresh token used before fires it for the session of the
	 * token. A delete, a rotate and a recover take the grants of the oauth2 module too. A
	 * rotate and a recover fire it after `onIdentityUpdated`.
	 */
	onSessionDeleted?(event: AuthDanceSessionEvent<"sign-out" | "delete" | "rotate" | "recover" | "refresh">): void | Promise<void>;
	/** Another hook rejected. The library drops a rejection from this hook. */
	onError?(event: AuthDanceHookErrorEvent): void | Promise<void>;
}

/** The nine flows. A choreography function answers for each one. */
export type AuthDanceChoreographyFlow =
	| "sign-in"
	| "sign-up"
	| "enroll"
	| "unenroll"
	| "rotate"
	| "recover"
	| "subscribe"
	| "unsubscribe"
	| "delete";

/**
 * What the library hands a choreography function. The library calls the function each time a flow reads the
 * choreography, so the function sees the dance as it stands at that moment.
 */
export interface AuthDanceChoreographyContext {
	/** Which flow asks. */
	flow: AuthDanceChoreographyFlow;
	/**
	 * The steps the owner already completed, oldest first. A sign-up counts a step only once its value is confirmed. A
	 * recover gives the steps of its recovery dance. Every other flow gives an empty path.
	 */
	path: string[];
	/**
	 * The identity as it stands, when the library holds one.
	 *
	 * - A sign-in and a recover give it after a step resolves it, and omit it before.
	 * - A sign-up gives the identity it builds, with each record it collected. A record with `confirmed: false` holds a
	 *   value that the owner did not prove yet.
	 * - Every other flow gives the stored identity behind the access token, as it stands before the flow changes it.
	 */
	identity?: AuthDanceIdentity;
}

/**
 * Returns the choreography for the dance in progress, or `false` to disable the flow. Give it to
 * `AuthDanceApiOptions.choreography`.
 *
 * The library can call it more than one time for one request. Keep it fast, and keep what it reads from a slow store.
 *
 * The library keeps the result of its check for each tree object, so the function can return the same tree again
 * at no cost. Do not change a tree after the function returns it. Return a new tree instead.
 *
 * @returns The tree, or `false`. With `false`, the flow raises `FlowDisabledError`. An enroll, a rotate, a subscribe
 * and a delete walk no tree, so they read only whether the answer is `false`.
 */
export type AuthDanceChoreographyFunction = (
	context: AuthDanceChoreographyContext,
) => AuthDanceChoreography | false | Promise<AuthDanceChoreography | false>;

/** Everything `AuthDanceApi` needs to run the dance. */
export interface AuthDanceApiOptions {
	/** Where the library delivers a message, keyed by the channel name a component asks for. */
	channels: Record<string, AuthDanceChannel>;
	/**
	 * The declaration the sign-in, the sign-up, the recover, the unenroll and the unsubscribe flow read. Give a tree, or
	 * a function that returns the tree for the dance in progress.
	 *
	 * Every complete path needs one step that proves control, a challenge or a component that sets `proves`. An
	 * address alone names an identity and proves nothing, so `choice("email", "passkey")` is refused. The
	 * constructor raises `InvalidChoreographyError` for such a path, and `UnknownComponentError` for a step that
	 * `components` does not declare.
	 *
	 * A function lets the policy change with the flow and with the owner. The library calls it each time a flow reads
	 * the choreography, with the flow, the steps already done and the identity as it stands. The constructor cannot
	 * read a function, so a flow checks each tree that the function returns the same way, before it uses it.
	 *
	 * A function that returns `false` disables the flow. The flow raises `FlowDisabledError` at its start, and at each
	 * later step of a dance that started before. The library asks for each of the nine flows, so a function can
	 * disable a flow that walks no tree, a delete for example.
	 *
	 * The state holds only the names of the steps already done. The tree that the function returns must keep these
	 * steps as the start of a path, or the library raises `ComponentNotInChoreographyError`.
	 *
	 * An answer that changes with the records of the identity tells something to each person who knows the address:
	 * the next prompt, or that the flow is disabled for that identity. Before a step proves control, change the answer
	 * only on what the address itself tells, its domain for example.
	 *
	 * @example
	 * ```ts
	 * // No registration. A suspended identity signs in no more.
	 * choreography: ({ flow, path, identity }) => {
	 * 	if (flow === "sign-up") return false;
	 * 	if (flow === "sign-in" && path.includes("password") && identity?.data?.suspended) return false;
	 * 	return sequence("email", "password");
	 * },
	 * ```
	 */
	choreography: AuthDanceChoreography | AuthDanceChoreographyFunction;
	/** What each step does, keyed by the name the choreography and the prompts use. */
	components: Record<string, AuthDanceComponent>;
	/**
	 * How each component recovers. A component you omit recovers through the derived rule: a sign-in without that
	 * component, through every complete path that holds it.
	 *
	 * - `false`: the component is not recoverable. `recover` raises `ComponentNotRecoverableError`.
	 * - A choreography: the recovery dance for that component, in place of the derived one. For example
	 *   `{ password: sequence("email", "backup-code") }`.
	 *
	 * The constructor raises `InvalidChoreographyError` for a key that is not a step of `choreography`, and for an
	 * entry that names the key itself or an undeclared component. It also raises it for an entry with a path that
	 * holds no identification, that proves control before its first identification, or that holds no step that
	 * proves control.
	 *
	 * With a function in `choreography`, the constructor does not check the keys, and the derived rule reads the tree
	 * that the function returns for the recovery in progress. When that tree holds no step of the component, the
	 * component is not recoverable for that identity. A function that returns `false` for `recover` disables every
	 * recovery, an entry of this map included.
	 *
	 * @defaultValue Every component recovers through the derived rule.
	 */
	recovery?: Record<string, AuthDanceChoreography | false>;
	/** The base64url key that encrypts the state. It signs nothing. Keep it in a secret store. */
	secret: string;
	/**
	 * The private JWKs that sign every minted token, ES256, EdDSA, RS256 or PS256. Generate one with
	 * `generateSigningKey`, and keep it in a secret store.
	 *
	 * The first key signs. Every key verifies, so a token stays valid after a rotation for as long as its key stays in
	 * the list. A key after the first can hold its public part only. `jwks()` publishes the public part of each key.
	 *
	 * The constructor raises `TypeError` for a list `AuthDanceKeys` refuses.
	 */
	keys: AuthDanceSigningKey["jwk"][];
	/** Where identities, sessions, one-time codes and rate limit counters live. */
	storage: AuthDanceStorage;
	/** How long a flow, a token and the elevated window last, in seconds. */
	durations?: {
		/** How long a sign-in state stays valid. @defaultValue 300 */
		sign_in?: number;
		/** How long a sign-up state stays valid. @defaultValue 300 */
		sign_up?: number;
		/** How long an enroll state stays valid. @defaultValue 300 */
		enroll?: number;
		/** How long an unenroll confirmation stays valid. @defaultValue 300 */
		unenroll?: number;
		/** How long a rotate state stays valid, across both of its validation rounds. @defaultValue 300 */
		rotate?: number;
		/** How long a recover state stays valid, across the whole reset. @defaultValue 300 */
		recover?: number;
		/** How long a subscribe state stays valid. @defaultValue 300 */
		subscribe?: number;
		/** How long an unsubscribe confirmation stays valid. @defaultValue 300 */
		unsubscribe?: number;
		/** How long a delete confirmation stays valid. @defaultValue 300 */
		delete?: number;
		/** How long an access token stays valid, for a dance and for every client of the oauth2 module. @defaultValue 300 */
		access?: number;
		/**
		 * How long a session lasts: the session of a sign-in from the sign-in, and a grant of the oauth2 module from its
		 * consent. Its refresh tokens stay valid until it ends, and a refresh never extends it. @defaultValue 86400
		 */
		refresh?: number;
		/**
		 * The window after a sign-in in which a session may still run a sensitive flow. Past this window `enroll`,
		 * `unenroll`, `rotate`, `subscribe`, `unsubscribe` and `delete` raise `FreshSignInRequiredError`. A sign-out
		 * needs no fresh sign-in. A refresh keeps `auth_time` unchanged and never re-opens the window.
		 * @defaultValue 300
		 */
		elevated?: number;
	};
	/** The rate limit buckets. Any bucket you omit keeps its default. */
	limits?: {
		/** The per-identity buckets `AuthDanceApi` consumes. */
		identity?: AuthDanceIdentityRateLimits;
		/** The per-address buckets the HTTP layer consumes. `AuthDanceApi` never reads them. */
		address?: AuthDanceAddressRateLimits;
	};
	/** How the minted tokens present themselves, for a dance and for every client of the oauth2 module. */
	tokens: {
		/**
		 * The `iss` claim of every minted token. It is also the `aud` of a token for a client with no `audience`, and the
		 * `client_id` of the tokens of a dance. The encrypted state carries the same `iss` claim, and the library checks
		 * that claim every time it reads a state back.
		 *
		 * An `https:` URL with no query and no fragment, RFC 8414 §2, for example `https://auth.example.com`. `http:`
		 * passes only for `localhost`, `127.0.0.1` and `[::1]`. The constructor raises `TypeError` for any other value.
		 */
		issuer: string;
		/**
		 * The scopes the server knows, keyed by name. A dance grants every one of them. A client of the oauth2 module
		 * gets the ones it asks for and the owner consents to. Each name is a scope token of RFC 6749 §3.3: printable
		 * ASCII with no space, no `"` and no `\`. The constructor raises `TypeError` for any other name.
		 *
		 * `account` is always known: it opens the management routes. Declare it here to change its description or its
		 * claims.
		 *
		 * @defaultValue `account` only.
		 */
		scopes?: Record<string, AuthDanceScope>;
		/** Maps the scopes of a token to its claims, from any source. @defaultValue The `claims` of each scope. */
		claims?: AuthDanceClaimsMapper;
	};
	/**
	 * The listeners the library calls after it changes an identity or a session. Any hook you omit reports nothing.
	 * @defaultValue No listener.
	 */
	hooks?: AuthDanceApiHooks;
	/**
	 * Whether a completed `rotate` or `recover` deletes the other sessions of the identity, the grants of the oauth2
	 * module included. A rotate keeps the session that ran it. A recover runs with no session, so it deletes every
	 * session.
	 * @defaultValue `true`
	 */
	revokeSessionsOnReset?: boolean;
}

// RFC 8414 §2: the issuer is an `https:` URL with no query and no fragment. `http:` passes for a loopback host, so a
// test or a local server runs without TLS. The value goes out as it is, because `iss` must match it exactly.
function checkIssuer(issuer: unknown): string {
	const url = typeof issuer === "string" ? URL.parse(issuer) : null;
	if (typeof issuer !== "string" || !url) {
		throw new TypeError(`tokens.issuer ${issuer} is not a URL, for example https://auth.example.com`);
	}
	const loopback = url.hostname === "localhost" || url.hostname === "127.0.0.1" || url.hostname === "[::1]";
	if (url.protocol !== "https:" && !(url.protocol === "http:" && loopback)) {
		throw new TypeError(`tokens.issuer ${issuer} is not an https: URL`);
	}
	if (issuer.includes("?") || issuer.includes("#")) {
		throw new TypeError(`tokens.issuer ${issuer} has a query or a fragment`);
	}
	return issuer;
}

/** The `typ` header of an access token, RFC 9068 §2.1. */
export const ACCESS_TOKEN_TYPE = "at+jwt";
/** The `typ` header of a refresh token. A refresh token never passes as an access token, RFC 8725 §3.11. */
export const REFRESH_TOKEN_TYPE = "rt+jwt";

/** What a valid access token or refresh token of this issuer carries. */
export interface AuthDanceToken {
	/** The `sub`: the identity id, or the client id for client credentials. */
	subject: string;
	/** The client the token was issued to, its `client_id`. A dance gives the issuer. */
	client_id: string;
	/** The scopes of the token. */
	scope: string[];
	/** The session the token belongs to, its `sid`. Absent for client credentials. */
	session_id?: string;
	/** The moment of the sign-in behind the session, in seconds since the epoch. Absent for client credentials. */
	auth_time?: number;
	/** Every claim of the token, the claims of its scopes included. */
	claims: JWTPayload;
}

/**
 * Reads the claims every token of this library carries. It checks no signature, no `typ`, no `iss`, no `aud` and no
 * `exp`: verify the token first.
 *
 * @returns `undefined` when `sub`, `client_id` or `scope` is not a string, or `sid` or `auth_time` has the wrong type.
 */
export function readToken(payload: JWTPayload): AuthDanceToken | undefined {
	const { sub, client_id, scope, sid, auth_time } = payload;
	if (
		typeof sub !== "string" ||
		typeof client_id !== "string" ||
		typeof scope !== "string" ||
		(sid !== undefined && typeof sid !== "string") ||
		(auth_time !== undefined && typeof auth_time !== "number")
	) {
		return undefined;
	}
	return {
		subject: sub,
		client_id,
		scope: scope.split(" ").filter((name) => name !== ""),
		...(typeof sid === "string" ? { session_id: sid } : {}),
		...(typeof auth_time === "number" ? { auth_time } : {}),
		claims: payload,
	};
}

/** The buckets `AuthDanceApi` uses when `limits.identity` omits one. */
export const IdentityRateLimits: Required<AuthDanceIdentityRateLimits> = {
	verify: { limit: 10, window: 5 * 60 },
	send: { limit: 5, window: 5 * 60 },
	manage: { limit: 20, window: 5 * 60 },
	refresh: { limit: 60, window: 5 * 60 },
	recipient: { limit: 5, window: 15 * 60 },
};

interface AuthDanceAdvance {
	state: AuthDanceState;
	path: string[];
	// The identity the dance resolved. A sign-in has none until a step resolves one.
	identity: AuthDanceIdentity | undefined;
	expireAt: Date;
	flow: string;
	name?: string;
	persist?: boolean;
	address?: string;
	userAgent?: string;
	// The session that ran a rotate. A reset deletes every other session of the identity.
	keepSessionId?: string;
}

/**
 * The state machine of the library. It performs the dance the choreography declares. It covers nine flows:
 * sign-in, sign-up, enroll, unenroll, rotate, recover, subscribe, unsubscribe and delete.
 *
 * A flow method returns the first prompt together with the state. The state is a JWE the client keeps and returns
 * with every later call. The client then calls `submitPrompt` until the answer carries the tokens or a plain
 * success result, and `back` to take the dance back one step. With a state store in `options.storage`, the JWE holds
 * only the id of the record that holds the state.
 *
 * Each method raises an `AuthDanceError` for a failure the caller can act on. Any other failure escapes as
 * `AuthDanceUnknownError` and carries the original failure in `cause`. `verifyAccessToken` and `mintTokens` let
 * an unexpected failure escape as it stands.
 *
 * @example
 * ```ts
 * const started = await api.signIn();
 * const next = await api.submitPrompt({ name: "email", value: "john.doe@example.com", state: started.state });
 * ```
 */
export class AuthDanceApi {
	#options: AuthDanceApiOptions;
	#decodedSecret: Uint8Array;
	#keys: AuthDanceKeys;
	#issuer: string;
	// The derived recovery choreographies, for each choreography object they derive from.
	#recoveryCache = new WeakMap<AuthDanceChoreography, Map<string, AuthDanceChoreography | null>>();
	// The trees of a choreography function that passed the check of the constructor.
	#checked = new WeakSet<AuthDanceChoreography>();
	// The id the state store gave each state this instance read back. A step writes the same record again under it.
	#storeIds = new WeakMap<AuthDanceState, string>();

	/**
	 * Builds the state machine from a policy. It decodes `options.secret` one time and keeps the raw key. It checks
	 * `options.keys` and `options.tokens.issuer`, and imports no key: the first token imports the key that signs it.
	 *
	 * It checks `options.choreography` when it is a tree. It never calls a choreography function: a flow checks each
	 * tree that the function returns, before it uses it.
	 *
	 * @throws {TypeError} When `options.keys` holds a key `AuthDanceKeys` refuses, when `options.tokens.issuer` is not an
	 * `https:` URL, or when a name of `options.tokens.scopes` is not a scope token.
	 * @throws UnknownComponentError when a step of the choreography names a component `options.components` does not
	 * declare.
	 * @throws InvalidChoreographyError when a complete path of the choreography has no step that proves control, or
	 * has a step that proves control before its first identification.
	 */
	constructor(options: AuthDanceApiOptions) {
		this.#options = options;
		this.#decodedSecret = decode(this.#options.secret);
		this.#keys = new AuthDanceKeys(options.keys);
		this.#issuer = checkIssuer(options.tokens?.issuer);
		for (const scope of Object.keys(options.tokens.scopes ?? {})) {
			if (!isScopeToken(scope)) {
				throw new TypeError(`scope ${JSON.stringify(scope)} is not a scope token of RFC 6749 §3.3`);
			}
		}
		const { choreography } = options;
		if (typeof choreography !== "function") {
			this.#checkChoreography(choreography);
		}
		for (const [name, recovery] of Object.entries(options.recovery ?? {})) {
			// A choreography function can return a tree with this step for one identity only.
			if (typeof choreography !== "function" && !this.#isChoreographyComponent(choreography, name)) {
				throw new InvalidChoreographyError(`recovery names ${name}, which is not a step of the choreography`);
			}
			if (recovery !== false) {
				this.#checkRecoveryChoreography(name, recovery);
			}
		}
	}

	// Every step of the tree is declared, and every complete path proves control at or after its first identification.
	#checkChoreography(choreography: AuthDanceChoreography): void {
		for (const { component, path } of walk(choreography)) {
			if (component && !this.#options.components[component.component]) {
				throw new UnknownComponentError(component.component);
			}
			if (!component) {
				this.#requireProof(path.map((c) => c.component));
				this.#requireProofAfterIdentification(path.map((c) => c.component));
			}
		}
	}

	// The answer of `options.choreography` for the dance in progress, unchecked. A tree answers the same for every
	// flow. A function that answers `false` disables the flow, so every read of the choreography stops a disabled flow.
	async #askChoreography(context: AuthDanceChoreographyContext): Promise<unknown> {
		const option = this.#options.choreography;
		if (typeof option !== "function") {
			return option;
		}
		// The path is a copy, so a change to it does not reach the state.
		const answer: unknown = await option({ ...context, path: [...context.path] });
		if (answer === false) {
			throw new FlowDisabledError(context.flow);
		}
		return answer;
	}

	// The tree of the dance in progress. A tree from a choreography function gets the check of the constructor one
	// time for each tree object. The tree of `options.choreography` got it in the constructor.
	async #policy(context: AuthDanceChoreographyContext): Promise<AuthDanceChoreography> {
		const answer = await this.#askChoreography(context);
		if (answer === this.#options.choreography) {
			return answer as AuthDanceChoreography;
		}
		if (typeof answer !== "object" || answer === null) {
			throw new InvalidChoreographyError("the choreography function returned no choreography");
		}
		const choreography = answer as AuthDanceChoreography;
		if (!this.#checked.has(choreography)) {
			this.#checkChoreography(choreography);
			this.#checked.add(choreography);
		}
		return choreography;
	}

	// A step that walks no tree asks only whether its flow runs: each step of an enroll, a rotate, a subscribe and a
	// delete, and the steps of a recover after its recovery dance.
	async #requireFlow(flow: AuthDanceChoreographyFlow, identity: AuthDanceIdentity, path: string[] = []): Promise<void> {
		await this.#askChoreography({ flow, path, identity });
	}

	// The session and the identity behind the state of a flow that needs an access token. A flow that the choreography
	// function disables stops here.
	async #stateIdentity(state: {
		kind: AuthDanceChoreographyFlow;
		sessionId: string;
	}): Promise<{ session: AuthDanceSession; identity: AuthDanceIdentity }> {
		const found = await this.#getSessionAndIdentity(state.sessionId);
		await this.#requireFlow(state.kind, found.identity);
		return found;
	}

	// An entry of `options.recovery` never names the component it resets, and each of its paths is a recovery path.
	#checkRecoveryChoreography(name: string, recovery: AuthDanceChoreography): void {
		for (const { component, path } of walk(recovery)) {
			if (component?.component === name) {
				throw new InvalidChoreographyError(`the recovery of ${name} names ${name} itself`);
			}
			if (component && !this.#options.components[component.component]) {
				throw new InvalidChoreographyError(`the recovery of ${name} names ${component.component}, which is not declared`);
			}
			if (!component && !this.#isRecoveryPath(path.map((c) => c.component))) {
				throw new InvalidChoreographyError(
					`the recovery of ${name} has a path ${path.map((c) => c.component).join(" -> ")} that has no identification, proves control before its first identification, or proves nothing`,
				);
			}
		}
	}

	// A recovery path holds an identification, because something has to resolve the identity, and one step that
	// proves control. No step before the first identification proves control, because it runs with no identity.
	#isRecoveryPath(path: string[]): boolean {
		const first = this.#firstIdentification(path);
		return (
			first !== -1 &&
			path.slice(0, first).every((name) => !this.#provesInRecovery(name)) &&
			path.some((name) => this.#provesInRecovery(name))
		);
	}

	// The index of the first identification of a path, or -1 for a path with none.
	#firstIdentification(path: string[]): number {
		return path.findIndex((name) => this.#options.components[name]?.kind === "identification");
	}

	// Inside a recovery, a non-proving identification that can verify itself proves control through its verification.
	#provesInRecovery(name: string): boolean {
		const authComponent = this.#options.components[name];
		return this.#proves(name) || (authComponent?.kind === "identification" && authComponent.verifiable);
	}

	// Whether a recovery step runs the verification of the component after `verifyPrompt` resolves the identity.
	#needsRecoveryProof(name: string): boolean {
		return !this.#proves(name) && this.#provesInRecovery(name);
	}

	// The recovery dance of a component: the entry of `options.recovery`, or a sign-in without the component. Returns
	// `null` for a component that is not recoverable. The derived result is cached for each choreography object.
	//
	// `context` is the recovery in progress: the steps of its dance already done, and the identity once a step resolved
	// it. The choreography answers first, so a function that disables the recover stops an entry of `options.recovery`
	// too.
	async #recoveryChoreography(name: string, context: Omit<AuthDanceChoreographyContext, "flow">): Promise<AuthDanceChoreography | null> {
		const choreography = await this.#policy({ flow: "recover", ...context });
		const explicit = this.#options.recovery?.[name];
		if (explicit !== undefined) {
			return explicit === false ? null : explicit;
		}
		let cache = this.#recoveryCache.get(choreography);
		if (!cache) {
			cache = new Map();
			this.#recoveryCache.set(choreography, cache);
		}
		const cached = cache.get(name);
		if (cached !== undefined) {
			return cached;
		}
		const branches: AuthDanceChoreography[] = [];
		for (const { component, path } of walk(choreography)) {
			const names = path.map((c) => c.component);
			if (component !== null || !names.includes(name)) {
				continue;
			}
			const remaining = names.filter((step) => step !== name);
			if (this.#isRecoveryPath(remaining)) {
				branches.push(sequence(...remaining));
			}
		}
		const derived = branches.length > 0 ? simplify(choice(...branches)) : null;
		cache.set(name, derived);
		return derived;
	}

	async #requireRecoveryChoreography(name: string, context: Omit<AuthDanceChoreographyContext, "flow">): Promise<AuthDanceChoreography> {
		const recovery = await this.#recoveryChoreography(name, context);
		if (!recovery) {
			throw new ComponentNotRecoverableError(name);
		}
		return recovery;
	}

	// A component can answer a submitted value with another prompt of the same step. The choreography does not move,
	// so the next answer comes to the same step. The state carries what the round kept, for that step only.
	async #followPrompt(
		authComponent: AuthDanceComponent,
		name: string,
		value: unknown,
		ctx: AuthDanceComponentContext,
		state: AuthDanceState,
		expireAt: Date,
	): Promise<AuthDanceResponseState | undefined> {
		const followUp: unknown = await authComponent.followPrompt?.(value, ctx);
		if (followUp === undefined || followUp === null) {
			return undefined;
		}
		const prompt: unknown = typeof followUp === "object" ? (followUp as AuthDanceFollowUp).prompt : undefined;
		if (typeof prompt !== "object" || prompt === null || (prompt as AuthDancePromptInput).kind !== "input") {
			throw new TypeError(`followPrompt of ${name} must return one input prompt in a follow-up, or nothing`);
		}
		const data = (followUp as AuthDanceFollowUp).followUp;
		return {
			state: await this.#encryptState(state, expireAt, data === undefined ? { component: name } : { component: name, data }),
			prompt: { ...(prompt as AuthDancePromptInput), name },
			expireAt,
		};
	}

	// Whether an accepted value of the component proves control, and does not only name an identity.
	#proves(name: string): boolean {
		const authComponent = this.#options.components[name];
		return authComponent !== undefined && (authComponent.proves ?? authComponent.kind === "challenge");
	}

	// A complete path with no proving step mints tokens for anyone who knows an identifier.
	#requireProof(path: string[]): void {
		if (!path.some((name) => this.#proves(name))) {
			throw new InvalidChoreographyError(
				`path ${path.join(" -> ")} has no step that proves control; add a challenge, for example sequence("email", "otp")`,
			);
		}
	}

	// A step before the first identification of a path runs with no identity. It cannot prove control, because
	// nothing tells whose control it proves.
	#requireProofAfterIdentification(path: string[]): void {
		const first = this.#firstIdentification(path);
		const early = path.slice(0, first === -1 ? path.length : first).find((name) => this.#proves(name));
		if (early !== undefined) {
			throw new InvalidChoreographyError(
				`path ${path.join(" -> ")} proves control in ${early} before an identification resolves the identity; move ${early} after the identification`,
			);
		}
	}

	// Judges one answer to a step. Only `true` and a non-empty identity id accept the value. Every other answer,
	// `undefined` included, rejects it. An id that names no stored identity rejects it too, with the same code as a
	// wrong value, so a prober cannot tell which component answers with a stale id.
	//
	// A step that does not prove control can answer `true` before any step resolved an identity, a proof of work for
	// example. The method then returns `undefined`. A step that proves control needs an identity, so its proof binds
	// to that identity.
	async #acceptStep(
		authComponent: AuthDanceComponent,
		name: string,
		value: unknown,
		ctx: AuthDanceComponentContext,
		identity: AuthDanceIdentity | undefined,
		proves: (name: string) => boolean,
	): Promise<AuthDanceIdentity | undefined> {
		const answer: unknown = await authComponent.verifyPrompt(value, ctx);
		if (answer === true) {
			if (!identity && proves(name)) {
				throw new IdentityNotResolvedError(name);
			}
			return identity;
		}
		if (typeof answer !== "string" || answer === "") {
			throw new InvalidPromptValueError(name);
		}
		if (identity) {
			if (answer !== identity.id) {
				throw new IdentityMismatchError(name);
			}
			return identity;
		}
		const resolved = await this.#options.storage.getIdentity(answer);
		if (!resolved) {
			throw new InvalidPromptValueError(name);
		}
		return resolved;
	}

	/** The storage this instance reads and writes. */
	get storage(): AuthDanceStorage {
		return this.#options.storage;
	}

	/** The keys that sign and verify every token of this instance, built from `options.keys`. */
	get keys(): AuthDanceKeys {
		return this.#keys;
	}

	/** The `iss` of every token of this instance, `options.tokens.issuer` as it was given. */
	get issuer(): string {
		return this.#issuer;
	}

	/** The `client_id` of the tokens a dance mints: the issuer. */
	get clientId(): string {
		return this.#issuer;
	}

	/** How long a new session lasts, in seconds: `durations.refresh`. */
	get sessionDuration(): number {
		return this.#options.durations?.refresh ?? 24 * 60 * 60;
	}

	/** Every scope the server knows: `options.tokens.scopes`, with `account` when it does not declare it. */
	get scopes(): Record<string, AuthDanceScope> {
		return { [ACCOUNT_SCOPE]: AccountScope, ...this.#options.tokens.scopes };
	}

	/**
	 * The public JWK Set of `options.keys`, RFC 7517 §5. A relying party checks a token with it, and needs no secret.
	 * `GET /.well-known/jwks.json` serves it.
	 *
	 * @returns Each key with `kid`, `alg`, `use: "sig"` and its public members. No private member.
	 */
	jwks(): { keys: JsonWebKey[] } {
		return this.#keys.jwks();
	}

	// An AuthDanceError passes through. Any other failure becomes an AuthDanceUnknownError.
	async #guard<T>(method: string, fn: () => Promise<T>): Promise<T> {
		try {
			return await fn();
		} catch (cause) {
			if (cause instanceof AuthDanceError) {
				throw cause;
			}
			throw new AuthDanceUnknownError(`${method} failed`, { cause });
		}
	}

	async #emit<TKey extends Exclude<keyof AuthDanceApiHooks, "onError">>(
		hook: TKey,
		event: Parameters<NonNullable<AuthDanceApiHooks[TKey]>>[0],
	): Promise<void> {
		const listener = this.#options.hooks?.[hook] as ((event: unknown) => void | Promise<void>) | undefined;
		if (!listener) {
			return;
		}
		try {
			await listener(event);
		} catch (cause) {
			try {
				await this.#options.hooks?.onError?.({ hook, cause });
			} catch {
				// Nowhere left to report to.
			}
		}
	}

	#sendMessage(message: AuthDanceMessage): Promise<void> {
		const ch = this.#options.channels[message.recipient.component];
		if (!ch) {
			throw new UnknownChannelError(message.recipient.component);
		}
		return ch.sendMessage(message);
	}

	/**
	 * Sends a message to one identity over a channel it subscribes to.
	 *
	 * @param identityId The id of the identity to reach.
	 * @param channel The name of the channel, as `options.channels` declares it.
	 * @param message The subject and the content. The method itself adds the recipient.
	 * @throws IdentityNotFoundError when storage holds no identity under `identityId`.
	 * @throws ChannelNotSubscribedError when the identity carries no channel component of that name.
	 * @throws UnknownChannelError when `options.channels` declares no channel of that name.
	 */
	sendMessageTo(identityId: string, channel: string, message: Omit<AuthDanceMessage, "recipient">): Promise<AuthDanceResponseResult> {
		return this.#guard("sendMessageTo", async () => {
			const identity = await this.#options.storage.getIdentity(identityId);
			if (!identity) {
				throw new IdentityNotFoundError(identityId);
			}
			const identityChannel = identity.components.find(
				(c): c is AuthDanceIdentityChannel => c.kind === "channel" && c.component === channel,
			);
			if (!identityChannel) {
				throw new ChannelNotSubscribedError(channel);
			}
			await this.#sendMessage({
				...message,
				recipient: identityChannel,
			});
			return { success: true };
		});
	}

	/**
	 * Sends a message that already names its recipient. The recipient is a channel component.
	 *
	 * @throws UnknownChannelError when `options.channels` declares no channel the recipient names.
	 */
	sendMessage(message: AuthDanceMessage): Promise<AuthDanceResponseResult> {
		return this.#guard("sendMessage", async () => {
			await this.#sendMessage(message);
			return { success: true };
		});
	}

	/**
	 * Mints the tokens of one session, or of a client that acts for itself. A dance, a refresh and every grant type of
	 * the oauth2 module mint through this method, so their tokens are the same tokens.
	 *
	 * The access token is an RFC 9068 JWT with `typ: at+jwt`. The refresh token is a JWT with `typ: rt+jwt`, with no claim
	 * of a scope, and it stays valid until the session ends. Checking either one reads no storage.
	 *
	 * @param options `scopes` are the scopes of the access token. `granted` are the scopes of the refresh token, the
	 * scopes the owner granted, `scopes` by default: a refresh that narrows the access token keeps the refresh token
	 * whole, RFC 6749 §6. Without `session`, the token is for a client that acts for itself, client credentials:
	 * `identity` is then absent too, `sub` is `client_id`, and no refresh token comes out. `audience` is the `aud` of
	 * the access token, the issuer by default. `refresh: false` mints no refresh token.
	 * @returns The tokens, and the claims of the scopes the access token carries.
	 * @throws ClaimsMapperError when the `claims` mapper fails.
	 */
	async mintTokens(options: {
		client_id: string;
		scopes: string[];
		granted?: string[];
		grant_type: AuthDanceGrantType;
		session?: AuthDanceSession;
		identity?: AuthDanceIdentity;
		authTime?: number;
		audience?: string;
		refresh?: boolean;
	}): Promise<{ tokens: AuthDanceTokenResponse; claims: AuthDanceClaims }> {
		const subject = options.identity?.id ?? options.client_id;
		const claims = await resolveClaims(
			{
				client_id: options.client_id,
				identity: options.identity,
				subject,
				scopes: options.scopes,
				session_id: options.session?.id,
				grant_type: options.grant_type,
				target: "access_token",
			},
			this.scopes,
			this.#options.tokens.claims,
		);
		const iat = Math.floor(Date.now() / 1000);
		const expiresIn = this.#options.durations?.access ?? 5 * 60;
		const common = {
			iss: this.#issuer,
			sub: subject,
			client_id: options.client_id,
			scope: options.scopes.join(" "),
			...(options.session === undefined ? {} : { sid: options.session.id }),
			...(options.authTime === undefined ? {} : { auth_time: options.authTime }),
			iat,
		};
		const access_token = await this.#keys.sign(
			{ ...claims, ...common, aud: options.audience ?? this.#issuer, jti: ksuid(), exp: iat + expiresIn },
			{ typ: ACCESS_TOKEN_TYPE },
		);
		const tokens: AuthDanceTokenResponse = { access_token, token_type: "Bearer", expires_in: expiresIn, scope: common.scope };
		if (options.session !== undefined && options.refresh !== false) {
			const exp = Math.floor(new Date(options.session.expireAt).getTime() / 1000);
			const scope = (options.granted ?? options.scopes).join(" ");
			tokens.refresh_token = await this.#keys.sign(
				{ ...common, scope, aud: this.#issuer, jti: ksuid(), exp, refresh_counter: options.session.refreshCounter },
				{ typ: REFRESH_TOKEN_TYPE },
			);
		}
		return { tokens, claims };
	}

	// Every failure reads the same to the caller: `undefined`.
	async #verifyToken(token: string, typ: string, audience: string): Promise<AuthDanceToken | undefined> {
		const payload = await this.#keys
			.verify(token, { issuer: this.#issuer, typ, audience, requiredClaims: ["sub", "client_id", "scope", "jti", "iat", "exp"] })
			.catch(() => undefined);
		return payload && readToken(payload);
	}

	// A valid session is not enough for a management action. A refresh carries `auth_time` forward unchanged,
	// so it cannot extend this window.
	#requireFreshSignIn(authTime: number): void {
		const elevated = (this.#options.durations?.elevated ?? 5 * 60) * 1000;
		if (Date.now() - authTime * 1000 > elevated) {
			throw new FreshSignInRequiredError();
		}
	}

	// A bucket keys on the subject of the call: the session behind an access token, or the identity the state
	// resolved. A call with neither one keys on nothing here. The per-address buckets at the edge cover it.
	async #consumeRateLimit(bucket: keyof AuthDanceIdentityRateLimits, subject: string | undefined): Promise<void> {
		if (!subject) {
			return;
		}
		const { limit, window } = this.#options.limits?.identity?.[bucket] ?? IdentityRateLimits[bucket];
		const { allowed, retryAfter } = await this.#options.storage.consumeRateLimit(`${bucket}:${subject}`, limit, window * 1000);
		if (!allowed) {
			throw new RateLimitedError(retryAfter);
		}
	}

	// The subject of a state. A sign-up mints its identity id one time, and a replay of the state keeps it, so a
	// replay does not reset the bucket.
	#stateSubject(state: AuthDanceState): string | undefined {
		if (state.kind === "sign-in" || state.kind === "recover") {
			return state.identityId && `identity:${state.identityId}`;
		}
		if (state.kind === "sign-up") {
			return `identity:${state.identityId}`;
		}
		return `session:${state.sessionId}`;
	}

	// The subject of the `recipient` bucket: a SHA-256 of the channel and the recipient, so no address reaches a rate
	// limiter key. Sorted keys make two spellings of one record share a bucket.
	async #recipientSubject(recipient: AuthDanceIdentityChannel): Promise<string> {
		const canonical = (value: unknown): string => {
			if (Array.isArray(value)) {
				return `[${value.map(canonical).join(",")}]`;
			}
			if (value !== null && typeof value === "object") {
				const record = value as Record<string, unknown>;
				return `{${Object.keys(record)
					.sort()
					.map((key) => `${JSON.stringify(key)}:${canonical(record[key])}`)
					.join(",")}}`;
			}
			return JSON.stringify(value) ?? "null";
		};
		const digest = await crypto.subtle.digest(
			"SHA-256",
			new TextEncoder().encode(`${recipient.component}\n${canonical(recipient.data ?? {})}`),
		);
		return hex.encode(new Uint8Array(digest));
	}

	// The phase the flow waits in. Both step methods dispatch on it. A state that holds an unproven value takes
	// the validation branch. Every other state takes the prompt branch. A sign-in has no validation phase, and
	// a confirmation-only flow — unenroll, unsubscribe, delete — has none either.
	async #awaitsValidation(state: AuthDanceState): Promise<boolean> {
		switch (state.kind) {
			case "sign-up":
				// #signUpWalk counts confirmed components only. The walk stays on the same step until the proof lands.
				return (await this.#signUpPending(state)) !== undefined;
			case "enroll":
				return this.#isPending(state.components, state.component);
			case "rotate":
				// Two rounds: control of the enrolled value, then the replacement it collects once control is proven.
				return !state.verified || this.#isPending(state.components, state.component);
			case "recover":
				// An identification that resolved the identity waits for its proof. Once the recovery dance completes, the
				// replacement waits for its own.
				return state.proving !== undefined || (state.verified && this.#isPending(state.components, state.component));
			case "subscribe":
				return state.validating;
			default:
				return false;
		}
	}

	// The record a validation covers: the identification or challenge the flow names, collected and unproven.
	// One component can contribute more than one record, so the name has to match. A replayed state of a
	// finished flow stays on the collect branch and answers COMPONENT_ALREADY_COLLECTED.
	#isPending(components: AuthDanceIdentityComponent[], name: string): boolean {
		return components.some((c) => c.kind !== "channel" && c.component === name && !c.confirmed);
	}

	// The name of the component of the current sign-up step that waits for its validation, or `undefined` for none.
	async #signUpPending(state: AuthDanceStateSignUp): Promise<string | undefined> {
		const { nextMove } = await this.#signUpWalk(state);
		if (nextMove === null) {
			return undefined;
		}
		const offered = nextMove.kind === "component" ? [nextMove.component] : nextMove.components.map((c) => c.component);
		return offered.find((name) => this.#isPending(state.components, name));
	}

	/**
	 * Exchanges a refresh token for a new pair of tokens on the same session, RFC 6749 §6. The `/refresh-token` route
	 * takes the tokens of a dance. The token endpoint of the oauth2 module takes the tokens of its clients, once it has
	 * authenticated the client, and passes `options.client_id`.
	 *
	 * Checking the refresh token reads no storage. The exchange then reads the session the token names, so a sign-out,
	 * a delete, a reset or a revocation stops it, and the identity, to fill the claims. Each exchange gives a new
	 * refresh token and stops the old one, RFC 9700 §4.14.2: the session counts its refreshes, and only the refresh
	 * token with the current count passes. An old refresh token that comes back revokes the session and fires
	 * `onSessionDeleted`, because two parties then hold its tokens. Two exchanges of the same refresh token at the same
	 * time can both pass: the count is not an atomic write. The new tokens keep the `auth_time` of the sign-in, so a
	 * refresh never re-opens the elevated window. A completed exchange writes the session and fires
	 * `onSessionRefreshed`.
	 *
	 * @param options `client_id` is the client the token must belong to, the issuer by default. `scope` narrows the new
	 * access token to some of the scopes of the refresh token. `audience` is the `aud` of the new access token, the
	 * issuer by default.
	 * @returns A new access token and refresh token, plus the session and the claims of the scopes.
	 * @throws InvalidRefreshTokenError when the token is tampered with, expired, missing a claim (`refresh_counter`
	 * included), of another client, or used before. A token used before also revokes its session.
	 * @throws InsufficientScopeError when `options.scope` is empty or holds a scope the refresh token does not hold.
	 * @throws RateLimitedError when the `refresh` bucket of the session is empty.
	 * @throws SessionNotFoundError when the session the token names has expired, was signed out, or was revoked.
	 * @throws IdentityNotFoundError when storage holds no identity for that session.
	 * @throws ClaimsMapperError when the `claims` mapper fails.
	 */
	refreshToken(
		refresh_token: string,
		options: { client_id?: string; scope?: string[]; audience?: string } = {},
	): Promise<AuthDanceResponseTokens> {
		return this.#guard("refreshToken", async () => {
			const token = await this.#verifyToken(refresh_token, REFRESH_TOKEN_TYPE, this.#issuer);
			if (
				!token?.session_id ||
				typeof token.claims.refresh_counter !== "number" ||
				token.client_id !== (options.client_id ?? this.clientId)
			) {
				throw new InvalidRefreshTokenError();
			}
			const scopes = options.scope ?? token.scope;
			if (scopes.length === 0 || scopes.some((scope) => !token.scope.includes(scope))) {
				throw new InsufficientScopeError("the scope must be some of the scopes of the refresh token");
			}
			await this.#consumeRateLimit("refresh", `session:${token.session_id}`);
			const { session: stored, identity } = await this.#getSessionAndIdentity(token.session_id);
			if (stored.identityId !== token.subject || stored.client_id !== token.client_id) {
				throw new SessionNotFoundError(token.session_id);
			}
			// A refresh token of the session that is not the last one was used before: two parties hold the tokens of the
			// session, and the library cannot tell which one is the owner. RFC 9700 §4.14.2.
			const counter = stored.refreshCounter;
			if (token.claims.refresh_counter !== counter) {
				await this.#options.storage.deleteSession(stored.id);
				await this.#emit("onSessionDeleted", { flow: "refresh", session: stored, identity });
				throw new InvalidRefreshTokenError("the refresh token was used before, so its session was revoked");
			}
			const session: AuthDanceSession = { ...stored, refreshCounter: counter + 1 };
			const { tokens, claims } = await this.mintTokens({
				client_id: token.client_id,
				scopes,
				granted: token.scope,
				grant_type: "refresh_token",
				session,
				identity,
				authTime: token.auth_time,
				audience: options.audience,
			});
			// The write comes after the mint: a failed mint leaves the refresh token of the client valid.
			await this.#options.storage.setSession(session);
			await this.#emit("onSessionRefreshed", { flow: "refresh", session, identity });
			return { tokens: tokens as AuthDanceResponseTokens["tokens"], session, identity: { id: identity.id, data: claims } };
		});
	}

	/**
	 * Destroys the session the access token names, or every session of a dance of its identity. A sign-out leaves the
	 * grants of the oauth2 module: each one ends with a revocation, or at the end of its own lifetime.
	 *
	 * A sign-out needs the `account` scope and no fresh sign-in. It fires `onSessionDeleted` one time for each session
	 * it destroys.
	 *
	 * @param access_token The access token of the session to destroy. The token of a grant destroys that grant.
	 * @param others Pass `true` to destroy every session of a dance of the identity, and the session of the token.
	 * @defaultValue `others` is `false`
	 * @throws InsufficientScopeError when the token does not hold `account`.
	 * @throws RateLimitedError when the `manage` bucket of the session is empty.
	 * @throws SessionNotFoundError when the session has already expired or was signed out.
	 * @throws IdentityNotFoundError when storage holds no identity for that session.
	 */
	signOut(access_token: string, others: boolean = false): Promise<AuthDanceResponseResult> {
		return this.#guard("signOut", async () => {
			try {
				const { session, identity } = await this.#unrollAccessToken(access_token);
				await this.#consumeRateLimit("manage", `session:${session.id}`);
				const sessions = await this.#options.storage.listSession(session.identityId);
				const deleted = others ? sessions.filter((s) => s.client_id === this.clientId || s.id === session.id) : [session];
				await Promise.all(deleted.map((s) => this.#options.storage.deleteSession(s.id)));
				for (const s of deleted) {
					await this.#emit("onSessionDeleted", { flow: "sign-out", session: s, identity });
				}
			} catch (cause) {
				if (!(cause instanceof InvalidAccessTokenError)) {
					throw cause;
				}
			}
			return { success: true };
		});
	}

	async #getPromptFromChoreography(options: {
		choreography: AuthDanceChoreographyComponent | AuthDanceChoreographyChoice<AuthDanceChoreographyComponent>;
		stateId: string;
		flow: string;
		identity: AuthDanceIdentity | undefined;
	}): Promise<AuthDancePrompt> {
		const components = "component" in options.choreography ? [options.choreography] : options.choreography.components;
		const prompts = await Promise.all(
			components.map((component) => {
				const authComponent = this.#options.components[component.component];
				if (!authComponent) {
					throw new UnknownComponentError(component.component);
				}
				return authComponent.getPrompt({
					storage: this.#options.storage,
					stateId: options.stateId,
					name: component.component,
					flow: options.flow,
					identity: options.identity,
				});
			}),
		);

		return prompts.length === 1 ? prompts[0] : { kind: "choice", components: prompts };
	}

	#expireAt(duration: number | undefined): Date {
		return new Date(Date.now() + (duration ?? 5 * 60) * 1000);
	}

	async #promptResponse(
		state: AuthDanceState,
		nextMove: AuthDanceChoreographyComponent | AuthDanceChoreographyChoice<AuthDanceChoreographyComponent>,
		expireAt: Date,
		flow: string,
	): Promise<AuthDanceResponseState> {
		const prompt = await this.#getPromptFromChoreography({
			choreography: nextMove,
			stateId: state.id,
			flow,
			identity: undefined,
		});
		return { state: await this.#encryptState(state, expireAt), prompt, expireAt };
	}

	// A dance grants every scope the server knows, to the client of the issuer.
	async #issueTokens(
		identity: AuthDanceIdentity,
		options: { flow: "sign-in" | "sign-up"; expireAt: Date; address?: string; userAgent?: string },
	): Promise<AuthDanceResponseTokens> {
		const scopes = Object.keys(this.scopes);
		const session = await this.#options.storage.createSession({
			identityId: identity.id,
			client_id: this.clientId,
			scopes,
			expireAt: options.expireAt,
			address: options.address,
			userAgent: options.userAgent,
		});
		const { tokens, claims } = await this.mintTokens({
			client_id: this.clientId,
			scopes,
			grant_type: options.flow,
			session,
			identity,
			authTime: Math.floor(Date.now() / 1000),
		});
		return { tokens: tokens as AuthDanceResponseTokens["tokens"], session, identity: { id: identity.id, data: claims } };
	}

	async #advance(options: AuthDanceAdvance): Promise<AuthDanceResponse> {
		const authFlow = options.flow === "sign-in" || options.flow === "sign-up";
		const choreography = authFlow
			? await this.#policy({ flow: options.flow as "sign-in" | "sign-up", path: options.path, identity: options.identity })
			: null;
		const nextMove = choreography ? peek(choreography, options.path) : null;
		if (nextMove === null) {
			if (authFlow) {
				// `options.choreography` can change after the constructor checked it, and the path can join steps of
				// more than one tree when a choreography function changes its answer from one step to the next.
				this.#requireProof(options.path);
			}
			const identity = options.identity;
			if (!identity) {
				// A complete path holds a step that proves control, and that step needs an identity. A path reaches this
				// line with no identity only when the choreography changed after the constructor checked it.
				throw new IdentityNotResolvedError(options.path.at(-1) ?? options.name ?? "");
			}
			if (options.persist) {
				// The sessions go first. If the write of the identity then fails, the old credential still stands and
				// nobody keeps a session they should not have.
				const revoked = await this.#revokeSessions(options, identity);
				this.#confirmLinked(identity.components);
				await this.#options.storage.setIdentity(identity);
				if (options.flow === "sign-up") {
					await this.#emit("onIdentityCreated", { flow: options.flow, identity });
				} else {
					await this.#emit("onIdentityUpdated", {
						flow: options.flow as Exclude<AuthDanceIdentityEventFlow, "sign-up" | "delete">,
						identity,
						name: options.name,
					});
				}
				for (const session of revoked) {
					await this.#emit("onSessionDeleted", { flow: options.flow as "rotate" | "recover", session, identity });
				}
			}
			if (authFlow) {
				const issued = await this.#issueTokens(identity, {
					...options,
					flow: options.flow === "sign-up" ? "sign-up" : "sign-in",
					expireAt: new Date(Date.now() + (this.#options.durations?.refresh ?? 24 * 60 * 60) * 1000),
				});
				await this.#emit("onSessionCreated", {
					flow: options.flow === "sign-up" ? "sign-up" : "sign-in",
					session: issued.session,
					identity,
				});
				return issued;
			}
			return { success: true };
		}
		return this.#promptResponse(options.state, nextMove, options.expireAt, options.flow);
	}

	// A completed rotate or recover deletes the other sessions of the identity. A thief who holds a session loses it
	// when the owner resets the credential, and so does a client the thief gave a grant to. A rotate keeps the session
	// that ran it.
	async #revokeSessions(options: AuthDanceAdvance, identity: AuthDanceIdentity): Promise<AuthDanceSession[]> {
		if ((options.flow !== "rotate" && options.flow !== "recover") || this.#options.revokeSessionsOnReset === false) {
			return [];
		}
		const revoked = (await this.#options.storage.listSession(identity.id)).filter((s) => s.id !== options.keepSessionId);
		await Promise.all(revoked.map((s) => this.#options.storage.deleteSession(s.id)));
		return revoked;
	}

	#resolveStep(
		choreography: AuthDanceChoreography,
		path: string[],
		componentName?: string,
	): { choreographyComponent: AuthDanceChoreographyComponent; authComponent: AuthDanceComponent } {
		const nextMove = peek(choreography, path);
		if (nextMove === null) {
			// A tree that changed from one step to the next can end at a path that the state did not complete.
			throw new ComponentNotInChoreographyError(componentName);
		}
		const choreographyComponent = nextMove.kind === "component" ? nextMove : nextMove.components.find((c) => c.component === componentName);
		if (!choreographyComponent) {
			throw new ComponentNotInChoreographyError(componentName);
		}
		const authComponent = this.#options.components[choreographyComponent.component];
		if (!authComponent) {
			throw new UnknownComponentError(choreographyComponent.component);
		}
		return { choreographyComponent, authComponent };
	}

	// Pushes onto `path` each next step whose component says the identity needs nothing more from it, and notes its
	// index in `skipped` for #popStep. A choice stays for the owner to answer. Nothing skips before a step of the path
	// proves control, so a person who only knows an identification cannot tell from the next prompt what the identity
	// holds.
	//
	// `resolve` gives the tree for the path as it stands, so a choreography function sees each skipped step.
	async #skipSteps(
		resolve: () => Promise<AuthDanceChoreography>,
		state: { path: string[]; skipped?: number[] },
		proves: (name: string) => boolean,
		context: (name: string) => AuthDanceComponentContext,
	): Promise<void> {
		while (state.path.some(proves)) {
			const nextMove = peek(await resolve(), state.path);
			if (nextMove?.kind !== "component") {
				return;
			}
			const authComponent = this.#options.components[nextMove.component];
			if (!authComponent?.skippable || (await authComponent.skipPrompt?.(context(nextMove.component))) !== true) {
				return;
			}
			state.skipped = [...(state.skipped ?? []), state.path.length];
			state.path.push(nextMove.component);
		}
	}

	// Takes the last step the owner answered off `path`, together with the steps the library skipped after it.
	// Returns the name of that step, or `undefined` for an empty path.
	#popStep(state: { path: string[]; skipped?: number[] }): string | undefined {
		for (;;) {
			const index = state.path.length - 1;
			const name = state.path.pop();
			if (name === undefined || !state.skipped?.includes(index)) {
				return name;
			}
			state.skipped = state.skipped.filter((skipped) => skipped !== index);
			if (state.skipped.length === 0) {
				delete state.skipped;
			}
		}
	}

	// The identity goes with the step that resolved it.
	#dropIdentityPast(state: { path: string[]; identityId?: string; identifiedBy?: number }): void {
		if (state.identifiedBy !== undefined && state.identifiedBy >= state.path.length) {
			delete state.identityId;
			delete state.identifiedBy;
		}
	}

	// A sign-in step that accepted a value lets its component rewrite an old record, a password hash for example. The
	// identity holds the same factors after the rewrite, so no identity hook fires.
	async #upgradeIdentity(
		authComponent: AuthDanceComponent,
		value: unknown,
		ctx: AuthDanceComponentContext,
		identity: AuthDanceIdentity,
	): Promise<void> {
		const upgraded = await authComponent.upgradeIdentityComponent?.(value, { ...ctx, identity });
		if (!upgraded?.length) {
			return;
		}
		this.#applyReplacement(identity, upgraded);
		await this.#options.storage.setIdentity(identity);
	}

	// The steps a sign-up has passed, in the order of the choreography. A step passes when the temporary identity holds
	// a confirmed record for it, so a step that an earlier step already proved is skipped: the code that proves an
	// address proves the one-time code challenge the address brings along. A step with an unconfirmed record stays
	// next, and the flow resumes its verification.
	//
	// Returns the path, the tree for that path, and the step that tree asks for next, `null` for a complete path. A
	// choreography function answers for each step of the walk.
	async #signUpWalk(state: AuthDanceStateSignUp): Promise<{
		path: string[];
		choreography: AuthDanceChoreography;
		nextMove: AuthDanceChoreographyComponent | AuthDanceChoreographyChoice<AuthDanceChoreographyComponent> | null;
	}> {
		const confirmed = new Set(state.components.filter((c) => c.kind !== "channel" && c.confirmed).map((c) => c.component));
		const identity = this.#signUpIdentity(state);
		const path: string[] = [];
		for (;;) {
			const choreography = await this.#policy({ flow: "sign-up", path, identity });
			const nextMove = peek(choreography, path);
			const offered = nextMove === null ? [] : nextMove.kind === "component" ? [nextMove] : nextMove.components;
			const passed = offered.find((c) => confirmed.has(c.component));
			if (!passed) {
				return { path, choreography, nextMove };
			}
			path.push(passed.component);
		}
	}

	// The identity a sign-up builds. Storage holds nothing of it until the dance completes.
	#signUpIdentity(state: AuthDanceStateSignUp): AuthDanceIdentity {
		return { id: state.identityId, data: {}, components: state.components };
	}

	#signInContext(state: AuthDanceStateSignIn, component: string, identity: AuthDanceIdentity | undefined): AuthDanceComponentContext {
		return {
			storage: this.#options.storage,
			name: component,
			stateId: state.id,
			flow: "sign-in",
			identity,
			followUp: this.#followUpOf(state, component),
		};
	}

	// What the round in progress kept, for the step that wrote it only. A choice can offer another step with the same
	// state.
	#followUpOf(state: { followUp?: AuthDanceStateFollowUp }, component: string): unknown {
		return state.followUp?.component === component ? state.followUp.data : undefined;
	}

	#signUpContext(state: AuthDanceStateSignUp, component: string): AuthDanceComponentContext {
		return {
			storage: this.#options.storage,
			name: component,
			stateId: state.id,
			flow: "sign-up",
			identity: this.#signUpIdentity(state),
			followUp: this.#followUpOf(state, component),
		};
	}

	/**
	 * Verifies an access token of this issuer, RFC 9068: the signature, `typ: at+jwt`, `iss`, `exp` and `aud`. The token
	 * of a dance and the token of a client of the oauth2 module pass the same way.
	 *
	 * Without `options.session`, the check reads no storage. A token then stays valid for up to `durations.access`
	 * after its session ends, by a sign-out, a delete, a reset or a revocation. Lower `durations.access`, or pass
	 * `session: true` where that window matters.
	 *
	 * @param access_token The access token to verify.
	 * @param options `audience` is the `aud` the token must hold, the issuer by default. `scope` is a scope the token
	 * must hold. `session: true` also reads the session the token names, and refuses a token whose session ended, and a
	 * token of client credentials, which has no session.
	 * @returns What the token carries.
	 * @throws InvalidAccessTokenError when the token is tampered with, expired, for another audience, or missing a
	 * claim, and with `session: true` when it has no session.
	 * @throws InsufficientScopeError when the token does not hold `options.scope`.
	 * @throws SessionNotFoundError with `session: true`, when the session of the token ended.
	 */
	async verifyAccessToken(
		access_token: string,
		options: { audience?: string; scope?: string; session?: boolean } = {},
	): Promise<AuthDanceToken> {
		const token = await this.#verifyToken(access_token, ACCESS_TOKEN_TYPE, options.audience ?? this.#issuer);
		if (!token) {
			throw new InvalidAccessTokenError();
		}
		if (options.scope !== undefined && !token.scope.includes(options.scope)) {
			throw new InsufficientScopeError(`the access token does not hold ${options.scope}`);
		}
		if (options.session) {
			if (token.session_id === undefined) {
				throw new InvalidAccessTokenError("the access token has no session");
			}
			const session = await this.#options.storage.getSession(token.session_id);
			if (!session || session.identityId !== token.subject || session.client_id !== token.client_id) {
				throw new SessionNotFoundError(token.session_id);
			}
		}
		return token;
	}

	// A management action needs `account`, a session that still exists, and the moment of its sign-in.
	async #unrollAccessToken(access_token: string): Promise<{ session: AuthDanceSession; identity: AuthDanceIdentity; authTime: number }> {
		const token = await this.verifyAccessToken(access_token, { scope: ACCOUNT_SCOPE });
		if (token.session_id === undefined || token.auth_time === undefined) {
			throw new InvalidAccessTokenError("the access token has no session");
		}
		const { session, identity } = await this.#getSessionAndIdentity(token.session_id);
		if (session.identityId !== token.subject || session.client_id !== token.client_id) {
			throw new SessionNotFoundError(token.session_id);
		}
		return { session, identity, authTime: token.auth_time };
	}

	async #getSessionAndIdentity(sessionId: string): Promise<{ session: AuthDanceSession; identity: AuthDanceIdentity }> {
		const session = await this.#options.storage.getSession(sessionId);
		if (!session) {
			throw new SessionNotFoundError(sessionId);
		}
		const identity = await this.#options.storage.getIdentity(session.identityId);
		if (!identity) {
			throw new IdentityNotFoundError(session.identityId);
		}
		return { session, identity };
	}

	// The guard every recipient passes before any channel reads it, so a channel that forgets to validate still gets a
	// clean value: a string that is not empty, with no control character and no line or paragraph separator. The guard
	// sets no maximum length. Only the channel knows how long its recipients are: a push subscription is longer than any
	// email address.
	#recipientValue(name: string, value: unknown): string {
		const recipient = typeof value === "string" ? value.trim() : "";
		if (recipient === "" || /[\p{Cc}\u2028\u2029]/u.test(recipient)) {
			throw new InvalidPromptValueError(name);
		}
		return recipient;
	}

	// The pending channel comes before the components of the identity. The one-time code goes to the new recipient.
	#subscribeContext(state: AuthDanceStateSubscribe, identity: AuthDanceIdentity): AuthDanceComponentContext {
		return {
			storage: this.#options.storage,
			name: state.channel.component,
			stateId: state.id,
			flow: "subscribe",
			identity: { ...identity, components: [state.channel, ...identity.components] },
		};
	}

	// The components this enrollment collected come first. The verification targets the new value.
	#enrollContext(state: AuthDanceStateEnroll, identity: AuthDanceIdentity): AuthDanceComponentContext {
		return {
			storage: this.#options.storage,
			name: state.component,
			stateId: state.id,
			flow: "enroll",
			identity: { ...identity, components: [...state.components, ...identity.components] },
			followUp: this.#followUpOf(state, state.component),
		};
	}

	async #resolveEnrollVerification(state: AuthDanceStateEnroll): Promise<{
		identity: AuthDanceIdentity;
		identityComponent: AuthDanceIdentityIdentification | AuthDanceIdentityChallenge;
		ctx: AuthDanceComponentContext;
		verificationAuthDanceComponent: AuthDanceComponent;
	}> {
		const { identity } = await this.#stateIdentity(state);
		const authComponent = this.#options.components[state.component];
		if (!authComponent) {
			throw new UnknownComponentError(state.component);
		}
		if (!authComponent.verificationComponent) {
			throw new ComponentNotVerifiableError(state.component);
		}
		const identityComponent = this.#collectedIdentityComponent(state.components, state.component);
		const ctx = this.#enrollContext(state, identity);
		const verificationAuthDanceComponent = await authComponent.verificationComponent(ctx);
		return { identity, identityComponent, ctx, verificationAuthDanceComponent };
	}

	// The subject is the identification or the challenge the component produced, never a channel it also yields.
	#collectedIdentityComponent(
		components: AuthDanceIdentityComponent[],
		component: string,
	): AuthDanceIdentityIdentification | AuthDanceIdentityChallenge {
		const identityComponent = components.find(
			(c): c is AuthDanceIdentityIdentification | AuthDanceIdentityChallenge => c.kind !== "channel" && c.component === component,
		);
		if (!identityComponent) {
			throw new ComponentNotCollectedError(component);
		}
		return identityComponent;
	}

	// The replacement shadows the enrolled value, so the verification targets the new value.
	#rotateContext(state: AuthDanceStateRotate, identity: AuthDanceIdentity): AuthDanceComponentContext {
		return {
			storage: this.#options.storage,
			name: state.component,
			stateId: state.id,
			flow: "rotate",
			identity: { ...identity, components: [...state.components, ...identity.components] },
			followUp: this.#followUpOf(state, state.component),
		};
	}

	async #resolveRotateVerification(state: AuthDanceStateRotate): Promise<{
		identity: AuthDanceIdentity;
		ctx: AuthDanceComponentContext;
		authComponent: AuthDanceComponent;
		verificationAuthDanceComponent: AuthDanceComponent;
	}> {
		const { identity } = await this.#stateIdentity(state);
		const authComponent = this.#options.components[state.component];
		if (!authComponent) {
			throw new UnknownComponentError(state.component);
		}
		if (!authComponent.verificationComponent) {
			throw new ComponentNotVerifiableError(state.component);
		}
		const ctx = this.#rotateContext(state, identity);
		const verificationAuthDanceComponent = await authComponent.verificationComponent(ctx);
		return { identity, ctx, authComponent, verificationAuthDanceComponent };
	}

	// A record linked to other components shares their proof: the code that proves an address proves the one-time
	// code challenge the address brings along. The library confirms only the record a flow names, so this confirms
	// each linked record once every component it names holds a confirmed record. A sign-up runs it after each step it
	// confirms, so the walk skips the step of a linked record. The write of the identity runs it for every flow.
	#confirmLinked(components: AuthDanceIdentityComponent[]): void {
		const confirmed = new Set(components.filter((c) => c.kind !== "channel" && c.confirmed).map((c) => c.component));
		for (const c of components) {
			if (c.kind !== "channel" && !c.confirmed && c.linkedTo?.length && c.linkedTo.every((linked) => confirmed.has(linked))) {
				c.confirmed = true;
			}
		}
	}

	// A rotation and a recovery replace a component by name. A channel the component emits again supersedes the
	// previous entry and keeps the links that entry held. Replacement by name is idempotent.
	#applyReplacement(identity: AuthDanceIdentity, components: AuthDanceIdentityComponent[]): void {
		const replaced = new Set(components.filter((c) => c.kind !== "channel").map((c) => c.component));
		identity.components = identity.components.filter((previous) => {
			if (previous.kind !== "channel") {
				return !replaced.has(previous.component);
			}
			const replacement = components.find((c): c is AuthDanceIdentityChannel => c.kind === "channel" && c.component === previous.component);
			if (!replacement) {
				return true;
			}
			replacement.linkedTo = [...new Set([...(previous.linkedTo ?? []), ...(replacement.linkedTo ?? [])])];
			return false;
		});
		identity.components.push(...components);
	}

	#isChoreographyComponent(choreography: AuthDanceChoreography, component: string): boolean {
		for (const { component: step } of walk(choreography)) {
			if (step?.component === component) {
				return true;
			}
		}
		return false;
	}

	// A replacement collected in the reset shadows the value it replaces. The identity is unknown before that.
	#recoverContext(state: AuthDanceStateRecover, component: string, identity: AuthDanceIdentity | undefined): AuthDanceComponentContext {
		return {
			storage: this.#options.storage,
			name: component,
			stateId: state.id,
			flow: "recover",
			identity: identity && { ...identity, components: [...state.components, ...identity.components] },
			followUp: this.#followUpOf(state, component),
		};
	}

	// The identity a recovery resolved. Each phase after the first identification reads it, so a recover that the
	// choreography function disables stops here.
	async #recoverIdentity(state: AuthDanceStateRecover): Promise<AuthDanceIdentity> {
		if (!state.identityId) {
			throw new RecoveryNotIdentifiedError(state.component);
		}
		const identity = await this.#options.storage.getIdentity(state.identityId);
		if (!identity) {
			throw new IdentityNotFoundError(state.identityId);
		}
		await this.#requireFlow("recover", identity, state.path);
		return identity;
	}

	// First phase: prove control of the identification a recovery step just resolved the identity through.
	async #resolveRecoverControl(
		state: AuthDanceStateRecover,
		identity: AuthDanceIdentity,
	): Promise<{
		ctx: AuthDanceComponentContext;
		verificationAuthDanceComponent: AuthDanceComponent;
	}> {
		if (!state.proving) {
			throw new RecoveryNotIdentifiedError(state.component);
		}
		const authComponent = this.#options.components[state.proving];
		if (!authComponent) {
			throw new UnknownComponentError(state.proving);
		}
		if (!authComponent.verificationComponent) {
			throw new ComponentNotVerifiableError(state.proving);
		}
		const ctx = this.#recoverContext(state, state.proving, identity);
		return { ctx, verificationAuthDanceComponent: await authComponent.verificationComponent(ctx) };
	}

	// After a proven recovery step: the next step of the recovery dance, or, once it completes, the prompt that
	// collects the replacement.
	async #continueRecovery(
		state: AuthDanceStateRecover,
		identity: AuthDanceIdentity | undefined,
		expireAt: Date,
	): Promise<AuthDanceResponseState> {
		const resolve = () => this.#requireRecoveryChoreography(state.component, { path: state.path, identity });
		// An address on the path counts toward the proof, because the path holds it only once its one-time code landed.
		await this.#skipSteps(
			resolve,
			state,
			(name) => this.#provesInRecovery(name),
			(name) => this.#recoverContext(state, name, identity),
		);
		const nextMove = peek(await resolve(), state.path);
		if (nextMove !== null) {
			return this.#promptResponse(state, nextMove, expireAt, "recover");
		}
		if (!identity) {
			// A recovery path holds an identification. A path reaches this line with no identity only when the
			// choreography changed after the constructor checked it.
			throw new IdentityNotResolvedError(state.path.at(-1) ?? state.component);
		}
		state.verified = true;
		const { authComponent, ctx } = this.#resolveRecoverReset(state, identity);
		return { state: await this.#encryptState(state, expireAt), prompt: await authComponent.getPrompt(ctx), expireAt };
	}

	// Second phase: the recovered component collects the replacement.
	#resolveRecoverReset(
		state: AuthDanceStateRecover,
		identity: AuthDanceIdentity,
	): { authComponent: AuthDanceComponent; ctx: AuthDanceComponentContext } {
		const authComponent = this.#options.components[state.component];
		if (!authComponent) {
			throw new UnknownComponentError(state.component);
		}
		return { authComponent, ctx: this.#recoverContext(state, state.component, identity) };
	}

	// Second phase: validate the replacement.
	async #resolveRecoverResetVerification(
		state: AuthDanceStateRecover,
		identity: AuthDanceIdentity,
	): Promise<{
		identityComponent: AuthDanceIdentityIdentification | AuthDanceIdentityChallenge;
		ctx: AuthDanceComponentContext;
		verificationAuthDanceComponent: AuthDanceComponent;
	}> {
		const { authComponent, ctx } = this.#resolveRecoverReset(state, identity);
		if (!authComponent.verificationComponent) {
			throw new ComponentNotVerifiableError(state.component);
		}
		return {
			identityComponent: this.#collectedIdentityComponent(state.components, state.component),
			ctx,
			verificationAuthDanceComponent: await authComponent.verificationComponent(ctx),
		};
	}

	// What a removal takes down, beyond the record the flow names. The removal follows the `linkedTo` links both
	// ways, until nothing new joins. A component and a channel of the same name are two records, and a `linkedTo`
	// entry always names a component.
	#removalCollateral(
		identity: AuthDanceIdentity,
		name: string,
		namespace: "component" | "channel",
	): { components: Set<string>; channels: Set<string> } {
		const components = new Set<string>(namespace === "channel" ? [] : [name]);
		const channels = new Set<string>(namespace === "channel" ? [name] : []);
		for (let grew = true; grew; ) {
			grew = false;
			for (const c of identity.components) {
				const claimed = c.kind === "channel" ? channels : components;
				// The seed channel of an unsubscribe joins through the second half alone.
				if (!claimed.has(c.component)) {
					if (!(c.linkedTo ?? []).some((linked) => components.has(linked))) {
						continue;
					}
					claimed.add(c.component);
					grew = true;
				}
				for (const linked of c.linkedTo ?? []) {
					if (!components.has(linked)) {
						components.add(linked);
						grew = true;
					}
				}
			}
		}
		return { components, channels };
	}

	// A removal must not lock the identity out. Pass the whole collateral set of #removalCollateral, never one name. The
	// check reads the tree for the identity as it stands, before the removal.
	async #isChoreographyCompletableWithout(
		flow: "unenroll" | "unsubscribe",
		identity: AuthDanceIdentity,
		removed: ReadonlySet<string>,
	): Promise<boolean> {
		const choreography = await this.#policy({ flow, path: [], identity });
		const surviving = identity.components
			.filter(
				(c): c is AuthDanceIdentityIdentification | AuthDanceIdentityChallenge =>
					c.kind !== "channel" && c.confirmed && !removed.has(c.component),
			)
			.map((c) => c.component);
		for (const { component: nextMove, path } of walk(choreography)) {
			if (nextMove === null && path.every((p) => surviving.includes(p.component))) {
				return true;
			}
		}
		return false;
	}

	async #resolveVerification(
		state: AuthDanceStateSignUp,
		componentName?: string,
	): Promise<{
		path: string[];
		choreographyComponent: AuthDanceChoreographyComponent;
		identityComponent: AuthDanceIdentityComponent;
		ctx: AuthDanceComponentContext;
		verificationAuthDanceComponent: AuthDanceComponent;
	}> {
		const { path, choreography } = await this.#signUpWalk(state);
		const { choreographyComponent, authComponent } = this.#resolveStep(choreography, path, componentName);
		const identityComponent = state.components.find((c) => c.kind !== "channel" && c.component === choreographyComponent.component);
		if (!identityComponent) {
			throw new ComponentNotCollectedError(choreographyComponent.component);
		}
		const ctx = this.#signUpContext(state, choreographyComponent.component);
		// An earlier step can contribute the record, under a component that is its own proof: the one-time code
		// challenge an address contributes, for example.
		if (!authComponent.verifiable) {
			return { path, choreographyComponent, identityComponent, ctx, verificationAuthDanceComponent: authComponent };
		}
		if (!authComponent.verificationComponent) {
			throw new ComponentNotVerifiableError(choreographyComponent.component);
		}
		const verificationAuthDanceComponent = await authComponent.verificationComponent(ctx);
		return { path, choreographyComponent, identityComponent, ctx, verificationAuthDanceComponent };
	}

	// The issuer must travel as the `iss` claim. #decryptState checks that claim.
	//
	// A round in progress lasts one response only: the next state keeps `followUp` only when #followPrompt gives it.
	//
	// With a state store, the JWE holds the id of the record in `ref`, and the store holds the state. A dance has one
	// record: the first step creates it, and each later step writes over it.
	async #encryptState(state: AuthDanceState, expireAt: Date, followUp?: AuthDanceStateFollowUp): Promise<string> {
		const next = { ...state, followUp };
		const payload = this.#options.storage.hasStateStore ? { ref: await this.#storeState(state, next, expireAt) } : { state: next };
		return new EncryptJWT(payload)
			.setProtectedHeader({ alg: "dir", enc: "A256GCM" })
			.setIssuer(this.#issuer)
			.setIssuedAt()
			.setExpirationTime(expireAt)
			.encrypt(this.#decodedSecret);
	}

	async #storeState(state: AuthDanceState, next: AuthDanceState, expireAt: Date): Promise<string> {
		const record = { state: next, expireAt: expireAt.toISOString() };
		const id = this.#storeIds.get(state);
		if (id === undefined) {
			const created = await this.#options.storage.createState(record);
			this.#storeIds.set(state, created);
			return created;
		}
		await this.#options.storage.setState(id, record);
		return id;
	}

	// A JWE of the other mode is not a state of this deployment: with a state store, a JWE that carries the whole state
	// would let the client replay any step.
	async #decryptState(value: string): Promise<{ state: AuthDanceState; expireAt: Date }> {
		const payload = await jwtDecrypt(value, this.#decodedSecret, { issuer: this.#issuer }).then(
			({ payload }) => payload,
			() => undefined,
		);
		if (!payload?.exp) {
			throw new InvalidStateError();
		}
		const expireAt = new Date(payload.exp * 1000);
		if (!this.#options.storage.hasStateStore) {
			try {
				return { state: parse(AuthDanceState, payload.state), expireAt };
			} catch (cause) {
				throw new InvalidStateError("state payload does not match the schema", { cause });
			}
		}
		if (typeof payload.ref !== "string") {
			throw new InvalidStateError("the state names no record of the state store");
		}
		// A failure of the adapter itself escapes as it stands. Only a record that does not match the schema is an invalid state.
		const record = await this.#options.storage.getState(payload.ref).catch((cause) => {
			throw cause instanceof ValiError
				? new InvalidStateError("the record of the state store does not match the schema", { cause })
				: cause;
		});
		if (!record) {
			throw new InvalidStateError("the state store holds no record under the id");
		}
		this.#storeIds.set(record.state, payload.ref);
		return { state: record.state, expireAt };
	}

	// A completed flow leaves nothing in the state store. A failed delete does not fail the flow, because the identity
	// and the session are already written. The record then stays until it expires.
	async #forgetState(state: AuthDanceState): Promise<void> {
		const id = this.#storeIds.get(state);
		if (id === undefined) {
			return;
		}
		this.#storeIds.delete(state);
		await this.#options.storage.deleteState(id).catch(() => undefined);
	}

	/**
	 * Starts an authentication and returns the first prompt of the choreography.
	 *
	 * This flow needs no access token and no fresh sign-in. No per-identity bucket guards it.
	 *
	 * @returns The encrypted state, the first prompt, and the moment the state expires.
	 * @throws FlowDisabledError when the choreography function returns `false` for a sign-in.
	 * @throws ChoreographyEmptyError when the choreography is already over at its first step.
	 * @throws UnknownComponentError when a step names a component `options.components` does not declare.
	 * @throws InvalidChoreographyError when the tree a choreography function returns fails the check of the constructor.
	 */
	signIn(): Promise<AuthDanceResponseState> {
		return this.#guard("signIn", async () => {
			const expireAt = this.#expireAt(this.#options.durations?.sign_in);
			const state: AuthDanceStateSignIn = {
				kind: "sign-in",
				id: ksuid("st_"),
				path: [],
			};
			const nextMove = peek(await this.#policy({ flow: "sign-in", path: [] }), []);
			if (nextMove === null) {
				throw new ChoreographyEmptyError();
			}
			return this.#promptResponse(state, nextMove, expireAt, "sign-in");
		});
	}

	/**
	 * Starts a registration and returns the first prompt of the choreography.
	 *
	 * The state carries the new identity id from the start. Storage keeps nothing until the choreography
	 * completes. This flow needs no access token and no fresh sign-in. This call consumes no bucket, and each later
	 * step consumes the per-identity buckets of the identity id the state carries.
	 *
	 * @returns The encrypted state, the first prompt, and the moment the state expires.
	 * @throws FlowDisabledError when the choreography function returns `false` for a sign-up.
	 * @throws ChoreographyEmptyError when the choreography is already over at its first step.
	 * @throws UnknownComponentError when a step names a component `options.components` does not declare.
	 * @throws InvalidChoreographyError when the tree a choreography function returns fails the check of the constructor.
	 */
	signUp(): Promise<AuthDanceResponseState> {
		return this.#guard("signUp", async () => {
			const expireAt = this.#expireAt(this.#options.durations?.sign_up);
			const state: AuthDanceStateSignUp = {
				kind: "sign-up",
				id: ksuid("st_"),
				identityId: ksuid("id_"),
				components: [],
			};
			const nextMove = peek(await this.#policy({ flow: "sign-up", path: [], identity: this.#signUpIdentity(state) }), []);
			if (nextMove === null) {
				throw new ChoreographyEmptyError();
			}
			return this.#promptResponse(state, nextMove, expireAt, "sign-up");
		});
	}

	/**
	 * Starts the enrollment of a new component on the identity behind the access token.
	 *
	 * The prompt collects the new value. A validation targets the new value, never a value the identity already
	 * carries. Answer that validation with `sendPrompt` and `submitPrompt`.
	 *
	 * @param options `name` is the component to enroll, as `options.components` declares it.
	 * @returns The encrypted state, the prompt of the component, and the moment the state expires.
	 * @throws InvalidAccessTokenError, SessionNotFoundError or IdentityNotFoundError when the token resolves to nothing.
	 * @throws RateLimitedError when the `manage` bucket of the session is empty.
	 * @throws FlowDisabledError when the choreography function returns `false` for an enroll.
	 * @throws ComponentAlreadyEnrolledError when the identity already carries that component.
	 * @throws UnknownComponentError when `options.components` declares no component of that name.
	 * @throws FreshSignInRequiredError when the sign-in is older than the elevated window.
	 */
	enroll(options: { name: string; access_token: string }): Promise<AuthDanceResponseState> {
		return this.#guard("enroll", async () => {
			const { session, identity, authTime } = await this.#unrollAccessToken(options.access_token);
			await this.#consumeRateLimit("manage", `session:${session.id}`);
			await this.#requireFlow("enroll", identity);
			if (identity.components.some((c) => c.kind !== "channel" && c.component === options.name)) {
				throw new ComponentAlreadyEnrolledError(options.name);
			}
			const authComponent = this.#options.components[options.name];
			if (!authComponent) {
				throw new UnknownComponentError(options.name);
			}
			this.#requireFreshSignIn(authTime);
			const expireAt = this.#expireAt(this.#options.durations?.enroll);
			const state: AuthDanceStateEnroll = {
				id: ksuid("st_"),
				kind: "enroll",
				sessionId: session.id,
				component: options.name,
				components: [],
			};
			const prompt = await authComponent.getPrompt(this.#enrollContext(state, identity));
			return { state: await this.#encryptState(state, expireAt), prompt, expireAt };
		});
	}

	/**
	 * Starts the removal of a component from the identity behind the access token.
	 *
	 * The removal takes the linked records with it. A channel that names the component in its `linkedTo` goes
	 * too, and so does every other component that channel names. The library removes the whole set at the
	 * confirmation, and it refuses a removal that leaves no completable path through the choreography. Submit
	 * the boolean `true` to the confirmation prompt through `submitPrompt`.
	 *
	 * @param options `name` is the component to remove.
	 * @returns The encrypted state, a confirmation prompt, and the moment the state expires.
	 * @throws InvalidAccessTokenError, SessionNotFoundError or IdentityNotFoundError when the token resolves to nothing.
	 * @throws RateLimitedError when the `manage` bucket of the session is empty.
	 * @throws FlowDisabledError when the choreography function returns `false` for an unenroll.
	 * @throws ComponentNotEnrolledError when the identity carries no such component.
	 * @throws UnknownComponentError when `options.components` declares no component of that name.
	 * @throws FreshSignInRequiredError when the sign-in is older than the elevated window.
	 * @throws WouldLockOutError when no path through the choreography stays completable without that whole set.
	 */
	unenroll(options: { name: string; access_token: string }): Promise<AuthDanceResponseState> {
		return this.#guard("unenroll", async () => {
			const { session, identity, authTime } = await this.#unrollAccessToken(options.access_token);
			await this.#consumeRateLimit("manage", `session:${session.id}`);
			await this.#requireFlow("unenroll", identity);
			if (!identity.components.some((c) => c.kind !== "channel" && c.component === options.name)) {
				throw new ComponentNotEnrolledError(options.name);
			}
			if (!this.#options.components[options.name]) {
				throw new UnknownComponentError(options.name);
			}
			this.#requireFreshSignIn(authTime);
			const collateral = this.#removalCollateral(identity, options.name, "component");
			if (!(await this.#isChoreographyCompletableWithout("unenroll", identity, collateral.components))) {
				throw new WouldLockOutError(options.name);
			}
			const expireAt = this.#expireAt(this.#options.durations?.unenroll);
			const state: AuthDanceStateUnenroll = {
				id: ksuid("st_"),
				kind: "unenroll",
				sessionId: session.id,
				component: options.name,
			};
			return {
				state: await this.#encryptState(state, expireAt),
				prompt: { kind: "input", name: options.name, type: "confirmation", sendable: false } as const,
				expireAt,
			};
		});
	}

	/**
	 * Starts the replacement of an enrolled component on the identity behind the access token.
	 *
	 * A component that can verify itself proves control of the current value first, so the flow has two
	 * validation rounds. A component that cannot is proven from the start and collects the replacement at once.
	 *
	 * A completed rotation deletes every other session of the identity, and keeps the session that ran it. Set
	 * `options.revokeSessionsOnReset` to `false` to keep them all.
	 *
	 * @param options `name` is the component to replace.
	 * @returns The encrypted state, the first prompt, and the moment the state expires.
	 * @throws InvalidAccessTokenError, SessionNotFoundError or IdentityNotFoundError when the token resolves to nothing.
	 * @throws RateLimitedError when the `manage` bucket of the session is empty.
	 * @throws FlowDisabledError when the choreography function returns `false` for a rotate.
	 * @throws ComponentNotEnrolledError when the identity carries no such component.
	 * @throws UnknownComponentError when `options.components` declares no component of that name.
	 * @throws FreshSignInRequiredError when the sign-in is older than the elevated window.
	 */
	rotate(options: { name: string; access_token: string }): Promise<AuthDanceResponseState> {
		return this.#guard("rotate", async () => {
			const { session, identity, authTime } = await this.#unrollAccessToken(options.access_token);
			await this.#consumeRateLimit("manage", `session:${session.id}`);
			await this.#requireFlow("rotate", identity);
			if (!identity.components.some((c) => c.kind !== "channel" && c.component === options.name)) {
				throw new ComponentNotEnrolledError(options.name);
			}
			const authComponent = this.#options.components[options.name];
			if (!authComponent) {
				throw new UnknownComponentError(options.name);
			}
			this.#requireFreshSignIn(authTime);
			const expireAt = this.#expireAt(this.#options.durations?.rotate);
			const state: AuthDanceStateRotate = {
				id: ksuid("st_"),
				kind: "rotate",
				sessionId: session.id,
				component: options.name,
				// A component with no verification component starts out proven and goes to the replacement.
				verified: !authComponent.verificationComponent,
				components: [],
			};
			const ctx = this.#rotateContext(state, identity);
			const promptWith = authComponent.verificationComponent ? await authComponent.verificationComponent(ctx) : authComponent;
			const prompt = await promptWith.getPrompt(ctx);
			return { state: await this.#encryptState(state, expireAt), prompt, expireAt };
		});
	}

	/**
	 * Starts the recovery of one component, for an owner who can no longer provide it.
	 *
	 * This flow needs no access token and no fresh sign-in. The owner first performs the recovery choreography of
	 * the component. A component you omit from `options.recovery` recovers as a sign-in without it: the library
	 * takes every complete path of the choreography that holds the component, and removes the component from it. A
	 * path stays when it holds an identification, no step that proves control before it, and a step that proves
	 * control. With N factors on a
	 * path, the owner recovers one with the other N−1.
	 *
	 * Inside the recovery dance, an identification that proves nothing on its own, an address for example, counts
	 * only after its verification: the one-time code to that address. A step that proves nothing can come before
	 * the first identification, a proof of work for example. Every step after the first identification must answer
	 * for the identity it resolved.
	 *
	 * The flow then collects the replacement and validates it. It completes with a success result, never with
	 * tokens. No prompt names a value, so the responses disclose nothing about the identity. A completed recovery
	 * deletes every session of the identity, unless `options.revokeSessionsOnReset` is `false`.
	 *
	 * Nothing is recoverable when every path that holds the component needs it to resolve the identity or to prove
	 * control. For example, in `choice(sequence("email", "password"), "passkey")` the passkey is not recoverable: the
	 * owner signs in through the address and the password, and enrolls a new passkey.
	 *
	 * @param options `name` is the component the recovery resets.
	 * @returns The encrypted state, the first prompt of the recovery choreography, and the moment the state expires.
	 * @throws UnknownComponentError when `options.components` declares no component of that name.
	 * @throws FlowDisabledError when the choreography function returns `false` for a recover.
	 * @throws ComponentNotRecoverableError when `options.recovery` marks the component `false`, or when no path of
	 * the choreography stays a recovery path without it.
	 * @throws InvalidChoreographyError when the tree a choreography function returns fails the check of the constructor.
	 */
	recover(options: { name: string }): Promise<AuthDanceResponseState> {
		return this.#guard("recover", async () => {
			if (!this.#options.components[options.name]) {
				throw new UnknownComponentError(options.name);
			}
			const recovery = await this.#requireRecoveryChoreography(options.name, { path: [] });
			const expireAt = this.#expireAt(this.#options.durations?.recover);
			const state: AuthDanceStateRecover = {
				id: ksuid("st_"),
				kind: "recover",
				component: options.name,
				path: [],
				verified: false,
				components: [],
			};
			const nextMove = peek(recovery, []);
			if (nextMove === null) {
				throw new ComponentNotRecoverableError(options.name);
			}
			return this.#promptResponse(state, nextMove, expireAt, "recover");
		});
	}

	/**
	 * Starts the subscription of a channel for the identity behind the access token.
	 *
	 * This flow needs a fresh sign-in. Past the elevated window it raises `FreshSignInRequiredError`.
	 *
	 * The prompt collects the recipient, a phone number for example. The library refuses a recipient that is not a
	 * string, that is empty, or that holds a control character. It then hands the recipient to
	 * `getIdentityChannel` of the channel, and stores the record that method returns. The library then confirms the
	 * new channel with a one-time code. It delivers that code over the channel being subscribed, to that record, so
	 * the validation proves control of that recipient.
	 *
	 * @param options `name` is the channel to subscribe, as `options.channels` declares it.
	 * @returns The encrypted state, the prompt of the channel, and the moment the state expires.
	 * @throws InvalidAccessTokenError, SessionNotFoundError or IdentityNotFoundError when the token resolves to nothing.
	 * @throws RateLimitedError when the `manage` bucket of the session is empty.
	 * @throws FlowDisabledError when the choreography function returns `false` for a subscribe.
	 * @throws ChannelAlreadySubscribedError when the identity already carries that channel.
	 * @throws UnknownChannelError when `options.channels` declares no channel of that name.
	 * @throws FreshSignInRequiredError when the sign-in is older than the elevated window.
	 */
	subscribe(options: { name: string; access_token: string }): Promise<AuthDanceResponseState> {
		return this.#guard("subscribe", async () => {
			const { session, identity, authTime } = await this.#unrollAccessToken(options.access_token);
			await this.#consumeRateLimit("manage", `session:${session.id}`);
			await this.#requireFlow("subscribe", identity);
			if (identity.components.some((c) => c.kind === "channel" && c.component === options.name)) {
				throw new ChannelAlreadySubscribedError(options.name);
			}
			const channel = this.#options.channels[options.name];
			if (!channel) {
				throw new UnknownChannelError(options.name);
			}
			this.#requireFreshSignIn(authTime);
			const expireAt = this.#expireAt(this.#options.durations?.subscribe);
			const state: AuthDanceStateSubscribe = {
				id: ksuid("st_"),
				kind: "subscribe",
				sessionId: session.id,
				channel: { kind: "channel", component: options.name, confirmed: false, data: {} },
				validating: false,
			};
			const prompt = await channel.getPrompt({
				storage: this.#options.storage,
				stateId: state.id,
				name: options.name,
				flow: "subscribe",
				identity,
			});
			return { state: await this.#encryptState(state, expireAt), prompt, expireAt };
		});
	}

	/**
	 * Starts the removal of a channel from the identity behind the access token.
	 *
	 * This flow needs a fresh sign-in.
	 *
	 * The removal also deletes every component the channel names in its `linkedTo`, and every record linked to
	 * those. The library refuses a removal that leaves no completable path through the choreography. It counts the
	 * whole set, not the one channel the caller named.
	 *
	 * Submit the boolean `true` to the confirmation prompt through `submitPrompt`.
	 *
	 * @param options `name` is the channel to remove.
	 * @returns The encrypted state, a confirmation prompt, and the moment the state expires.
	 * @throws InvalidAccessTokenError, SessionNotFoundError or IdentityNotFoundError when the token resolves to nothing.
	 * @throws RateLimitedError when the `manage` bucket of the session is empty.
	 * @throws FlowDisabledError when the choreography function returns `false` for an unsubscribe.
	 * @throws ChannelNotSubscribedError when the identity carries no such channel.
	 * @throws UnknownChannelError when `options.channels` declares no channel of that name.
	 * @throws FreshSignInRequiredError when the sign-in is older than the elevated window.
	 * @throws WouldLockOutError when no path through the choreography stays completable without the channel and
	 * the linked records that go with it.
	 */
	unsubscribe(options: { name: string; access_token: string }): Promise<AuthDanceResponseState> {
		return this.#guard("unsubscribe", async () => {
			const { session, identity, authTime } = await this.#unrollAccessToken(options.access_token);
			await this.#consumeRateLimit("manage", `session:${session.id}`);
			await this.#requireFlow("unsubscribe", identity);
			if (!identity.components.some((c) => c.kind === "channel" && c.component === options.name)) {
				throw new ChannelNotSubscribedError(options.name);
			}
			if (!this.#options.channels[options.name]) {
				throw new UnknownChannelError(options.name);
			}
			this.#requireFreshSignIn(authTime);
			const collateral = this.#removalCollateral(identity, options.name, "channel");
			if (!(await this.#isChoreographyCompletableWithout("unsubscribe", identity, collateral.components))) {
				throw new WouldLockOutError(options.name);
			}
			const expireAt = this.#expireAt(this.#options.durations?.unsubscribe);
			const state: AuthDanceStateUnsubscribe = {
				id: ksuid("st_"),
				kind: "unsubscribe",
				sessionId: session.id,
				channel: options.name,
			};
			return {
				state: await this.#encryptState(state, expireAt),
				prompt: { kind: "input", name: options.name, type: "confirmation", sendable: false } as const,
				expireAt,
			};
		});
	}

	/**
	 * Starts the deletion of the identity behind the access token.
	 *
	 * This flow needs a fresh sign-in. There is no lock-out check.
	 *
	 * `submitPrompt` takes the confirmation. It then deletes every session of the identity together with the
	 * identity itself, so no token outlives it.
	 *
	 * @returns The encrypted state, a confirmation prompt, and the moment the state expires.
	 * @throws InvalidAccessTokenError, SessionNotFoundError or IdentityNotFoundError when the token resolves to nothing.
	 * @throws RateLimitedError when the `manage` bucket of the session is empty.
	 * @throws FlowDisabledError when the choreography function returns `false` for a delete.
	 * @throws FreshSignInRequiredError when the sign-in is older than the elevated window.
	 */
	delete(options: { access_token: string }): Promise<AuthDanceResponseState> {
		return this.#guard("delete", async () => {
			const { session, identity, authTime } = await this.#unrollAccessToken(options.access_token);
			await this.#consumeRateLimit("manage", `session:${session.id}`);
			await this.#requireFlow("delete", identity);
			this.#requireFreshSignIn(authTime);
			const expireAt = this.#expireAt(this.#options.durations?.delete);
			const state: AuthDanceStateDelete = {
				id: ksuid("st_"),
				kind: "delete",
				sessionId: session.id,
			};
			return {
				state: await this.#encryptState(state, expireAt),
				prompt: { kind: "input", name: "identity", type: "confirmation", sendable: false } as const,
				expireAt,
			};
		});
	}

	/**
	 * Delivers the current prompt over its channel, for a component the owner cannot type — a one-time code, for
	 * example.
	 *
	 * A sign-in and a sign-up deliver the prompt of the step itself. A sign-up, an enroll, a rotate, a recover and
	 * a subscribe deliver the validation that proves control of a value the flow already collected. A rotate and a
	 * recover deliver one in each of their two rounds: first the current value, then the replacement.
	 *
	 * A recover delivers the prompt of the current step of its recovery dance, a one-time code step for example, or
	 * the validation of the address that step resolved. A subscribe names the component itself, so `name` selects
	 * nothing there. This method needs no access token and no fresh sign-in.
	 *
	 * @param options `name` selects which component to deliver when the current step is a choice. `locale` picks
	 * the language of the message. `state` is the opaque string the previous call returned.
	 * @throws InvalidStateError when the state does not decrypt, carries no expiry, or no longer matches the schema.
	 * @throws RateLimitedError when the `send` bucket of the subject is empty, or the `recipient` bucket of the
	 * recipient. The `recipient` bucket counts every message to one recipient, across states and identities.
	 * @throws FlowDisabledError when the choreography function returns `false` for the flow of the state.
	 * @throws InvalidStateForFlowError when the flow holds nothing to deliver, for example a delete waiting on its
	 * confirmation, or an enroll that has not collected its value yet.
	 * @throws ComponentNotInChoreographyError when `name` is not a component the current step offers.
	 * @throws UnknownComponentError when `options.components` declares no component of that name.
	 * @throws ComponentNotVerifiableError when the component offers no verification.
	 * @throws ComponentNotCollectedError when a subscribe has not collected its recipient yet.
	 * @throws ComponentNotSendableError when the component delivers nothing over a channel.
	 * @throws RecoveryNotIdentifiedError when a recovery has not resolved its identity yet.
	 * @throws SessionNotFoundError or IdentityNotFoundError when the session or the identity the state names is gone.
	 * @throws UnknownChannelError when `options.channels` declares no channel the message names.
	 */
	sendPrompt(options: { name: string; locale: string; state: string }): Promise<AuthDanceResponseResult> {
		return this.#guard("sendPrompt", () => this.#sendPrompt(options));
	}

	async #sendPrompt(options: { name: string; locale: string; state: string }): Promise<AuthDanceResponseResult> {
		const { state } = await this.#decryptState(options.state);
		await this.#consumeRateLimit("send", this.#stateSubject(state));
		const { authComponent, ctx } = (await this.#awaitsValidation(state))
			? await this.#resolveValidationSend(state, options.name)
			: await this.#resolvePromptSend(state, options.name);
		if (!authComponent.sendPrompt) {
			throw new ComponentNotSendableError(options.name);
		}
		const message = await authComponent.sendPrompt(options.locale, ctx);
		if (!message) {
			throw new ComponentNotSendableError(options.name);
		}
		// A new state costs nothing, so the `send` bucket of one state does not stop a flood to one address.
		await this.#consumeRateLimit("recipient", await this.#recipientSubject(message.recipient));
		await this.#sendMessage(message);
		return { success: true };
	}

	// The prompt of the step itself. Only a sign-in and a sign-up hold one the library can deliver.
	async #resolvePromptSend(
		state: AuthDanceState,
		name: string,
	): Promise<{ authComponent: AuthDanceComponent; ctx: AuthDanceComponentContext }> {
		if (state.kind === "sign-in") {
			const identity = state.identityId ? await this.#options.storage.getIdentity(state.identityId) : undefined;
			const choreography = await this.#policy({ flow: "sign-in", path: state.path, identity });
			const { choreographyComponent, authComponent } = this.#resolveStep(choreography, state.path, name);
			return { authComponent, ctx: this.#signInContext(state, choreographyComponent.component, identity) };
		}
		if (state.kind === "sign-up") {
			const { path, choreography } = await this.#signUpWalk(state);
			const { choreographyComponent, authComponent } = this.#resolveStep(choreography, path, name);
			return { authComponent, ctx: this.#signUpContext(state, choreographyComponent.component) };
		}
		if (state.kind === "subscribe") {
			throw new ComponentNotCollectedError(state.channel.component);
		}
		if (state.kind === "recover") {
			// A step of the recovery dance, a one-time code for example. Nothing before the first identification holds
			// a recipient, so a send before the identity resolves raises RecoveryNotIdentifiedError.
			if (state.verified) {
				throw new InvalidStateForFlowError(state.kind);
			}
			const identity = await this.#recoverIdentity(state);
			const { choreographyComponent, authComponent } = this.#resolveStep(
				await this.#requireRecoveryChoreography(state.component, { path: state.path, identity }),
				state.path,
				name,
			);
			return { authComponent, ctx: this.#recoverContext(state, choreographyComponent.component, identity) };
		}
		throw new InvalidStateForFlowError(state.kind);
	}

	/**
	 * Answers the current prompt of any flow and moves the dance one step.
	 *
	 * This one method serves all nine flows. A sign-in verifies the value against the choreography. A sign-up, an
	 * enroll and a rotate collect the value. A recover answers the steps of its recovery dance, and later collects
	 * the replacement of the component it resets. An unenroll, an unsubscribe and a delete take the boolean
	 * `true` as their confirmation. A subscribe stores the recipient and moves to its one-time code.
	 *
	 * A component that declares `followPrompt` can answer a value with another prompt of the same step. The state
	 * then names the same step and carries what the round kept, and the next answer goes to that step again.
	 *
	 * When the collected value still needs proof of control, the answer is a validation prompt. Answer that prompt
	 * with this same method. On success the value becomes confirmed. A rotate and a recover answer twice, the first
	 * time for the current value and the second for the replacement.
	 *
	 * This method does not check the elevated window, and it needs no access token.
	 *
	 * A step that completes a flow reports it to `options.hooks`. A sign-in fires `onSessionCreated`. A sign-up
	 * fires `onIdentityCreated` and then `onSessionCreated`. A delete fires `onSessionDeleted` for each session and
	 * then `onIdentityDeleted`. Any other flow fires `onIdentityUpdated`. A rotate and a recover then fire
	 * `onSessionDeleted` for each session they deleted.
	 *
	 * @param options `name` selects which component to answer when the current step is a choice. `value` is what
	 * the client collected. `state` is the opaque string the previous call returned. The library stores `address`
	 * and `userAgent` on the session a completed sign-in or sign-up mints.
	 * @returns The next state and prompt. A completed sign-in or sign-up returns the tokens instead. A completed
	 * management flow or recovery returns a plain success result.
	 * @throws InvalidStateError when the state does not decrypt, carries no expiry, or no longer matches the schema.
	 * @throws RateLimitedError when the `verify` bucket of the subject is empty. The method consumes the bucket
	 * before it reads the value, so a wrong password costs a slot.
	 * @throws InvalidStateForFlowError when the state carries a `kind` the schema does not know about.
	 * @throws ComponentNotInChoreographyError or UnknownComponentError when `name` is not the step the flow expects.
	 * @throws InvalidPromptValueError when a sign-in step rejects the value. A step rejects every answer other than
	 * `true` or the id of a stored identity.
	 * @throws InvalidValidationValueError when a verification rejects the value.
	 * @throws FlowDisabledError when the choreography function returns `false` for the flow of the state.
	 * @throws InvalidChoreographyError when the tree a choreography function returns fails the check of the constructor,
	 * or when `options.choreography` changed after the constructor checked it, and the completed path has no step that
	 * proves control.
	 * @throws IdentityNotResolvedError when no step has resolved an identity and the value resolves none either.
	 * @throws IdentityMismatchError when two components of one dance resolve two different identities.
	 * @throws ComponentAlreadyCollectedError when the step already holds a confirmed value.
	 * @throws ComponentNotCollectedError when the component yields no identification and no challenge.
	 * @throws ComponentNotVerifiableError when the component the flow validates through offers no verification.
	 * @throws ConfirmationRequiredError when an unenroll, an unsubscribe or a delete gets a value other than `true`.
	 * @throws RecoveryNotIdentifiedError when a recovery has not resolved its identity yet.
	 * @throws WouldLockOutError when the unenroll or the unsubscribe leaves no completable path through the choreography.
	 * @throws SessionNotFoundError or IdentityNotFoundError when the session or the identity the state names is gone.
	 */
	submitPrompt(options: { name: string; value: unknown; state: string; address?: string; userAgent?: string }): Promise<AuthDanceResponse> {
		return this.#guard("submitPrompt", () => this.#submitPrompt(options));
	}

	/**
	 * Takes the dance back one step, and returns the prompt of that step again.
	 *
	 * Each flow takes back what its last `submitPrompt` did:
	 *
	 * - A round in progress of a step of more than one round goes back to the first prompt of that step.
	 * - A sign-in and a step of a recovery dance take the last answered step off the path, together with the steps the
	 *   library skipped after it. The identity goes too when that step resolved it.
	 * - A value that waits for its validation goes back to the prompt that collected it. A sign-up, an enroll, a rotate,
	 *   a recover and a subscribe drop the value.
	 * - A sign-up step that a validation confirmed goes back to that validation. A sign-up step with no validation goes
	 *   back to the prompt that collected it.
	 * - A rotate that proved control of the current value goes back to that proof.
	 * - A recovery whose dance is complete goes back to its last step, or to the validation of the address that step
	 *   resolved the identity through.
	 *
	 * The method writes nothing but the state. A one-time code that the library already delivered stays valid until it
	 * expires. Without a state store, the state of every earlier step also stays valid until the dance expires.
	 *
	 * This method consumes no bucket and needs no access token. The dance keeps its `expireAt`.
	 *
	 * @param options `state` is the opaque string the previous call returned.
	 * @returns The state and the prompt of the step before.
	 * @throws InvalidStateError when the state does not decrypt, carries no expiry, or no longer matches the schema.
	 * @throws NoPreviousStepError when the dance is on its first prompt, or the flow is one confirmation.
	 * @throws FlowDisabledError when the choreography function returns `false` for the flow of the state.
	 * @throws SessionNotFoundError or IdentityNotFoundError when the session or the identity the state names is gone.
	 */
	back(options: { state: string }): Promise<AuthDanceResponseState> {
		return this.#guard("back", () => this.#back(options));
	}

	async #back(options: { state: string }): Promise<AuthDanceResponseState> {
		const { state, expireAt } = await this.#decryptState(options.state);
		if ("followUp" in state && state.followUp !== undefined) {
			// The first prompt of the step reads no round in progress.
			delete state.followUp;
		} else {
			await this.#undo(state);
		}
		return this.#stepResponse(state, expireAt);
	}

	// Takes back the last step of the flow, the way the matching branch of a submit took it forward.
	async #undo(state: AuthDanceState): Promise<void> {
		switch (state.kind) {
			case "sign-in":
				if (this.#popStep(state) === undefined) {
					throw new NoPreviousStepError(state.kind);
				}
				this.#dropIdentityPast(state);
				return;
			case "sign-up":
				await this.#undoSignUp(state);
				return;
			case "enroll":
				// The collected value waits for its validation. A confirmed one completes the flow.
				if (state.components.length === 0) {
					throw new NoPreviousStepError(state.kind);
				}
				state.components = [];
				return;
			case "rotate":
				if (state.components.length > 0) {
					state.components = [];
					return;
				}
				// A component with no verification starts out proven, so its rotate has nothing before the replacement.
				if (state.verified && this.#options.components[state.component]?.verificationComponent) {
					state.verified = false;
					return;
				}
				throw new NoPreviousStepError(state.kind);
			case "recover":
				this.#undoRecover(state);
				return;
			case "subscribe":
				if (!state.validating) {
					throw new NoPreviousStepError(state.kind);
				}
				state.validating = false;
				state.channel = { kind: "channel", component: state.channel.component, confirmed: false, data: {} };
				return;
			default:
				// An unenroll, an unsubscribe and a delete are one confirmation.
				throw new NoPreviousStepError(state.kind);
		}
	}

	// A sign-up keeps no path: #signUpWalk walks the confirmed records. A record that waits for its validation drops.
	// Otherwise the last step the owner answered goes back to its validation, or drops when it has none.
	async #undoSignUp(state: AuthDanceStateSignUp): Promise<void> {
		const pending = await this.#signUpPending(state);
		if (pending !== undefined) {
			this.#dropCollected(state, pending);
			return;
		}
		// A step whose record came from another step was never answered: the walk went past it.
		const answered = (await this.#signUpWalk(state)).path.findLast(
			(name) => !state.components.some((c) => c.kind !== "channel" && c.component === name && c.linkedTo?.length),
		);
		if (answered === undefined) {
			throw new NoPreviousStepError(state.kind);
		}
		if (!this.#options.components[answered]?.verificationComponent) {
			this.#dropCollected(state, answered);
			return;
		}
		// The records that #confirmLinked confirmed on the proof of this step go back to unconfirmed with it.
		for (const c of state.components) {
			if (c.kind !== "channel" && (c.component === answered || c.linkedTo?.includes(answered))) {
				c.confirmed = false;
			}
		}
	}

	// The records one step collected: its own, and the records it contributed under a link to it.
	#dropCollected(state: AuthDanceStateSignUp, name: string): void {
		state.components = state.components.filter((c) => c.component !== name && !c.linkedTo?.includes(name));
	}

	#undoRecover(state: AuthDanceStateRecover): void {
		if (state.proving !== undefined) {
			delete state.proving;
			this.#dropIdentityPast(state);
			return;
		}
		if (state.verified) {
			if (state.components.length > 0) {
				state.components = [];
				return;
			}
			// The step that completed the recovery dance also marked it verified.
			state.verified = false;
		}
		const name = this.#popStep(state);
		if (name === undefined) {
			throw new NoPreviousStepError(state.kind);
		}
		// The step reached the path once its proof landed. It goes back to that proof, and keeps the identity it resolved.
		if (this.#needsRecoveryProof(name)) {
			state.proving = name;
			return;
		}
		this.#dropIdentityPast(state);
	}

	// The prompt a state waits on, built the way the submit that wrote the state built it.
	async #stepResponse(state: AuthDanceState, expireAt: Date): Promise<AuthDanceResponseState> {
		const respond = async (prompt: AuthDancePrompt): Promise<AuthDanceResponseState> => ({
			state: await this.#encryptState(state, expireAt),
			prompt,
			expireAt,
		});
		switch (state.kind) {
			case "sign-in": {
				// The step that resolved the identity can be the one that #undo took back.
				const identity = state.identityId ? await this.#options.storage.getIdentity(state.identityId) : undefined;
				const choreography = await this.#policy({ flow: "sign-in", path: state.path, identity });
				return this.#promptResponse(state, this.#nextMove(choreography, state.path), expireAt, "sign-in");
			}
			case "sign-up": {
				const pending = await this.#signUpPending(state);
				if (pending !== undefined) {
					const { ctx, verificationAuthDanceComponent } = await this.#resolveVerification(state, pending);
					return respond(await verificationAuthDanceComponent.getPrompt(ctx));
				}
				const { path, choreography } = await this.#signUpWalk(state);
				return this.#promptResponse(state, this.#nextMove(choreography, path), expireAt, "sign-up");
			}
			case "enroll": {
				if (await this.#awaitsValidation(state)) {
					const { ctx, verificationAuthDanceComponent } = await this.#resolveEnrollVerification(state);
					return respond(await verificationAuthDanceComponent.getPrompt(ctx));
				}
				const { identity } = await this.#stateIdentity(state);
				return respond(await this.#requireComponent(state.component).getPrompt(this.#enrollContext(state, identity)));
			}
			case "rotate": {
				// Serves both rounds: control of the enrolled value, then the proof of the replacement.
				if (await this.#awaitsValidation(state)) {
					const { ctx, verificationAuthDanceComponent } = await this.#resolveRotateVerification(state);
					return respond(await verificationAuthDanceComponent.getPrompt(ctx));
				}
				const { identity } = await this.#stateIdentity(state);
				return respond(await this.#requireComponent(state.component).getPrompt(this.#rotateContext(state, identity)));
			}
			case "recover": {
				if (state.proving !== undefined) {
					const control = await this.#resolveRecoverControl(state, await this.#recoverIdentity(state));
					return respond(await control.verificationAuthDanceComponent.getPrompt(control.ctx));
				}
				if (!state.verified) {
					// The step that resolved the identity can be the one that #undo took back.
					const known = state.identityId ? await this.#recoverIdentity(state) : undefined;
					const recovery = await this.#requireRecoveryChoreography(state.component, { path: state.path, identity: known });
					return this.#promptResponse(state, this.#nextMove(recovery, state.path), expireAt, "recover");
				}
				const identity = await this.#recoverIdentity(state);
				if (await this.#awaitsValidation(state)) {
					const { ctx, verificationAuthDanceComponent } = await this.#resolveRecoverResetVerification(state, identity);
					return respond(await verificationAuthDanceComponent.getPrompt(ctx));
				}
				const { authComponent, ctx } = this.#resolveRecoverReset(state, identity);
				return respond(await authComponent.getPrompt(ctx));
			}
			case "subscribe": {
				const { identity } = await this.#stateIdentity(state);
				if (state.validating) {
					return respond(
						await new OtpAuthDanceComponent({ channel: state.channel.component }).getPrompt(this.#subscribeContext(state, identity)),
					);
				}
				const channel = this.#options.channels[state.channel.component];
				if (!channel) {
					throw new UnknownChannelError(state.channel.component);
				}
				return respond(
					await channel.getPrompt({
						storage: this.#options.storage,
						stateId: state.id,
						name: state.channel.component,
						flow: "subscribe",
						identity,
					}),
				);
			}
			default:
				// A runtime guard. #undo already refused the confirmation flows, and the state can carry a kind the schema does not know.
				throw new InvalidStateForFlowError((state as AuthDanceState).kind);
		}
	}

	// The next step of a path that is shorter than a path that had one. It is null only when the choreography changed.
	#nextMove(
		choreography: AuthDanceChoreography,
		path: string[],
	): AuthDanceChoreographyComponent | AuthDanceChoreographyChoice<AuthDanceChoreographyComponent> {
		const nextMove = peek(choreography, path);
		if (nextMove === null) {
			throw new InvalidStateError("the choreography holds no step after the path of the state");
		}
		return nextMove;
	}

	#requireComponent(name: string): AuthDanceComponent {
		const authComponent = this.#options.components[name];
		if (!authComponent) {
			throw new UnknownComponentError(name);
		}
		return authComponent;
	}

	async #submitPrompt(options: {
		name: string;
		value: unknown;
		state: string;
		address?: string;
		userAgent?: string;
	}): Promise<AuthDanceResponse> {
		const { state, expireAt } = await this.#decryptState(options.state);
		// The method consumes the bucket before it reads the value, so a wrong value costs a slot.
		await this.#consumeRateLimit("verify", this.#stateSubject(state));
		const response = (await this.#awaitsValidation(state))
			? await this.#submitValidationStep(state, expireAt, options)
			: await this.#submitPromptStep(state, expireAt, options);
		if (!("state" in response)) {
			await this.#forgetState(state);
		}
		return response;
	}

	// The bag both branches hand to #advance. Each branch overrides the keys its own flow decides.
	#advanceBag(state: AuthDanceState, expireAt: Date, options: { address?: string; userAgent?: string }): AuthDanceAdvance {
		return {
			state,
			path: [],
			identity: undefined,
			expireAt,
			flow: "",
			name: undefined,
			persist: undefined,
			address: options.address,
			userAgent: options.userAgent,
		};
	}

	// The value answers the prompt of the step. It collects what the flow asked for, or it confirms a removal.
	async #submitPromptStep(
		state: AuthDanceState,
		expireAt: Date,
		options: { name: string; value: unknown; address?: string; userAgent?: string },
	): Promise<AuthDanceResponse> {
		let advanceOptions = this.#advanceBag(state, expireAt, options);
		if (state.kind === "sign-in") {
			const known = state.identityId ? await this.#options.storage.getIdentity(state.identityId) : undefined;
			if (state.identityId && !known) {
				throw new IdentityNotFoundError(state.identityId);
			}
			const choreography = await this.#policy({ flow: "sign-in", path: state.path, identity: known });
			const { choreographyComponent, authComponent } = this.#resolveStep(choreography, state.path, options.name);
			const followUp = await this.#followPrompt(
				authComponent,
				choreographyComponent.component,
				options.value,
				// No identity, as for the prompt of the step: the next prompt tells nothing about an identity.
				this.#signInContext(state, choreographyComponent.component, undefined),
				state,
				expireAt,
			);
			if (followUp) {
				return followUp;
			}
			const ctx = this.#signInContext(state, choreographyComponent.component, known);
			const identity = await this.#acceptStep(authComponent, choreographyComponent.component, options.value, ctx, known, (name) =>
				this.#proves(name),
			);
			if (identity && state.identityId === undefined) {
				state.identifiedBy = state.path.length;
			}
			state.path.push(choreographyComponent.component);
			if (identity) {
				state.identityId = identity.id;
				await this.#upgradeIdentity(authComponent, options.value, ctx, identity);
			}
			await this.#skipSteps(
				() => this.#policy({ flow: "sign-in", path: state.path, identity }),
				state,
				(name) => this.#proves(name),
				(name) => this.#signInContext(state, name, identity),
			);
			advanceOptions = {
				...advanceOptions,
				identity,
				flow: "sign-in",
				path: state.path,
			};
		} else if (state.kind === "sign-up") {
			const { path, choreography } = await this.#signUpWalk(state);
			const { choreographyComponent, authComponent } = this.#resolveStep(choreography, path, options.name);
			const ctx = this.#signUpContext(state, choreographyComponent.component);
			if (state.components.find((c) => c.kind !== "channel" && c.component === choreographyComponent.component)) {
				throw new ComponentAlreadyCollectedError(choreographyComponent.component);
			}
			const followUp = await this.#followPrompt(authComponent, choreographyComponent.component, options.value, ctx, state, expireAt);
			if (followUp) {
				return followUp;
			}
			state.components.push(...(await authComponent.getIdentityComponent(choreographyComponent.component, options.value, false, ctx)));
			const identityComponent = state.components.find(
				(c): c is AuthDanceIdentityIdentification | AuthDanceIdentityChallenge =>
					c.kind !== "channel" && c.component === choreographyComponent.component,
			);
			if (!identityComponent) {
				throw new ComponentNotCollectedError(choreographyComponent.component);
			}
			if (!identityComponent.confirmed && authComponent.verificationComponent) {
				const verificationAuthDanceComponent = await authComponent.verificationComponent(ctx);
				const nextPrompt = await verificationAuthDanceComponent?.getPrompt(ctx);
				const encrypted = await this.#encryptState(state, expireAt);
				return {
					state: encrypted,
					prompt: nextPrompt,
					expireAt,
				};
			}
			identityComponent.confirmed = true;
			this.#confirmLinked(state.components);
			advanceOptions = {
				...advanceOptions,
				identity: ctx.identity!,
				flow: "sign-up",
				path: (await this.#signUpWalk(state)).path,
				persist: true,
			};
		} else if (state.kind === "enroll") {
			// The enrolled value is collected exactly once. A value here means a replay of a finished enrollment.
			if (state.components.length > 0) {
				throw new ComponentAlreadyCollectedError(state.component);
			}
			const { identity } = await this.#stateIdentity(state);
			const authComponent = this.#options.components[state.component];
			if (!authComponent) {
				throw new UnknownComponentError(state.component);
			}
			const followUp = await this.#followPrompt(
				authComponent,
				state.component,
				options.value,
				this.#enrollContext(state, identity),
				state,
				expireAt,
			);
			if (followUp) {
				return followUp;
			}
			// #enrollContext snapshots state.components. Build the verification context below only after the
			// collection, so the verification targets the new value.
			state.components.push(
				...(await authComponent.getIdentityComponent(state.component, options.value, false, this.#enrollContext(state, identity))),
			);
			const identityComponent = this.#collectedIdentityComponent(state.components, state.component);
			if (!identityComponent.confirmed && authComponent.verificationComponent) {
				const ctx = this.#enrollContext(state, identity);
				const verificationAuthDanceComponent = await authComponent.verificationComponent(ctx);
				const nextPrompt = await verificationAuthDanceComponent.getPrompt(ctx);
				return { state: await this.#encryptState(state, expireAt), prompt: nextPrompt, expireAt };
			}
			identityComponent.confirmed = true;
			identity.components.push(...state.components);
			advanceOptions = {
				...advanceOptions,
				identity,
				flow: "enroll",
				name: state.component,
				persist: true,
			};
		} else if (state.kind === "rotate") {
			// Only the replacement value is collected here, exactly once. The validation branch proves control of
			// the current value.
			if (state.components.length > 0) {
				throw new ComponentAlreadyCollectedError(state.component);
			}
			const { identity } = await this.#stateIdentity(state);
			const authComponent = this.#options.components[state.component];
			if (!authComponent) {
				throw new UnknownComponentError(state.component);
			}
			const followUp = await this.#followPrompt(
				authComponent,
				state.component,
				options.value,
				this.#rotateContext(state, identity),
				state,
				expireAt,
			);
			if (followUp) {
				return followUp;
			}
			// The collection sees the identity as it stands, so a component can refuse a value identical to the
			// current one.
			state.components.push(
				...(await authComponent.getIdentityComponent(state.component, options.value, false, this.#rotateContext(state, identity))),
			);
			const identityComponent = this.#collectedIdentityComponent(state.components, state.component);
			if (!identityComponent.confirmed && authComponent.verificationComponent) {
				const ctx = this.#rotateContext(state, identity);
				const verificationAuthDanceComponent = await authComponent.verificationComponent(ctx);
				const nextPrompt = await verificationAuthDanceComponent.getPrompt(ctx);
				return { state: await this.#encryptState(state, expireAt), prompt: nextPrompt, expireAt };
			}
			identityComponent.confirmed = true;
			this.#applyReplacement(identity, state.components);
			advanceOptions = {
				...advanceOptions,
				identity,
				flow: "rotate",
				name: state.component,
				persist: true,
				keepSessionId: state.sessionId,
			};
		} else if (state.kind === "recover") {
			if (!state.verified) {
				// One step of the recovery dance. The first identification resolves the identity, and every later step
				// must answer for the same one. A step before it proves nothing and resolves nobody.
				const known = state.identityId ? await this.#recoverIdentity(state) : undefined;
				const { choreographyComponent, authComponent } = this.#resolveStep(
					await this.#requireRecoveryChoreography(state.component, { path: state.path, identity: known }),
					state.path,
					options.name,
				);
				const name = choreographyComponent.component;
				if (name !== options.name) {
					throw new ComponentNotInChoreographyError(options.name);
				}
				const followUp = await this.#followPrompt(
					authComponent,
					name,
					options.value,
					// No identity, as for the prompt of the step.
					this.#recoverContext(state, name, undefined),
					state,
					expireAt,
				);
				if (followUp) {
					return followUp;
				}
				const identity = await this.#acceptStep(
					authComponent,
					name,
					options.value,
					this.#recoverContext(state, name, known),
					known,
					(step) => this.#provesInRecovery(step),
				);
				if (!identity) {
					// A step before the first identification, a proof of work for example. It proves nothing.
					state.path.push(name);
					return this.#continueRecovery(state, undefined, expireAt);
				}
				if (state.identityId === undefined) {
					// The step lands at this index of the path, at once or once its proof lands.
					state.identifiedBy = state.path.length;
				}
				state.identityId = identity.id;
				if (this.#needsRecoveryProof(name)) {
					// An address names the identity and proves nothing. Its verification has to land before the step counts.
					state.proving = name;
					const control = await this.#resolveRecoverControl(state, identity);
					return {
						state: await this.#encryptState(state, expireAt),
						prompt: await control.verificationAuthDanceComponent.getPrompt(control.ctx),
						expireAt,
					};
				}
				state.path.push(name);
				return this.#continueRecovery(state, identity, expireAt);
			}
			// A recovery reaches this line only once its recovery dance completed and marked the state verified.
			const identity = await this.#recoverIdentity(state);
			// The replacement is collected exactly once.
			if (state.components.length > 0) {
				throw new ComponentAlreadyCollectedError(state.component);
			}
			const { authComponent, ctx: resetContext } = this.#resolveRecoverReset(state, identity);
			const followUp = await this.#followPrompt(authComponent, state.component, options.value, resetContext, state, expireAt);
			if (followUp) {
				return followUp;
			}
			state.components.push(
				...(await authComponent.getIdentityComponent(
					state.component,
					options.value,
					false,
					this.#recoverContext(state, state.component, identity),
				)),
			);
			const identityComponent = this.#collectedIdentityComponent(state.components, state.component);
			if (!identityComponent.confirmed && authComponent.verificationComponent) {
				const ctx = this.#recoverContext(state, state.component, identity);
				const verificationAuthDanceComponent = await authComponent.verificationComponent(ctx);
				return { state: await this.#encryptState(state, expireAt), prompt: await verificationAuthDanceComponent.getPrompt(ctx), expireAt };
			}
			identityComponent.confirmed = true;
			this.#applyReplacement(identity, state.components);
			advanceOptions = {
				...advanceOptions,
				identity,
				flow: "recover",
				// The component the recovery reset, not the one the owner proved control through.
				name: state.component,
				persist: true,
			};
		} else if (state.kind === "unenroll") {
			if (options.value !== true) {
				throw new ConfirmationRequiredError(state.component);
			}
			const { identity } = await this.#getSessionAndIdentity(state.sessionId);
			// Resolve the collateral again against the identity as it stands now. Another flow can change the
			// identity while the confirmation is outstanding.
			const collateral = this.#removalCollateral(identity, state.component, "component");
			if (!(await this.#isChoreographyCompletableWithout("unenroll", identity, collateral.components))) {
				throw new WouldLockOutError(state.component);
			}
			identity.components = identity.components.filter((c) =>
				c.kind === "channel" ? !collateral.channels.has(c.component) : !collateral.components.has(c.component),
			);
			advanceOptions = {
				...advanceOptions,
				identity,
				flow: "unenroll",
				name: state.component,
				persist: true,
			};
		} else if (state.kind === "subscribe") {
			// Only the recipient is collected here. The one-time code that confirms it goes to the validation
			// branch, to the record the channel built.
			const { identity } = await this.#stateIdentity(state);
			const channel = this.#options.channels[state.channel.component];
			if (!channel) {
				throw new UnknownChannelError(state.channel.component);
			}
			const recipient = this.#recipientValue(state.channel.component, options.value);
			const record = await channel.getIdentityChannel(state.channel.component, recipient, false).catch((cause) => {
				// A channel bug surfaces as a refused value, never as UNKNOWN with the raw recipient in its cause.
				throw cause instanceof InvalidPromptValueError ? cause : new InvalidPromptValueError(state.channel.component);
			});
			if (record?.kind !== "channel" || record.component !== state.channel.component) {
				throw new InvalidPromptValueError(state.channel.component);
			}
			state.channel = { ...record, confirmed: false };
			state.validating = true;
			const prompt = await new OtpAuthDanceComponent({ channel: state.channel.component }).getPrompt(
				this.#subscribeContext(state, identity),
			);
			return { state: await this.#encryptState(state, expireAt), prompt, expireAt };
		} else if (state.kind === "unsubscribe") {
			if (options.value !== true) {
				throw new ConfirmationRequiredError(state.channel);
			}
			const { identity } = await this.#getSessionAndIdentity(state.sessionId);
			// Resolve the collateral again against the identity as it stands now, the same way the unenroll branch
			// above does.
			const collateral = this.#removalCollateral(identity, state.channel, "channel");
			if (!(await this.#isChoreographyCompletableWithout("unsubscribe", identity, collateral.components))) {
				throw new WouldLockOutError(state.channel);
			}
			identity.components = identity.components.filter((c) =>
				c.kind === "channel" ? !collateral.channels.has(c.component) : !collateral.components.has(c.component),
			);
			advanceOptions = {
				...advanceOptions,
				identity,
				flow: "unsubscribe",
				name: state.channel,
				persist: true,
			};
		} else if (state.kind === "delete") {
			// This flow returns here and never calls #advance. Never write the deleted identity back.
			if (options.value !== true) {
				throw new ConfirmationRequiredError("identity");
			}
			const { identity } = await this.#stateIdentity(state);
			const sessions = await this.#options.storage.listSession(identity.id);
			await Promise.all(sessions.map((s) => this.#options.storage.deleteSession(s.id)));
			await this.#options.storage.deleteIdentity(identity.id);
			// A hook gets the identity as it stood before the delete. The store no longer holds it.
			for (const session of sessions) {
				await this.#emit("onSessionDeleted", { flow: "delete", session, identity });
			}
			await this.#emit("onIdentityDeleted", { flow: "delete", identity });
			return { success: true };
		} else {
			// A runtime guard. The state comes from the client and can carry a kind the schema does not know.
			throw new InvalidStateForFlowError((state as AuthDanceState).kind);
		}
		return this.#advance(advanceOptions);
	}

	// The verification that proves control of a value the flow already collected — the one-time code that confirms
	// the address the owner just gave, for example.
	async #resolveValidationSend(
		state: AuthDanceState,
		name: string,
	): Promise<{ authComponent: AuthDanceComponent; ctx: AuthDanceComponentContext }> {
		if (state.kind === "sign-up") {
			const { ctx, verificationAuthDanceComponent } = await this.#resolveVerification(state, name);
			return { authComponent: verificationAuthDanceComponent, ctx };
		}
		if (state.kind === "enroll") {
			const { ctx, verificationAuthDanceComponent } = await this.#resolveEnrollVerification(state);
			return { authComponent: verificationAuthDanceComponent, ctx };
		}
		if (state.kind === "rotate") {
			// Serves both rounds: the enrolled value before the collection of the replacement, then the replacement.
			const { ctx, verificationAuthDanceComponent } = await this.#resolveRotateVerification(state);
			return { authComponent: verificationAuthDanceComponent, ctx };
		}
		if (state.kind === "recover") {
			// Serves both rounds: the identification a step resolved the identity through, then the replacement.
			const identity = await this.#recoverIdentity(state);
			const { ctx, verificationAuthDanceComponent } = state.proving
				? await this.#resolveRecoverControl(state, identity)
				: await this.#resolveRecoverResetVerification(state, identity);
			return { authComponent: verificationAuthDanceComponent, ctx };
		}
		if (state.kind === "subscribe") {
			const { identity } = await this.#stateIdentity(state);
			return {
				authComponent: new OtpAuthDanceComponent({ channel: state.channel.component }),
				ctx: this.#subscribeContext(state, identity),
			};
		}
		// A runtime guard for a kind #awaitsValidation does not accept.
		throw new InvalidStateForFlowError((state as AuthDanceState).kind);
	}

	// The value answers the validation the flow asked for. On success the collected value becomes confirmed. A
	// rotate and a recover reply with the prompt that collects the replacement. Every other flow advances.
	async #submitValidationStep(
		state: AuthDanceState,
		expireAt: Date,
		options: { name: string; value: unknown; address?: string; userAgent?: string },
	): Promise<AuthDanceResponse> {
		let advanceOptions = this.#advanceBag(state, expireAt, options);
		if (state.kind === "sign-up") {
			const { choreographyComponent, identityComponent, ctx, verificationAuthDanceComponent } = await this.#resolveVerification(
				state,
				options.name,
			);
			const identityId = await verificationAuthDanceComponent.verifyPrompt(options.value, ctx);
			if (identityId !== true) {
				throw new InvalidValidationValueError(choreographyComponent.component);
			}
			identityComponent.confirmed = true;
			this.#confirmLinked(state.components);
			advanceOptions = {
				...advanceOptions,
				identity: ctx.identity!,
				flow: "sign-up",
				path: (await this.#signUpWalk(state)).path,
				persist: true,
			};
		} else if (state.kind === "enroll") {
			const { identity, identityComponent, ctx, verificationAuthDanceComponent } = await this.#resolveEnrollVerification(state);
			const verified = await verificationAuthDanceComponent.verifyPrompt(options.value, ctx);
			if (verified !== true) {
				throw new InvalidValidationValueError(state.component);
			}
			identityComponent.confirmed = true;
			identity.components.push(...state.components);
			advanceOptions = {
				...advanceOptions,
				identity,
				flow: "enroll",
				name: state.component,
				persist: true,
			};
		} else if (state.kind === "rotate") {
			const { identity, ctx, authComponent, verificationAuthDanceComponent } = await this.#resolveRotateVerification(state);
			const verified = await verificationAuthDanceComponent.verifyPrompt(options.value, ctx);
			if (verified !== true) {
				throw new InvalidValidationValueError(state.component);
			}
			if (!state.verified) {
				state.verified = true;
				return { state: await this.#encryptState(state, expireAt), prompt: await authComponent.getPrompt(ctx), expireAt };
			}
			const identityComponent = this.#collectedIdentityComponent(state.components, state.component);
			identityComponent.confirmed = true;
			this.#applyReplacement(identity, state.components);
			advanceOptions = {
				...advanceOptions,
				identity,
				flow: "rotate",
				name: state.component,
				persist: true,
				keepSessionId: state.sessionId,
			};
		} else if (state.kind === "recover") {
			const identity = await this.#recoverIdentity(state);
			if (state.proving) {
				const { ctx, verificationAuthDanceComponent } = await this.#resolveRecoverControl(state, identity);
				const verified = await verificationAuthDanceComponent.verifyPrompt(options.value, ctx);
				if (verified !== true) {
					throw new InvalidValidationValueError(state.proving);
				}
				state.path.push(state.proving);
				delete state.proving;
				return this.#continueRecovery(state, identity, expireAt);
			}
			const { identityComponent, ctx, verificationAuthDanceComponent } = await this.#resolveRecoverResetVerification(state, identity);
			const verified = await verificationAuthDanceComponent.verifyPrompt(options.value, ctx);
			if (verified !== true) {
				throw new InvalidValidationValueError(state.component);
			}
			identityComponent.confirmed = true;
			this.#applyReplacement(identity, state.components);
			advanceOptions = {
				...advanceOptions,
				identity,
				flow: "recover",
				name: state.component,
				persist: true,
			};
		} else if (state.kind === "subscribe") {
			const { identity } = await this.#stateIdentity(state);
			const verified = await new OtpAuthDanceComponent({ channel: state.channel.component }).verifyPrompt(
				options.value,
				this.#subscribeContext(state, identity),
			);
			if (verified !== true) {
				throw new InvalidValidationValueError(state.channel.component);
			}
			state.channel.confirmed = true;
			identity.components.push(state.channel);
			advanceOptions = {
				...advanceOptions,
				identity,
				flow: "subscribe",
				name: state.channel.component,
				persist: true,
			};
		} else {
			// A runtime guard for a kind #awaitsValidation does not accept.
			throw new InvalidStateForFlowError((state as AuthDanceState).kind);
		}
		return this.#advance(advanceOptions);
	}
}

/**
 * Builds an `AuthDanceApi` from a policy.
 *
 * Call it directly when you want the state machine without the HTTP layer.
 */
export function createAuthDanceApi(options: AuthDanceApiOptions): AuthDanceApi {
	return new AuthDanceApi(options);
}
