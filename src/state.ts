import * as v from "valibot";
import { AuthDanceIdentityChannel, AuthDanceIdentityComponent } from "./identity.ts";

/**
 * The round in progress of a step of more than one round. `followPrompt` of a component writes it, and the library
 * gives `data` back to the same step as `context.followUp`. The library drops it from the next state that does not come
 * from `followPrompt`.
 */
export interface AuthDanceStateFollowUp {
	/** The name of the step that wrote the data. The library gives the data to this step only. */
	component: string;
	/** What the step keeps for its next round. A JSON value. The client cannot read it or change it. */
	data?: unknown;
}

/** Parses and validates the round in progress of a step. */
export const AuthDanceStateFollowUp: v.GenericSchema<AuthDanceStateFollowUp> = v.pipe(
	v.object({
		component: v.string(),
		data: v.optional(v.unknown()),
	}),
	v.title("AuthDanceStateFollowUp"),
	v.description("The round in progress of a step of more than one round, and the data the step keeps for its next round."),
);

/** The in-progress dance of an owner who signs in to an identity that already exists. */
export interface AuthDanceStateSignIn {
	/** The id of this dance, a ksuid with an `st_` prefix. */
	id: string;
	/** The discriminator for a sign-in dance. */
	kind: "sign-in";
	/** The names of the components the owner already answered, oldest first. */
	path: string[];
	/** The indexes in `path` of the steps the library skipped, with no answer from the owner. `back` removes them with the step before them. */
	skipped?: number[];
	/**
	 * The identity a component resolved, absent until one step resolves it.
	 * A later step that resolves a different identity fails with `IDENTITY_MISMATCH`.
	 */
	identityId?: string;
	/** The index in `path` of the step that resolved `identityId`. `back` removes the identity together with that step. */
	identifiedBy?: number;
	/** The round in progress of a step of more than one round. */
	followUp?: AuthDanceStateFollowUp;
}

/** Parses and validates a sign-in state. */
export const AuthDanceStateSignIn: v.GenericSchema<AuthDanceStateSignIn> = v.pipe(
	v.object({
		id: v.string(),
		kind: v.literal("sign-in"),
		path: v.array(v.string()),
		skipped: v.optional(v.array(v.number())),
		identityId: v.optional(v.string()),
		identifiedBy: v.optional(v.number()),
		followUp: v.optional(AuthDanceStateFollowUp),
	}),
	v.title("AuthDanceStateSignIn"),
	v.description(
		"An authentication state object that represents a sign-in process, including the state id, kind, and path of the authentication flow.",
	),
);

/** The in-progress dance of an owner who creates a new identity. The identity reaches storage only at the last step. */
export interface AuthDanceStateSignUp {
	/** The id of this dance, a ksuid with an `st_` prefix. */
	id: string;
	/** The discriminator for a sign-up dance. */
	kind: "sign-up";
	/** The id of the identity this dance builds, a ksuid with an `id_` prefix. The library mints it when the dance starts. */
	identityId: string;
	/** The identity components collected so far. A component that waits for a validation does not advance the choreography. */
	components: AuthDanceIdentityComponent[];
	/** The round in progress of a step of more than one round. */
	followUp?: AuthDanceStateFollowUp;
}

/** Parses and validates a sign-up state. */
export const AuthDanceStateSignUp: v.GenericSchema<AuthDanceStateSignUp> = v.pipe(
	v.object({
		id: v.string(),
		kind: v.literal("sign-up"),
		identityId: v.string(),
		components: v.array(AuthDanceIdentityComponent),
		followUp: v.optional(AuthDanceStateFollowUp),
	}),
	v.title("AuthDanceStateSignUp"),
	v.description(
		"An authentication state object that represents a sign-up process, including the state id, kind, components, and channels of the authentication flow.",
	),
);

/**
 * The in-progress dance of an authenticated owner who adds one component to the identity.
 * The flow needs a recent sign-in. Past the elevated window the library answers `FRESH_SIGN_IN_REQUIRED`.
 */
export interface AuthDanceStateEnroll {
	/** The id of this dance, a ksuid with an `st_` prefix. */
	id: string;
	/** The discriminator for an enrollment dance. */
	kind: "enroll";
	/** The session the owner started the enrollment from, and the subject the rate limit buckets key on. */
	sessionId: string;
	/** The name of the component the owner enrolls. */
	component: string;
	/** What the component produced, plus any channel it also yields. A second value fails with `COMPONENT_ALREADY_COLLECTED`. */
	components: AuthDanceIdentityComponent[];
	/** The round in progress of a step of more than one round. */
	followUp?: AuthDanceStateFollowUp;
}

/** Parses and validates an enrollment state. */
export const AuthDanceStateEnroll: v.GenericSchema<AuthDanceStateEnroll> = v.pipe(
	v.object({
		id: v.string(),
		kind: v.literal("enroll"),
		sessionId: v.string(),
		component: v.string(),
		components: v.array(AuthDanceIdentityComponent),
		followUp: v.optional(AuthDanceStateFollowUp),
	}),
	v.title("AuthDanceStateEnroll"),
	v.description(
		"An authentication state object that represents the enrollment of a component for an identity, including the state id, kind, the name of the component being enrolled and the identity components collected so far.",
	),
);

/**
 * The in-progress dance of an authenticated owner who removes one component from the identity.
 * The library refuses the removal with `WOULD_LOCK_OUT` when no path through the choreography stays completable.
 */
export interface AuthDanceStateUnenroll {
	/** The id of this dance, a ksuid with an `st_` prefix. */
	id: string;
	/** The discriminator for an unenrollment dance. */
	kind: "unenroll";
	/** The session the owner started the removal from, and the subject the rate limit buckets key on. */
	sessionId: string;
	/** The name of the component the owner removes. */
	component: string;
}

/** Parses and validates an unenrollment state. */
export const AuthDanceStateUnenroll: v.GenericSchema<AuthDanceStateUnenroll> = v.pipe(
	v.object({
		id: v.string(),
		kind: v.literal("unenroll"),
		sessionId: v.string(),
		component: v.string(),
	}),
	v.title("AuthDanceStateUnenroll"),
	v.description(
		"An authentication state object that represents the removal of a component from an identity, including the state id, kind, and the removed component.",
	),
);

/** The in-progress dance of an authenticated owner who replaces the value of one enrolled component. */
export interface AuthDanceStateRotate {
	/** The id of this dance, a ksuid with an `st_` prefix. */
	id: string;
	/** The discriminator for a rotation dance. */
	kind: "rotate";
	/** The session the owner started the rotation from, and the subject the rate limit buckets key on. */
	sessionId: string;
	/** The name of the component the owner rotates. */
	component: string;
	/**
	 * True once the owner proves control of the current value. The library sets it true from the start for a component
	 * with no verification step. While this flag stays false, `submitPrompt` reads the value it gets as that proof.
	 */
	verified: boolean;
	/** The replacement the component produced, plus any channel it also yields. The library writes it to the identity by name. */
	components: AuthDanceIdentityComponent[];
	/** The round in progress of a step of more than one round. */
	followUp?: AuthDanceStateFollowUp;
}

/** Parses and validates a rotation state. */
export const AuthDanceStateRotate: v.GenericSchema<AuthDanceStateRotate> = v.pipe(
	v.object({
		id: v.string(),
		kind: v.literal("rotate"),
		sessionId: v.string(),
		component: v.string(),
		verified: v.boolean(),
		components: v.array(AuthDanceIdentityComponent),
		followUp: v.optional(AuthDanceStateFollowUp),
	}),
	v.title("AuthDanceStateRotate"),
	v.description(
		"An authentication state object that represents the rotation of a component for an identity, including the state id, kind, the name of the component being rotated, whether control of the currently enrolled component has been proven (true from the start for a component that offers no verification), and the identity components collected so far.",
	),
);

/**
 * The in-progress dance of an owner with no session who recovers one component of an identity.
 * The owner first performs the recovery choreography of that component: a sign-in without it. The flow then
 * collects the replacement. It completes with a success result, never with tokens.
 */
export interface AuthDanceStateRecover {
	/** The id of this dance, a ksuid with an `st_` prefix. */
	id: string;
	/** The discriminator for a recovery dance. */
	kind: "recover";
	/**
	 * The name of the component the recovery resets, as the owner named it.
	 * The library answers `COMPONENT_NOT_RECOVERABLE` when that component has no recovery choreography.
	 */
	component: string;
	/** The identity the first identification resolved. A validation call before that step fails with `RECOVERY_NOT_IDENTIFIED`. */
	identityId?: string;
	/** The index in `path` of the step that resolved `identityId`. `back` removes the identity together with that step. */
	identifiedBy?: number;
	/** The names of the recovery steps the owner completed and proved, oldest first. */
	path: string[];
	/** The indexes in `path` of the steps the library skipped, with no answer from the owner. `back` removes them with the step before them. */
	skipped?: number[];
	/**
	 * An identification that resolved the identity but proves nothing on its own. While it is set, `submitPrompt` reads
	 * a value as the proof of control of that identification, the one-time code for an address for example.
	 */
	proving?: string;
	/** True once the owner completes the recovery choreography. After that, `submitPrompt` collects the replacement. */
	verified: boolean;
	/** The replacement the recovered component produced, plus any channel it also yields. The library writes it by name. */
	components: AuthDanceIdentityComponent[];
	/** The round in progress of a step of more than one round. */
	followUp?: AuthDanceStateFollowUp;
}

/** Parses and validates a recovery state. */
export const AuthDanceStateRecover: v.GenericSchema<AuthDanceStateRecover> = v.pipe(
	v.object({
		id: v.string(),
		kind: v.literal("recover"),
		component: v.string(),
		identityId: v.optional(v.string()),
		identifiedBy: v.optional(v.number()),
		path: v.array(v.string()),
		skipped: v.optional(v.array(v.number())),
		proving: v.optional(v.string()),
		verified: v.boolean(),
		components: v.array(AuthDanceIdentityComponent),
		followUp: v.optional(AuthDanceStateFollowUp),
	}),
	v.title("AuthDanceStateRecover"),
	v.description(
		"An authentication state object that represents the recovery of one component of an identity, including the state id, kind, the name of the component being recovered, the identity the first identification resolved, the recovery steps completed so far, the identification whose proof is outstanding, whether the recovery choreography is complete, and the replacement collected so far.",
	),
);

/**
 * The in-progress dance of an authenticated owner who adds a channel to the identity.
 * The library delivers the one-time code over the new channel itself, to the recipient this dance collects.
 */
export interface AuthDanceStateSubscribe {
	/** The id of this dance, a ksuid with an `st_` prefix. */
	id: string;
	/** The discriminator for a subscription dance. */
	kind: "subscribe";
	/** The session the owner started the subscription from, and the subject the rate limit buckets key on. */
	sessionId: string;
	/**
	 * The pending channel record, unconfirmed for as long as the dance runs. Once the owner submits the recipient, it
	 * is the record that `getIdentityChannel` of the channel returned.
	 */
	channel: AuthDanceIdentityChannel;
	/** True once the library accepts the recipient. After that, `submitPrompt` reads the value it gets as the one-time code. */
	validating: boolean;
}

/** Parses and validates a subscription state. */
export const AuthDanceStateSubscribe: v.GenericSchema<AuthDanceStateSubscribe> = v.pipe(
	v.object({
		id: v.string(),
		kind: v.literal("subscribe"),
		sessionId: v.string(),
		channel: AuthDanceIdentityChannel,
		validating: v.boolean(),
	}),
	v.title("AuthDanceStateSubscribe"),
	v.description(
		"An authentication state object that represents the subscription to a channel for an identity, including the state id, kind, and the subscribed channel.",
	),
);

/**
 * The in-progress dance of an authenticated owner who removes a channel from the identity.
 * The removal takes every component the channel links to with it. The library refuses it with `WOULD_LOCK_OUT` when no
 * path through the choreography survives that set.
 */
export interface AuthDanceStateUnsubscribe {
	/** The id of this dance, a ksuid with an `st_` prefix. */
	id: string;
	/** The discriminator for an unsubscription dance. */
	kind: "unsubscribe";
	/** The session the owner started the removal from, and the subject the rate limit buckets key on. */
	sessionId: string;
	/** The name of the channel the owner removes. */
	channel: string;
}

/** Parses and validates an unsubscription state. */
export const AuthDanceStateUnsubscribe: v.GenericSchema<AuthDanceStateUnsubscribe> = v.pipe(
	v.object({
		id: v.string(),
		kind: v.literal("unsubscribe"),
		sessionId: v.string(),
		channel: v.string(),
	}),
	v.title("AuthDanceStateUnsubscribe"),
	v.description(
		"An authentication state object that represents the removal of a channel from an identity, including the state id, kind, and the removed channel.",
	),
);

/** The in-progress dance of an authenticated owner who deletes the whole identity. It needs a recent sign-in and one confirmation. */
export interface AuthDanceStateDelete {
	/** The id of this dance, a ksuid with an `st_` prefix. */
	id: string;
	/** The discriminator for a deletion dance. */
	kind: "delete";
	/** The session the owner started the deletion from. The library deletes every session of that identity. */
	sessionId: string;
}

/** Parses and validates a deletion state. */
export const AuthDanceStateDelete: v.GenericSchema<AuthDanceStateDelete> = v.pipe(
	v.object({
		id: v.string(),
		kind: v.literal("delete"),
		sessionId: v.string(),
	}),
	v.title("AuthDanceStateDelete"),
	v.description(
		"An authentication state object that represents the deletion of the whole identity, including the state id, kind, and the session the deletion was started from.",
	),
);

/**
 * Every shape the in-progress dance can take, one per flow. The `kind` field picks the member.
 *
 * The client holds an encrypted JWE (A256GCM) and passes it as an opaque string to every step. Without a state store,
 * the JWE holds this payload. With a state store, the JWE holds only the id the store gave, and the store holds this
 * payload.
 */
export type AuthDanceState =
	| AuthDanceStateSignIn
	| AuthDanceStateSignUp
	| AuthDanceStateEnroll
	| AuthDanceStateUnenroll
	| AuthDanceStateRotate
	| AuthDanceStateRecover
	| AuthDanceStateSubscribe
	| AuthDanceStateUnsubscribe
	| AuthDanceStateDelete;

/** Parses and validates a decrypted state payload. A payload that does not match this union answers `INVALID_STATE`. */
export const AuthDanceState: v.GenericSchema<AuthDanceState> = v.pipe(
	v.union([
		AuthDanceStateSignIn,
		AuthDanceStateSignUp,
		AuthDanceStateEnroll,
		AuthDanceStateUnenroll,
		AuthDanceStateRotate,
		AuthDanceStateRecover,
		AuthDanceStateSubscribe,
		AuthDanceStateUnsubscribe,
		AuthDanceStateDelete,
	]),
	v.title("AuthDanceState"),
	v.description(
		"An authentication state object that can represent various authentication processes, including sign-in, sign-up, and component/channel management.",
	),
);

/**
 * What a state store holds for one dance. `state.id` is the unique id of the dance, and `expireAt` is the moment the
 * dance expires. A JSON value.
 */
export interface AuthDanceStoredState {
	/** The in-progress dance. */
	state: AuthDanceState;
	/** The moment the dance expires, as an ISO 8601 string. The store can drop the record from then on. Each step keeps the same moment. */
	expireAt: string;
}

/** Parses and validates what a state store gives back. A record that does not match answers `INVALID_STATE`. */
export const AuthDanceStoredState: v.GenericSchema<AuthDanceStoredState> = v.pipe(
	v.object({
		state: AuthDanceState,
		expireAt: v.pipe(v.string(), v.isoTimestamp()),
	}),
	v.title("AuthDanceStoredState"),
	v.description("The record a state store holds for one dance: the state, and the moment it expires."),
);
