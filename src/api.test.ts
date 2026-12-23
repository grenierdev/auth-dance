import { deepEqual, ok, rejects, throws } from "node:assert";
import { hex } from "@scure/base";
import { decode as decodeBase64Url } from "jose/base64url";
import { decodeProtectedHeader } from "jose/decode/protected_header";
import { createLocalJWKSet } from "jose/jwks/local";
import { decodeJwt } from "jose/jwt/decode";
import { jwtDecrypt } from "jose/jwt/decrypt";
import { SignJWT } from "jose/jwt/sign";
import { jwtVerify } from "jose/jwt/verify";
import { afterEach, beforeEach, describe, it, vi } from "vitest";
import {
	AuthDanceApi,
	type AuthDanceApiHooks,
	type AuthDanceApiOptions,
	type AuthDanceChoreographyContext,
	type AuthDanceChoreographyFlow,
	type AuthDanceHookErrorEvent,
	type AuthDanceIdentityEvent,
	type AuthDanceSessionEvent,
	REFRESH_TOKEN_TYPE,
} from "./api.ts";
import type { AuthDanceChannel } from "./channel.ts";
import { type AuthDanceChoreography, choice, sequence } from "./choreography.ts";
import type { AuthDanceComponent, AuthDanceComponentContext } from "./component.ts";
import { EmailAuthDanceComponent } from "./components/email.ts";
import { OtpAuthDanceComponent } from "./components/otp.ts";
import { PasswordAuthDanceComponent, pbkdf2PasswordHasher } from "./components/password.ts";
import { TotpAuthDanceComponent } from "./components/totp.ts";
import { WebAuthnAuthDanceComponent } from "./components/webauthn.ts";
import { AuthDanceError, SessionNotFoundError } from "./error.ts";
import { TEST_ISSUER, TEST_SIGNING_KEYS } from "./fixtures.test.ts";
import { ksuid } from "./id.ts";
import type { AuthDanceIdentity, AuthDanceIdentityComponent } from "./identity.ts";
import { AuthDanceKeys, generateSigningKey } from "./keys.ts";
import { generateKey, totp as totpCode } from "./otp.ts";
import type { AuthDanceKvProvider } from "./provider.ts";
import {
	MemoryAuthDanceChannel,
	MemoryIdentityProvider,
	MemoryKvProvider,
	MemoryRateLimiterProvider,
	MemoryStateProvider,
} from "./providers/memory.ts";
import type { AuthDanceResponse, AuthDanceResponseState, AuthDanceResponseTokens } from "./response.ts";
import { AuthDanceStorage } from "./storage.ts";

// One PBKDF2 pass, to keep the suites fast.
const TEST_PASSWORD_HASHER = pbkdf2PasswordHasher(1);
// 32 characters, above the 16-byte floor of the component.
const TEST_PASSWORD_PEPPER = "tQ3vX9pL2mR7wK5nB8cF1hJ4dG6sA0zE";

// A step that proves nothing and accepts any value. `skippable` makes the library go past it after a proof. `rounds`
// makes the first answer open a second round of the step, and the answer of that round pass.
function stub(name: string, options?: { skippable?: boolean; rounds?: boolean }): AuthDanceComponent {
	return {
		kind: "challenge",
		verifiable: false,
		proves: false,
		skippable: options?.skippable,
		skipPrompt: options?.skippable ? async () => true : undefined,
		getPrompt: async () => ({ kind: "input", name, type: name, sendable: false }),
		followPrompt: options?.rounds
			? async (_value, ctx) =>
					ctx.followUp ? undefined : { prompt: { kind: "input", name, type: `${name}-round`, sendable: false }, followUp: 1 }
			: undefined,
		getIdentityComponent: async (component) => [{ kind: "challenge", component, confirmed: false }],
		verifyPrompt: async () => true,
	};
}

function isCode(code: string): (error: unknown) => boolean {
	return (error) => error instanceof AuthDanceError && error.code === code;
}

// The type of the input an answer asks for next.
function promptType(response: AuthDanceResponse): string | undefined {
	ok("state" in response);
	return response.prompt.kind === "input" ? response.prompt.type : undefined;
}

describe("Api", () => {
	let storage: AuthDanceStorage;
	let apiOptions: AuthDanceApiOptions;
	let api: AuthDanceApi;
	let channelEmail: MemoryAuthDanceChannel;
	let channelEmail2: MemoryAuthDanceChannel;
	let channelSms: MemoryAuthDanceChannel;
	let email: EmailAuthDanceComponent;
	let otp: OtpAuthDanceComponent;
	let email2: EmailAuthDanceComponent;
	let otp2: OtpAuthDanceComponent;
	let password: PasswordAuthDanceComponent;

	// Seeds an identity outside a flow. The password record is salted with the id, so the id comes first.
	async function seedIdentity(
		data: Record<string, unknown>,
		build: (seed: (name: string) => AuthDanceComponentContext) => Promise<AuthDanceIdentityComponent[]>,
	): Promise<AuthDanceIdentity> {
		const identity: AuthDanceIdentity = { id: ksuid("id_"), data, components: [] };
		identity.components = await build((name) => ({ storage, stateId: "state_seed", name, flow: "sign-up", identity }));
		await storage.setIdentity(identity);
		return identity;
	}

	// The identity the suites below sign in as.
	async function johnDoe(): Promise<void> {
		await seedIdentity({ name: "John Doe" }, async (seed) => [
			...(await email.getIdentityComponent("email", "john.doe@example.com", true)),
			...(await password.getIdentityComponent("password", "foo", true, seed("password"))),
		]);
	}

	// The two steps of sequence("email", "password").
	async function signInAsJohnDoe(api: AuthDanceApi, start?: AuthDanceResponseState): Promise<AuthDanceResponseTokens> {
		const result1 = start ?? (await api.signIn());
		const result2 = await api.submitPrompt({
			name: "email",
			value: "john.doe@example.com",
			state: result1.state,
		});
		ok("state" in result2);
		const result3 = await api.submitPrompt({
			name: "password",
			value: "foo",
			state: result2.state,
		});
		ok("tokens" in result3);
		return result3;
	}

	beforeEach(() => {
		channelEmail = new MemoryAuthDanceChannel("email");
		channelEmail2 = new MemoryAuthDanceChannel("email2");
		channelSms = new MemoryAuthDanceChannel("phone");
		email = new EmailAuthDanceComponent({ channel: "email", challenge: "otp" });
		otp = new OtpAuthDanceComponent({ channel: "email" });
		email2 = new EmailAuthDanceComponent({ channel: "email2", challenge: "otp2" });
		otp2 = new OtpAuthDanceComponent({ channel: "email2" });
		password = new PasswordAuthDanceComponent(TEST_PASSWORD_PEPPER, TEST_PASSWORD_HASHER);
		storage = new AuthDanceStorage({
			identity: new MemoryIdentityProvider(),
			kv: new MemoryKvProvider(),
			rate_limiter: new MemoryRateLimiterProvider(),
		});
		apiOptions = {
			channels: {
				email: channelEmail,
				email2: channelEmail2,
				sms: channelSms,
			},
			choreography: sequence("email", "password"),
			components: { email, password, email2, otp, otp2 },
			secret: "zdJXI1jwuXW8A19fns0E_B4HSYm7AUHLGlU9WLo8mxs", // openssl rand -base64 32 | tr '+/' '-_' | tr -d '='
			keys: TEST_SIGNING_KEYS,
			tokens: { issuer: TEST_ISSUER },
			storage,
		};
		api = new AuthDanceApi(apiOptions);
	});

	it("should sign-in", async () => {
		const identity = await seedIdentity({ name: "John Doe" }, async (seed) => [
			...(await email.getIdentityComponent("email", "john.doe@example.com", true)),
			...(await password.getIdentityComponent("password", "foo", true, seed("password"))),
		]);
		const result1 = await api.signIn();
		ok(result1.prompt.kind === "input");
		ok(result1.prompt.type === "email");
		const result2 = await api.submitPrompt({
			name: "email",
			value: "john.doe@example.com",
			state: result1.state,
		});
		ok("state" in result2);
		ok(result2.prompt.kind === "input");
		ok(result2.prompt.type === "password");
		const result3 = await api.submitPrompt({
			name: "password",
			value: "foo",
			state: result2.state,
		});
		ok("tokens" in result3);
		deepEqual(result3.identity.id, identity.id);
	});
	it("should sign-in through either component of the same kind", async () => {
		const api = new AuthDanceApi({
			...apiOptions,
			choreography: sequence(choice("email", "email2"), "password"),
		});
		const identity = await seedIdentity({ name: "John Doe" }, async (seed) => [
			...(await email.getIdentityComponent("email", "john.doe@example.com", true)),
			...(await email2.getIdentityComponent("email2", "john.doe2@example.com", true)),
			...(await password.getIdentityComponent("password", "foo", true, seed("password"))),
		]);
		const result1 = await api.signIn();
		ok(result1.prompt.kind === "choice");
		const result2 = await api.submitPrompt({
			name: "email2",
			value: "john.doe2@example.com",
			state: result1.state,
		});
		ok("state" in result2);
		const result3 = await api.submitPrompt({
			name: "password",
			value: "foo",
			state: result2.state,
		});
		ok("tokens" in result3);
		deepEqual(result3.identity.id, identity.id);
		// Each name answers for its own records alone.
		const other1 = await api.signIn();
		await rejects(
			() =>
				api.submitPrompt({
					name: "email2",
					value: "john.doe@example.com",
					state: other1.state,
				}),
			(error) => error instanceof AuthDanceError && error.code === "INVALID_PROMPT_VALUE",
		);
	});
	it("should not sign-in with a wrong challenge", async () => {
		await seedIdentity({ name: "John Doe" }, async (seed) => [
			...(await email.getIdentityComponent("email", "john.doe@example.com", true)),
			...(await password.getIdentityComponent("password", "foo", true, seed("password"))),
		]);
		const result1 = await api.signIn();
		const result2 = await api.submitPrompt({
			name: "email",
			value: "john.doe@example.com",
			state: result1.state,
		});
		ok("state" in result2);
		await rejects(
			() =>
				api.submitPrompt({
					name: "password",
					value: "bar",
					state: result2.state,
				}),
			(error) => error instanceof AuthDanceError && error.code === "INVALID_PROMPT_VALUE",
		);
	});
	it("should rewrite a password record of an earlier version on sign-in", async () => {
		// The record that versions before rc.5 wrote: the salt is the first 16 bytes of SHA-256 over the hasher input.
		async function legacyRecord(value: string): Promise<string> {
			const encoded = new TextEncoder().encode(value);
			const salt = new Uint8Array(await crypto.subtle.digest("SHA-256", encoded), 0, 16);
			const key = await crypto.subtle.importKey("raw", encoded, { name: "PBKDF2" }, false, ["deriveBits"]);
			const digest = await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations: 1, hash: "SHA-256" }, key, 256);
			return `1:${hex.encode(salt)}:${hex.encode(new Uint8Array(digest))}`;
		}
		const identity = await seedIdentity({ name: "John Doe" }, async () => [
			...(await email.getIdentityComponent("email", "john.doe@example.com", true)),
		]);
		const legacy = await legacyRecord(`${TEST_PASSWORD_PEPPER}:${identity.id}:foo`);
		identity.components.push({ kind: "challenge", component: "password", confirmed: true, data: { hash: legacy } });
		await storage.setIdentity(identity);
		const storedHash = async () =>
			(await storage.getIdentity(identity.id))?.components.find((c) => c.kind === "challenge" && c.component === "password")?.data?.hash;

		// A wrong password changes nothing.
		const wrong1 = await api.signIn();
		const wrong2 = await api.submitPrompt({ name: "email", value: "john.doe@example.com", state: wrong1.state });
		ok("state" in wrong2);
		await rejects(() => api.submitPrompt({ name: "password", value: "bar", state: wrong2.state }));
		deepEqual(await storedHash(), legacy);

		await signInAsJohnDoe(api);
		const rewritten = await storedHash();
		ok(typeof rewritten === "string" && rewritten.startsWith("pbkdf2-sha256:"));
		// The rewritten record still signs in.
		await signInAsJohnDoe(api);
		deepEqual(await storedHash(), rewritten);
	});
	it("should not sign-in with an unknown identification", async () => {
		const result1 = await api.signIn();
		await rejects(
			() =>
				api.submitPrompt({
					name: "email",
					value: "jane.doe@example.com",
					state: result1.state,
				}),
			// The same code as a wrong password. A different code would let a caller enumerate accounts.
			(error) => error instanceof AuthDanceError && error.code === "INVALID_PROMPT_VALUE",
		);
	});
	it("should sign-up", async () => {
		const result1 = await api.signUp();
		ok(result1.prompt.kind === "input");
		ok(result1.prompt.type === "email");
		const result2 = await api.submitPrompt({
			name: "email",
			value: "john.doe@example.com",
			state: result1.state,
		});
		ok("state" in result2);
		ok(result2.prompt.kind === "input");
		ok(result2.prompt.type === "otp");
		ok(result2.prompt.sendable);
		const sent = await api.sendPrompt({
			name: "email",
			locale: "en",
			state: result2.state,
		});
		ok(sent.success);
		ok(channelEmail.messages.length === 1);
		const code = channelEmail.messages[0].content["text/x-code"];
		ok(code);
		const result3 = await api.submitPrompt({
			name: "email",
			value: code,
			state: result2.state,
		});
		ok("state" in result3);
		const result4 = await api.submitPrompt({
			name: "password",
			value: "bar",
			state: result3.state,
		});
		ok("tokens" in result4);
	});
	it("should not validate a wrong otp", async () => {
		const result1 = await api.signUp();
		const result2 = await api.submitPrompt({
			name: "email",
			value: "john.doe@example.com",
			state: result1.state,
		});
		ok("state" in result2);
		await api.sendPrompt({
			name: "email",
			locale: "en",
			state: result2.state,
		});
		const code = channelEmail.messages[0].content["text/x-code"];
		ok(code);
		await rejects(
			() =>
				api.submitPrompt({
					name: "email",
					value: `${Number(code) + 1}`.padStart(code.length, "0"),
					state: result2.state,
				}),
			(error) => error instanceof AuthDanceError && error.code === "INVALID_VALIDATION_VALUE",
		);
	});
	it("should not confirm an address with a code sent to the address of a replayed sign-up", async () => {
		const result1 = await api.signUp();
		const own = await api.submitPrompt({ name: "email", value: "jane.doe@example.com", state: result1.state });
		ok("state" in own);
		await api.sendPrompt({ name: "email", locale: "en", state: own.state });
		const code = channelEmail.messages[0].content["text/x-code"];
		ok(code);
		// The replay keeps the stateId, so the code sits under the same key. It went to another recipient.
		const replayed = await api.submitPrompt({ name: "email", value: "john.doe@example.com", state: result1.state });
		ok("state" in replayed);
		await rejects(
			() => api.submitPrompt({ name: "email", value: code, state: replayed.state }),
			(error) => error instanceof AuthDanceError && error.code === "INVALID_VALIDATION_VALUE",
		);
		// The code still proves the address it went to.
		ok("state" in (await api.submitPrompt({ name: "email", value: code, state: own.state })));
	});
	it("should not sign-in with a code sent to the identity of a replayed sign-in", async () => {
		const api = new AuthDanceApi({ ...apiOptions, choreography: sequence("email", "otp") });
		await johnDoe();
		await seedIdentity({}, async () => email.getIdentityComponent("email", "jane.doe@example.com", true));
		const result1 = await api.signIn();
		const own = await api.submitPrompt({ name: "email", value: "jane.doe@example.com", state: result1.state });
		ok("state" in own);
		await api.sendPrompt({ name: "otp", locale: "en", state: own.state });
		const code = channelEmail.messages[0].content["text/x-code"];
		ok(code);
		const replayed = await api.submitPrompt({ name: "email", value: "john.doe@example.com", state: result1.state });
		ok("state" in replayed);
		await rejects(
			() => api.submitPrompt({ name: "otp", value: code, state: replayed.state }),
			(error) => error instanceof AuthDanceError && error.code === "INVALID_PROMPT_VALUE",
		);
	});
	it("should subscribe", async () => {
		await seedIdentity({ name: "John Doe" }, async (seed) => [
			...(await email.getIdentityComponent("email", "john.doe@example.com", true)),
			...(await password.getIdentityComponent("password", "foo", true, seed("password"))),
		]);
		const result1 = await api.signIn();
		const result2 = await api.submitPrompt({
			name: "email",
			value: "john.doe@example.com",
			state: result1.state,
		});
		ok("state" in result2);
		const result3 = await api.submitPrompt({
			name: "password",
			value: "foo",
			state: result2.state,
		});
		ok("tokens" in result3);
		const result4 = await api.subscribe({
			name: "sms",
			access_token: result3.tokens.access_token,
		});
		const result5 = await api.submitPrompt({
			name: "sms",
			value: "5551234567",
			state: result4.state,
		});
		ok("state" in result5);
		ok(result5.prompt.kind === "input");
		ok(result5.prompt.type === "otp");
		ok(result5.prompt.sendable);
		const sent = await api.sendPrompt({
			name: "sms",
			locale: "en",
			state: result5.state,
		});
		ok(sent.success);
		ok(channelSms.messages.length === 1);
		const code = channelSms.messages[0].content["text/x-code"];
		ok(code);
		const result6 = await api.submitPrompt({
			name: "sms",
			value: code,
			state: result5.state,
		});
		ok("success" in result6);
		ok(result6.success);
		const identity = await storage.getIdentity(result3.identity.id);
		ok(identity?.components.some((c) => c.kind === "channel" && c.component === "sms" && c.confirmed));
	});
	it("should not subscribe a channel already subscribed to", async () => {
		await seedIdentity({ name: "John Doe" }, async (seed) => [
			...(await email.getIdentityComponent("email", "john.doe@example.com", true)),
			...(await password.getIdentityComponent("password", "foo", true, seed("password"))),
		]);
		const result1 = await api.signIn();
		const result2 = await api.submitPrompt({
			name: "email",
			value: "john.doe@example.com",
			state: result1.state,
		});
		ok("state" in result2);
		const result3 = await api.submitPrompt({
			name: "password",
			value: "foo",
			state: result2.state,
		});
		ok("tokens" in result3);
		// The email component emits its own "email" channel.
		await rejects(
			() =>
				api.subscribe({
					name: "email",
					access_token: result3.tokens.access_token,
				}),
			(error) => error instanceof AuthDanceError && error.code === "CHANNEL_ALREADY_SUBSCRIBED",
		);
	});
	it("should unsubscribe", async () => {
		await seedIdentity({ name: "John Doe" }, async (seed) => [
			...(await email.getIdentityComponent("email", "john.doe@example.com", true)),
			...(await password.getIdentityComponent("password", "foo", true, seed("password"))),
			await channelSms.getIdentityChannel("sms", "5551234567", true),
		]);
		const result1 = await api.signIn();
		const result2 = await api.submitPrompt({
			name: "email",
			value: "john.doe@example.com",
			state: result1.state,
		});
		ok("state" in result2);
		const result3 = await api.submitPrompt({
			name: "password",
			value: "foo",
			state: result2.state,
		});
		ok("tokens" in result3);
		const result4 = await api.unsubscribe({
			name: "sms",
			access_token: result3.tokens.access_token,
		});
		ok("state" in result4);
		ok(result4.prompt.kind === "input");
		ok(result4.prompt.type === "confirmation");
		const result5 = await api.submitPrompt({
			name: "sms",
			value: true,
			state: result4.state,
		});
		ok("success" in result5);
		ok(result5.success);
		const identity = await storage.getIdentity(result3.identity.id);
		ok(identity);
		ok(!identity.components.find((c) => c.kind === "channel" && c.component === "sms"));
	});
	it("should not unsubscribe a channel whose collateral the choreography cannot do without", async () => {
		await seedIdentity({ name: "John Doe" }, async (seed) => [
			...(await email.getIdentityComponent("email", "john.doe@example.com", true)),
			...(await password.getIdentityComponent("password", "foo", true, seed("password"))),
		]);
		const result1 = await api.signIn();
		const result2 = await api.submitPrompt({
			name: "email",
			value: "john.doe@example.com",
			state: result1.state,
		});
		ok("state" in result2);
		const result3 = await api.submitPrompt({
			name: "password",
			value: "foo",
			state: result2.state,
		});
		ok("tokens" in result3);
		// The "email" channel carries linkedTo: ["email"], so dropping it drops the only path.
		await rejects(
			() =>
				api.unsubscribe({
					name: "email",
					access_token: result3.tokens.access_token,
				}),
			(error) => error instanceof AuthDanceError && error.code === "WOULD_LOCK_OUT",
		);
	});
	it("should unsubscribe a channel together with the components linked to it", async () => {
		const api = new AuthDanceApi({
			...apiOptions,
			choreography: choice(sequence("email", "password"), sequence("email2", "otp2")),
		});
		await seedIdentity({ name: "John Doe" }, async (seed) => [
			...(await email.getIdentityComponent("email", "john.doe@example.com", true)),
			...(await password.getIdentityComponent("password", "foo", true, seed("password"))),
			...(await email2.getIdentityComponent("email2", "john.doe2@example.com", true)),
		]);
		const result1 = await signInAsJohnDoe(api);
		const result2 = await api.unsubscribe({
			name: "email2",
			access_token: result1.tokens.access_token,
		});
		const result3 = await api.submitPrompt({
			name: "email2",
			value: true,
			state: result2.state,
		});
		ok("success" in result3);
		ok(result3.success);
		const identity = await storage.getIdentity(result1.identity.id);
		ok(identity);
		// The three records the component contributed leave as one set.
		ok(!identity.components.find((c) => c.component === "email2"));
		ok(!identity.components.find((c) => c.component === "otp2"));
		ok(identity.components.find((c) => c.kind === "identification" && c.component === "email"));
		ok(identity.components.find((c) => c.kind === "challenge" && c.component === "password"));
	});
	it("should enroll", async () => {
		await seedIdentity({ name: "John Doe" }, async (seed) => [
			...(await email.getIdentityComponent("email", "john.doe@example.com", true)),
			...(await password.getIdentityComponent("password", "foo", true, seed("password"))),
			await channelSms.getIdentityChannel("sms", "5551234567", true),
		]);
		const result1 = await api.signIn();
		const result2 = await api.submitPrompt({
			name: "email",
			value: "john.doe@example.com",
			state: result1.state,
		});
		ok("state" in result2);
		const result3 = await api.submitPrompt({
			name: "password",
			value: "foo",
			state: result2.state,
		});
		ok("tokens" in result3);
		const result4 = await api.enroll({
			name: "email2",
			access_token: result3.tokens.access_token,
		});
		ok(result4.prompt.kind === "input");
		ok(result4.prompt.type === "email");
		const result5 = await api.submitPrompt({
			name: "email2",
			value: "john.doe2@example.com",
			state: result4.state,
		});
		ok("state" in result5);
		ok(result5.prompt.kind === "input");
		ok(result5.prompt.type === "otp");
		ok(result5.prompt.sendable);
		const sent = await api.sendPrompt({
			name: "email2",
			locale: "en",
			state: result5.state,
		});
		ok(sent.success);
		ok(channelEmail2.messages.length === 1);
		const code = channelEmail2.messages[0].content["text/x-code"];
		ok(code);
		const result6 = await api.submitPrompt({
			name: "email2",
			value: code,
			state: result5.state,
		});
		ok("success" in result6);
		ok(result6.success);
		const identity = await storage.getIdentity(result3.identity.id);
		ok(identity);
		ok(!identity.components.find((c) => c.kind === "challenge" && c.component === "email2"));
	});
	it("should not enroll a component already enrolled", async () => {
		await seedIdentity({ name: "John Doe" }, async (seed) => [
			...(await email.getIdentityComponent("email", "john.doe@example.com", true)),
			...(await password.getIdentityComponent("password", "foo", true, seed("password"))),
		]);
		const result1 = await api.signIn();
		const result2 = await api.submitPrompt({
			name: "email",
			value: "john.doe@example.com",
			state: result1.state,
		});
		ok("state" in result2);
		const result3 = await api.submitPrompt({
			name: "password",
			value: "foo",
			state: result2.state,
		});
		ok("tokens" in result3);
		await rejects(
			() =>
				api.enroll({
					name: "password",
					access_token: result3.tokens.access_token,
				}),
			(error) => error instanceof AuthDanceError && error.code === "COMPONENT_ALREADY_ENROLLED",
		);
	});
	it("should unenroll", async () => {
		await seedIdentity({ name: "John Doe" }, async (seed) => [
			...(await email.getIdentityComponent("email", "john.doe@example.com", true)),
			...(await password.getIdentityComponent("password", "foo", true, seed("password"))),
			...(await email2.getIdentityComponent("email2", "john.doe2@example.com", true)),
		]);
		const result1 = await api.signIn();
		const result2 = await api.submitPrompt({
			name: "email",
			value: "john.doe@example.com",
			state: result1.state,
		});
		ok("state" in result2);
		const result3 = await api.submitPrompt({
			name: "password",
			value: "foo",
			state: result2.state,
		});
		ok("tokens" in result3);
		const result4 = await api.unenroll({
			name: "email2",
			access_token: result3.tokens.access_token,
		});
		ok("state" in result4);
		ok(result4.prompt.kind === "input");
		ok(result4.prompt.type === "confirmation");
		const result5 = await api.submitPrompt({
			name: "email2",
			value: true,
			state: result4.state,
		});
		ok("success" in result5);
		ok(result5.success);
		const identity = await storage.getIdentity(result3.identity.id);
		ok(identity);
		ok(!identity.components.find((c) => c.kind !== "channel" && c.component === "email2"));
	});
	it("should not unenroll a component the choreography cannot do without", async () => {
		await seedIdentity({ name: "John Doe" }, async (seed) => [
			...(await email.getIdentityComponent("email", "john.doe@example.com", true)),
			...(await password.getIdentityComponent("password", "foo", true, seed("password"))),
			...(await email2.getIdentityComponent("email2", "john.doe2@example.com", true)),
		]);
		const result1 = await api.signIn();
		const result2 = await api.submitPrompt({
			name: "email",
			value: "john.doe@example.com",
			state: result1.state,
		});
		ok("state" in result2);
		const result3 = await api.submitPrompt({
			name: "password",
			value: "foo",
			state: result2.state,
		});
		ok("tokens" in result3);
		// sequence("email", "password") has no path to an end without "password".
		await rejects(
			() =>
				api.unenroll({
					name: "password",
					access_token: result3.tokens.access_token,
				}),
			(error) => error instanceof AuthDanceError && error.code === "WOULD_LOCK_OUT",
		);
		const identity = await storage.getIdentity(result3.identity.id);
		ok(identity?.components.find((c) => c.kind === "challenge" && c.component === "password"));
	});
	it("should unenroll a component a choice makes optional", async () => {
		// "email2" and its code are an alternative to the email + password path, so "password" becomes droppable.
		const api = new AuthDanceApi({
			...apiOptions,
			choreography: choice(sequence("email", "password"), sequence("email2", "otp2")),
		});
		await seedIdentity({ name: "John Doe" }, async (seed) => [
			...(await email.getIdentityComponent("email", "john.doe@example.com", true)),
			...(await password.getIdentityComponent("password", "foo", true, seed("password"))),
			...(await email2.getIdentityComponent("email2", "john.doe2@example.com", true)),
		]);
		const result1 = await api.signIn();
		const result2 = await api.submitPrompt({
			name: "email",
			value: "john.doe@example.com",
			state: result1.state,
		});
		ok("state" in result2);
		const result3 = await api.submitPrompt({
			name: "password",
			value: "foo",
			state: result2.state,
		});
		ok("tokens" in result3);
		const result4 = await api.unenroll({
			name: "password",
			access_token: result3.tokens.access_token,
		});
		ok(result4.prompt.kind === "input");
		ok(result4.prompt.type === "confirmation");
		const result5 = await api.submitPrompt({
			name: "password",
			value: true,
			state: result4.state,
		});
		ok("success" in result5);
		ok(result5.success);
		const identity = await storage.getIdentity(result3.identity.id);
		ok(identity);
		ok(!identity.components.find((c) => c.kind !== "channel" && c.component === "password"));
	});
	it("should unenroll the channel the component links to", async () => {
		// "email2" and its code are an alternative to the email + password path, so "email" becomes droppable.
		const api = new AuthDanceApi({
			...apiOptions,
			choreography: choice(sequence("email", "password"), sequence("email2", "otp2")),
		});
		await seedIdentity({ name: "John Doe" }, async (seed) => [
			...(await email.getIdentityComponent("email", "john.doe@example.com", true)),
			...(await password.getIdentityComponent("password", "foo", true, seed("password"))),
			...(await email2.getIdentityComponent("email2", "john.doe2@example.com", true)),
		]);
		const result1 = await signInAsJohnDoe(api);
		const result2 = await api.unenroll({
			name: "email",
			access_token: result1.tokens.access_token,
		});
		const result3 = await api.submitPrompt({
			name: "email",
			value: true,
			state: result2.state,
		});
		ok("success" in result3);
		ok(result3.success);
		const identity = await storage.getIdentity(result1.identity.id);
		ok(identity);
		// The "email" channel carries linkedTo: ["email"] and nothing else, so it leaves with the component.
		ok(!identity.components.find((c) => c.component === "email"));
		ok(identity.components.find((c) => c.kind === "challenge" && c.component === "password"));
		ok(identity.components.find((c) => c.kind === "identification" && c.component === "email2"));
		ok(identity.components.find((c) => c.kind === "channel" && c.component === "email2"));
	});
	it("should not unenroll a component whose collateral the choreography cannot do without", async () => {
		const api = new AuthDanceApi({
			...apiOptions,
			choreography: choice(sequence("email", "password"), sequence("email2", "otp2")),
		});
		await seedIdentity({ name: "John Doe" }, async (seed) => [
			...(await email.getIdentityComponent("email", "john.doe@example.com", true)),
			...(await password.getIdentityComponent("password", "foo", true, seed("password"))),
			// The "email2" channel serves the password as well as the identification that contributed it.
			...(await email2.getIdentityComponent("email2", "john.doe2@example.com", true)).map((c) =>
				c.kind === "channel" ? { ...c, linkedTo: [...(c.linkedTo ?? []), "password"] } : c,
			),
		]);
		const result1 = await signInAsJohnDoe(api);
		// Dropping "email2" drops its channel, and the password goes with that channel. No path survives.
		await rejects(
			() =>
				api.unenroll({
					name: "email2",
					access_token: result1.tokens.access_token,
				}),
			(error) => error instanceof AuthDanceError && error.code === "WOULD_LOCK_OUT",
		);
		const identity = await storage.getIdentity(result1.identity.id);
		ok(identity?.components.find((c) => c.kind === "challenge" && c.component === "password"));
		ok(identity?.components.find((c) => c.kind === "identification" && c.component === "email2"));
	});
	it("should delete the identity", async () => {
		await seedIdentity({ name: "John Doe" }, async (seed) => [
			...(await email.getIdentityComponent("email", "john.doe@example.com", true)),
			...(await password.getIdentityComponent("password", "foo", true, seed("password"))),
		]);
		const result1 = await api.signIn();
		const result2 = await api.submitPrompt({
			name: "email",
			value: "john.doe@example.com",
			state: result1.state,
		});
		ok("state" in result2);
		const result3 = await api.submitPrompt({
			name: "password",
			value: "foo",
			state: result2.state,
		});
		ok("tokens" in result3);
		// A second session, to show the deletion takes every session with it.
		const other1 = await api.signIn();
		const other2 = await api.submitPrompt({
			name: "email",
			value: "john.doe@example.com",
			state: other1.state,
		});
		ok("state" in other2);
		const other3 = await api.submitPrompt({
			name: "password",
			value: "foo",
			state: other2.state,
		});
		ok("tokens" in other3);
		const result4 = await api.delete({
			access_token: result3.tokens.access_token,
		});
		ok("state" in result4);
		ok(result4.prompt.kind === "input");
		ok(result4.prompt.type === "confirmation");
		const result5 = await api.submitPrompt({
			name: "identity",
			value: true,
			state: result4.state,
		});
		ok("success" in result5);
		ok(result5.success);
		deepEqual(await storage.getIdentity(result3.identity.id), undefined);
		// No token outlives the identity. Both sessions are gone, so neither access token resolves.
		deepEqual(await storage.listSession(result3.identity.id), []);
		await rejects(() => api.signOut(other3.tokens.access_token), SessionNotFoundError);
	});
	it("should not delete the identity without an explicit confirmation", async () => {
		const identity = await seedIdentity({ name: "John Doe" }, async (seed) => [
			...(await email.getIdentityComponent("email", "john.doe@example.com", true)),
			...(await password.getIdentityComponent("password", "foo", true, seed("password"))),
		]);
		const result1 = await api.signIn();
		const result2 = await api.submitPrompt({
			name: "email",
			value: "john.doe@example.com",
			state: result1.state,
		});
		ok("state" in result2);
		const result3 = await api.submitPrompt({
			name: "password",
			value: "foo",
			state: result2.state,
		});
		ok("tokens" in result3);
		const result4 = await api.delete({
			access_token: result3.tokens.access_token,
		});
		// The gate is a confirmation, not a truthiness check.
		await rejects(
			() =>
				api.submitPrompt({
					name: "identity",
					value: "yes",
					state: result4.state,
				}),
			(error) => error instanceof AuthDanceError && error.code === "CONFIRMATION_REQUIRED",
		);
		ok(await storage.getIdentity(identity.id));
	});
	it("should require a fresh sign-in to delete the identity", async () => {
		const identity = await seedIdentity({ name: "John Doe" }, async (seed) => [
			...(await email.getIdentityComponent("email", "john.doe@example.com", true)),
			...(await password.getIdentityComponent("password", "foo", true, seed("password"))),
		]);
		const strictApi = new AuthDanceApi({
			...apiOptions,
			durations: { elevated: 0 },
		});
		const result1 = await strictApi.signIn();
		const result2 = await strictApi.submitPrompt({
			name: "email",
			value: "john.doe@example.com",
			state: result1.state,
		});
		ok("state" in result2);
		const result3 = await strictApi.submitPrompt({
			name: "password",
			value: "foo",
			state: result2.state,
		});
		ok("tokens" in result3);
		await rejects(
			() => strictApi.delete({ access_token: result3.tokens.access_token }),
			(error) => error instanceof AuthDanceError && error.code === "FRESH_SIGN_IN_REQUIRED",
		);
		ok(await storage.getIdentity(identity.id));
	});
	it("should rotate password", async () => {
		await seedIdentity({ name: "John Doe" }, async (seed) => [
			...(await email.getIdentityComponent("email", "john.doe@example.com", true)),
			...(await password.getIdentityComponent("password", "foo", true, seed("password"))),
		]);
		const result1 = await api.signIn();
		const result2 = await api.submitPrompt({
			name: "email",
			value: "john.doe@example.com",
			state: result1.state,
		});
		ok("state" in result2);
		const result3 = await api.submitPrompt({
			name: "password",
			value: "foo",
			state: result2.state,
		});
		ok("tokens" in result3);
		const result4 = await api.rotate({
			name: "password",
			access_token: result3.tokens.access_token,
		});
		ok("state" in result4);
		ok(result4.prompt.kind === "input");
		ok(result4.prompt.type === "password");
		const result5 = await api.submitPrompt({
			name: "password",
			value: "bar",
			state: result4.state,
		});
		ok("success" in result5);
		ok(result5.success);
		const identity = await storage.getIdentity(result3.identity.id);
		ok(identity);
		ok(identity.components.find((c) => c.kind === "challenge" && c.component === "password"));
	});
	it("should rotate email", async () => {
		await seedIdentity({ name: "John Doe" }, async (seed) => [
			...(await email.getIdentityComponent("email", "john.doe@example.com", true)),
			...(await password.getIdentityComponent("password", "foo", true, seed("password"))),
		]);
		const result1 = await api.signIn();
		const result2 = await api.submitPrompt({
			name: "email",
			value: "john.doe@example.com",
			state: result1.state,
		});
		ok("state" in result2);
		const result3 = await api.submitPrompt({
			name: "password",
			value: "foo",
			state: result2.state,
		});
		ok("tokens" in result3);
		const result4 = await api.rotate({
			name: "email",
			access_token: result3.tokens.access_token,
		});
		ok("state" in result4);
		ok(result4.prompt.kind === "input");
		ok(result4.prompt.type === "otp");
		ok(result4.prompt.sendable);
		const sent1 = await api.sendPrompt({
			name: "email",
			locale: "en",
			state: result4.state,
		});
		ok(sent1.success);
		const code1 = channelEmail.messages[0].content["text/x-code"];
		ok(code1);
		const result5 = await api.submitPrompt({
			name: "email",
			value: code1,
			state: result4.state,
		});
		ok("state" in result5);
		const result6 = await api.submitPrompt({
			name: "email",
			value: "john.doe2@example.com",
			state: result5.state,
		});
		ok("state" in result6);
		ok(result6.prompt.kind === "input");
		ok(result6.prompt.type === "otp");
		ok(result6.prompt.sendable);
		const sent2 = await api.sendPrompt({
			name: "email",
			locale: "en",
			state: result6.state,
		});
		ok(sent2.success);
		const code2 = channelEmail.messages[1].content["text/x-code"];
		ok(code2);
		const result7 = await api.submitPrompt({
			name: "email",
			value: code2,
			state: result6.state,
		});
		ok("success" in result7);
		ok(result7.success);
		const identity = await storage.getIdentity(result3.identity.id);
		ok(identity);
		ok(
			identity.components.find(
				(c) => c.kind === "identification" && c.component === "email" && c.identification === "john.doe2@example.com",
			),
		);
	});
	it("should read the phase of a flow off the state, not off the method", async () => {
		// A rotation of "email" takes three answers. The state names the phase, not the owner.
		await johnDoe();
		const signedIn = await signInAsJohnDoe(api);
		const rotating = await api.rotate({ name: "email", access_token: signedIn.tokens.access_token });
		await api.sendPrompt({ name: "email", locale: "en", state: rotating.state });
		const proven = await api.submitPrompt({
			name: "email",
			value: channelEmail.messages[0].content["text/x-code"],
			state: rotating.state,
		});
		ok("state" in proven);
		const collected = await api.submitPrompt({
			name: "email",
			value: "john.doe2@example.com",
			state: proven.state,
		});
		ok("state" in collected);
		await api.sendPrompt({ name: "email", locale: "en", state: collected.state });
		const done = await api.submitPrompt({
			name: "email",
			value: channelEmail.messages[1].content["text/x-code"],
			state: collected.state,
		});
		ok("success" in done);
		ok(done.success);
		const identity = await storage.getIdentity(signedIn.identity.id);
		ok(
			identity?.components.find(
				(c) => c.kind === "identification" && c.component === "email" && c.identification === "john.doe2@example.com",
			),
		);
	});
	it("should read a value as the proof while a validation is outstanding", async () => {
		// The step stays on an unproven email, so the next value is read as the code it asked for.
		const started = await api.signUp();
		const collected = await api.submitPrompt({
			name: "email",
			value: "john.doe@example.com",
			state: started.state,
		});
		ok("state" in collected);
		await rejects(
			() => api.submitPrompt({ name: "email", value: "000000", state: collected.state }),
			(error) => error instanceof AuthDanceError && error.code === "INVALID_VALIDATION_VALUE",
		);
		await rejects(
			() => api.submitPrompt({ name: "password", value: "bar", state: collected.state }),
			(error) => error instanceof AuthDanceError && error.code === "INVALID_VALIDATION_VALUE",
		);
	});
	it("should keep reading a sign-in as a prompt, because it has no validation phase", async () => {
		// A sign-in collects and verifies in one step, so a rejected value is a rejected prompt.
		await johnDoe();
		const result1 = await api.signIn();
		const result2 = await api.submitPrompt({
			name: "email",
			value: "john.doe@example.com",
			state: result1.state,
		});
		ok("state" in result2);
		await rejects(
			() => api.submitPrompt({ name: "password", value: "nope", state: result2.state }),
			(error) => error instanceof AuthDanceError && error.code === "INVALID_PROMPT_VALUE",
		);
	});
	it("should refuse to send what a flow holds nothing for", async () => {
		await johnDoe();
		const signedIn = await signInAsJohnDoe(api);
		// A subscribe delivers its code to the recipient it collects.
		const subscribing = await api.subscribe({ name: "sms", access_token: signedIn.tokens.access_token });
		// A send is only valid if the component is collected.
		await rejects(
			() => api.sendPrompt({ name: "sms", locale: "en", state: subscribing.state }),
			(error) => error instanceof AuthDanceError && error.code === "COMPONENT_NOT_COLLECTED",
		);
		// A confirmation is typed, never delivered.
		const deleting = await api.delete({ access_token: signedIn.tokens.access_token });
		await rejects(
			() => api.sendPrompt({ name: "identity", locale: "en", state: deleting.state }),
			(error) => error instanceof AuthDanceError && error.code === "INVALID_STATE_FOR_FLOW",
		);
		// A recovery discloses no identity before the choice is answered.
		const recovering = await api.recover({ name: "password" });
		await rejects(
			() => api.sendPrompt({ name: "email", locale: "en", state: recovering.state }),
			(error) => error instanceof AuthDanceError && error.code === "RECOVERY_NOT_IDENTIFIED",
		);
	});
	it("should read a replayed state of a finished enrollment as its outstanding proof", async () => {
		await johnDoe();
		const signedIn = await signInAsJohnDoe(api);
		const enrolling = await api.enroll({ name: "email2", access_token: signedIn.tokens.access_token });
		const collected = await api.submitPrompt({
			name: "email2",
			value: "john.doe2@example.com",
			state: enrolling.state,
		});
		ok("state" in collected);
		await api.sendPrompt({ name: "email2", locale: "en", state: collected.state });
		const done = await api.submitPrompt({
			name: "email2",
			value: channelEmail2.messages[0].content["text/x-code"],
			state: collected.state,
		});
		ok("success" in done);
		// The state still says the value is collected and unproven, so a replay is read as the proof. The code is spent.
		await rejects(
			() => api.submitPrompt({ name: "email2", value: "john.doe3@example.com", state: collected.state }),
			(error) => error instanceof AuthDanceError && error.code === "INVALID_VALIDATION_VALUE",
		);
		const identity = await storage.getIdentity(signedIn.identity.id);
		deepEqual(identity?.components.filter((c) => c.kind === "identification" && c.component === "email2").length, 1);
	});
	it("should recover password", async () => {
		const identity1 = await seedIdentity({ name: "John Doe" }, async (seed) => [
			...(await email.getIdentityComponent("email", "john.doe@example.com", true)),
			...(await password.getIdentityComponent("password", "foo", true, seed("password"))),
		]);
		// "email" is the only component that resolves an identity and proves control of it. The choice collapses to one prompt.
		const result1 = await api.recover({ name: "password" });
		ok(result1.prompt.kind === "input");
		ok(result1.prompt.name === "email");
		ok(result1.prompt.type === "email");
		const result2 = await api.submitPrompt({
			name: "email",
			value: "john.doe@example.com",
			state: result1.state,
		});
		ok("state" in result2);
		ok(result2.prompt.kind === "input");
		ok(result2.prompt.type === "otp");
		ok(result2.prompt.sendable);
		const sent = await api.sendPrompt({
			name: "email",
			locale: "en",
			state: result2.state,
		});
		ok(sent.success);
		ok(channelEmail.messages.length === 1);
		const code = channelEmail.messages[0].content["text/x-code"];
		ok(code);
		const result3 = await api.submitPrompt({
			name: "email",
			value: code,
			state: result2.state,
		});
		ok("state" in result3);
		ok(result3.prompt.kind === "input");
		ok(result3.prompt.type === "password");
		const result4 = await api.submitPrompt({
			name: "password",
			value: "bar",
			state: result3.state,
		});
		ok("success" in result4);
		ok(result4.success);
		const identity2 = await storage.getIdentity(identity1.id);
		const passwordComponent1 = identity1.components.find((c) => c.kind === "challenge" && c.component === "password");
		const passwordComponent2 = identity2?.components.find((c) => c.kind === "challenge" && c.component === "password");
		ok(passwordComponent1?.data?.hash !== passwordComponent2?.data?.hash);
	});
	it("should not recover with a code sent to the identity of a replayed recovery", async () => {
		await johnDoe();
		await seedIdentity({}, async () => email.getIdentityComponent("email", "jane.doe@example.com", true));
		const result1 = await api.recover({ name: "password" });
		const own = await api.submitPrompt({ name: "email", value: "jane.doe@example.com", state: result1.state });
		ok("state" in own);
		await api.sendPrompt({ name: "email", locale: "en", state: own.state });
		const code = channelEmail.messages[0].content["text/x-code"];
		ok(code);
		const replayed = await api.submitPrompt({ name: "email", value: "john.doe@example.com", state: result1.state });
		ok("state" in replayed);
		await rejects(
			() => api.submitPrompt({ name: "email", value: code, state: replayed.state }),
			(error) => error instanceof AuthDanceError && error.code === "INVALID_VALIDATION_VALUE",
		);
	});
	it("should offer every component a recovery can be proven through", async () => {
		// Two components identify and verify on their own, so the owner picks which one to prove.
		const api = new AuthDanceApi({
			...apiOptions,
			choreography: sequence(choice("email", "email2"), "password"),
		});
		const identity1 = await seedIdentity({ name: "John Doe" }, async (seed) => [
			...(await email.getIdentityComponent("email", "john.doe@example.com", true)),
			...(await email2.getIdentityComponent("email2", "john.doe2@example.com", true)),
			...(await password.getIdentityComponent("password", "foo", true, seed("password"))),
		]);
		const result1 = await api.recover({ name: "password" });
		ok(result1.prompt.kind === "choice");
		deepEqual(
			result1.prompt.components.map((p) => (p.kind === "input" ? p.name : null)),
			["email", "email2"],
		);
		const result2 = await api.submitPrompt({
			name: "email2",
			value: "john.doe2@example.com",
			state: result1.state,
		});
		ok("state" in result2);
		ok(result2.prompt.kind === "input");
		ok(result2.prompt.type === "otp");
		// The code goes to the channel of the component that was picked.
		const sent = await api.sendPrompt({ name: "email2", locale: "en", state: result2.state });
		ok(sent.success);
		deepEqual(channelEmail.messages.length, 0);
		deepEqual(channelEmail2.messages.length, 1);
		const code = channelEmail2.messages[0].content["text/x-code"];
		ok(code);
		const result3 = await api.submitPrompt({
			name: "email2",
			value: code,
			state: result2.state,
		});
		ok("state" in result3);
		ok(result3.prompt.kind === "input");
		ok(result3.prompt.type === "password");
		const result4 = await api.submitPrompt({
			name: "password",
			value: "bar",
			state: result3.state,
		});
		ok("success" in result4);
		ok(result4.success);
		const identity2 = await storage.getIdentity(identity1.id);
		const passwordComponent1 = identity1.components.find((c) => c.kind === "challenge" && c.component === "password");
		const passwordComponent2 = identity2?.components.find((c) => c.kind === "challenge" && c.component === "password");
		ok(passwordComponent1?.data?.hash !== passwordComponent2?.data?.hash);
	});
	it("should not identify a recovery through a component it did not offer", async () => {
		await johnDoe();
		const result1 = await api.recover({ name: "password" });
		// "password" identifies nobody, so answering the choice with it does not start the recovery.
		await rejects(
			() =>
				api.submitPrompt({
					name: "password",
					value: "foo",
					state: result1.state,
				}),
			(error) => error instanceof AuthDanceError && error.code === "COMPONENT_NOT_IN_CHOREOGRAPHY",
		);
	});
	it("should not recover a component the caller has nothing left to identify through", async () => {
		// "email" is the only component that identifies and verifies on its own, and it is the one being recovered.
		await rejects(
			() => api.recover({ name: "email" }),
			(error) => error instanceof AuthDanceError && error.code === "COMPONENT_NOT_RECOVERABLE",
		);
	});
	it("should not recover a component the choreography does not know", async () => {
		// No step of sequence("email", "password") asks for "email2", so a recovery has nothing to reset.
		await rejects(
			() => api.recover({ name: "email2" }),
			(error) => error instanceof AuthDanceError && error.code === "COMPONENT_NOT_RECOVERABLE",
		);
	});
	it("should not recover a component that is not declared at all", async () => {
		await rejects(
			() => api.recover({ name: "totp" }),
			(error) => error instanceof AuthDanceError && error.code === "UNKNOWN_COMPONENT",
		);
	});
	it("should keep the original sign-in date when refreshing tokens", async () => {
		await seedIdentity({ name: "John Doe" }, async (seed) => [
			...(await email.getIdentityComponent("email", "john.doe@example.com", true)),
			...(await password.getIdentityComponent("password", "foo", true, seed("password"))),
		]);
		const result1 = await api.signIn();
		const result2 = await api.submitPrompt({
			name: "email",
			value: "john.doe@example.com",
			state: result1.state,
		});
		ok("state" in result2);
		const result3 = await api.submitPrompt({
			name: "password",
			value: "foo",
			state: result2.state,
		});
		ok("tokens" in result3);
		const refreshed = await api.refreshToken(result3.tokens.refresh_token);
		const signedInAt = decodeJwt(result3.tokens.access_token).auth_time;
		deepEqual(typeof signedInAt, "number");
		// A refresh extends how long the session may be used, never how recently the owner proved who they are.
		deepEqual(decodeJwt(refreshed.tokens.access_token).auth_time, signedInAt);
		deepEqual(decodeJwt(refreshed.tokens.refresh_token).auth_time, signedInAt);
	});
	it("should not exchange an access token for new tokens", async () => {
		await johnDoe();
		const { tokens } = await signInAsJohnDoe(api);
		await rejects(
			() => api.refreshToken(tokens.access_token),
			(error) => error instanceof AuthDanceError && error.code === "INVALID_REFRESH_TOKEN",
		);
	});
	it("should not accept a refresh token in place of an access token", async () => {
		await johnDoe();
		const { tokens, session } = await signInAsJohnDoe(api);
		await rejects(
			() => api.delete({ access_token: tokens.refresh_token }),
			(error) => error instanceof AuthDanceError && error.code === "INVALID_ACCESS_TOKEN",
		);
		// A sign-out hides an invalid token, so check that the session survived it.
		await api.signOut(tokens.refresh_token);
		ok(await storage.getSession(session.id));
	});
	it("should require a fresh sign-in for a sensitive action once the elevated window has elapsed", async () => {
		await seedIdentity({ name: "John Doe" }, async (seed) => [
			...(await email.getIdentityComponent("email", "john.doe@example.com", true)),
			...(await password.getIdentityComponent("password", "foo", true, seed("password"))),
		]);
		// elevated: 0 makes any sign-in already too old.
		const strictApi = new AuthDanceApi({
			...apiOptions,
			durations: { elevated: 0 },
		});
		const result1 = await strictApi.signIn();
		const result2 = await strictApi.submitPrompt({
			name: "email",
			value: "john.doe@example.com",
			state: result1.state,
		});
		ok("state" in result2);
		const result3 = await strictApi.submitPrompt({
			name: "password",
			value: "foo",
			state: result2.state,
		});
		ok("tokens" in result3);
		await rejects(
			() =>
				strictApi.enroll({
					name: "email2",
					access_token: result3.tokens.access_token,
				}),
			(error) => error instanceof AuthDanceError && error.code === "FRESH_SIGN_IN_REQUIRED",
		);
		// The session stays usable. Only the sensitive action is gated.
		const signedOut = await strictApi.signOut(result3.tokens.access_token);
		ok(signedOut.success);
	});
	it("should not let a refresh renew the elevated window", async () => {
		await seedIdentity({ name: "John Doe" }, async (seed) => [
			...(await email.getIdentityComponent("email", "john.doe@example.com", true)),
			...(await password.getIdentityComponent("password", "foo", true, seed("password"))),
		]);
		const strictApi = new AuthDanceApi({
			...apiOptions,
			durations: { elevated: 0 },
		});
		const result1 = await strictApi.signIn();
		const result2 = await strictApi.submitPrompt({
			name: "email",
			value: "john.doe@example.com",
			state: result1.state,
		});
		ok("state" in result2);
		const result3 = await strictApi.submitPrompt({
			name: "password",
			value: "foo",
			state: result2.state,
		});
		ok("tokens" in result3);
		const refreshed = await strictApi.refreshToken(result3.tokens.refresh_token);
		await rejects(
			() =>
				strictApi.subscribe({
					name: "sms",
					access_token: refreshed.tokens.access_token,
				}),
			(error) => error instanceof AuthDanceError && error.code === "FRESH_SIGN_IN_REQUIRED",
		);
	});
	it("should give each flow its own state duration", async () => {
		const perFlowApi = new AuthDanceApi({
			...apiOptions,
			durations: { sign_in: 30, recover: 15 * 60 },
		});
		const secondsFromNow = (expireAt: Date) => Math.round((expireAt.getTime() - Date.now()) / 1000);
		deepEqual(secondsFromNow((await perFlowApi.signIn()).expireAt), 30);
		deepEqual(secondsFromNow((await perFlowApi.recover({ name: "password" })).expireAt), 15 * 60);
		// A flow left unconfigured keeps the 5 minute default.
		deepEqual(secondsFromNow((await perFlowApi.signUp()).expireAt), 5 * 60);
	});
	it("should read a state back under the issuer it was minted with", async () => {
		await johnDoe();
		// The issuer travels as the `iss` claim of the state.
		const issuedApi = new AuthDanceApi({ ...apiOptions, tokens: { issuer: "https://auth.example.com" } });
		const result1 = await issuedApi.signIn();
		const result2 = await issuedApi.submitPrompt({
			name: "email",
			value: "john.doe@example.com",
			state: result1.state,
		});
		ok("state" in result2);
		ok(result2.prompt.kind === "input");
		ok(result2.prompt.type === "password");
		// The same state under another issuer does not decrypt.
		const otherApi = new AuthDanceApi({ ...apiOptions, tokens: { issuer: "https://somebody.example.com" } });
		await rejects(
			() =>
				otherApi.submitPrompt({
					name: "email",
					value: "john.doe@example.com",
					state: result1.state,
				}),
			(error) => error instanceof AuthDanceError && error.code === "INVALID_STATE",
		);
	});
	it("should sign every token with the first key, for the issuer as audience", async () => {
		await johnDoe();
		const { tokens } = await signInAsJohnDoe(api);
		// The JWK Set checks each token, with no secret.
		const jwks = createLocalJWKSet(api.jwks());
		for (const [token, typ] of [
			[tokens.access_token, "at+jwt"],
			[tokens.refresh_token, "rt+jwt"],
		]) {
			deepEqual(decodeProtectedHeader(token), { alg: "ES256", kid: TEST_SIGNING_KEYS[0].kid, typ });
			const { payload } = await jwtVerify(token, jwks, { issuer: TEST_ISSUER, audience: TEST_ISSUER, typ });
			deepEqual([payload.iss, payload.aud], [TEST_ISSUER, TEST_ISSUER]);
		}
	});
	it("should mint an RFC 9068 access token for the issuer, with every scope the server knows", async () => {
		const scoped = new AuthDanceApi({
			...apiOptions,
			tokens: { issuer: TEST_ISSUER, scopes: { profile: { description: "Your name", claims: ["name"] } } },
		});
		await johnDoe();
		const identity = (await storage.listIdentities())[0];
		await storage.setIdentity({ ...identity, data: { name: "John", secret: "kept" } });
		const signedIn = await signInAsJohnDoe(scoped);
		const claims = decodeJwt(signedIn.tokens.access_token);
		deepEqual(
			[claims.sub, claims.client_id, claims.scope, claims.sid, claims.name, claims.secret],
			[identity.id, TEST_ISSUER, "account profile", signedIn.session.id, "John", undefined],
		);
		ok(typeof claims.jti === "string" && typeof claims.iat === "number" && claims.exp === (claims.iat as number) + 300);
		deepEqual([signedIn.tokens.token_type, signedIn.tokens.expires_in, signedIn.tokens.scope], ["Bearer", 300, "account profile"]);
		deepEqual(signedIn.identity, { id: identity.id, data: { name: "John" } });
		deepEqual([signedIn.session.client_id, signedIn.session.scopes], [TEST_ISSUER, ["account", "profile"]]);
		// The refresh token carries no claim of a scope, and ends with its session.
		const refresh = decodeJwt(signedIn.tokens.refresh_token);
		deepEqual(
			[refresh.name, refresh.sid, refresh.exp],
			[undefined, signedIn.session.id, Math.floor(Date.parse(signedIn.session.expireAt) / 1000)],
		);
	});
	it("should refuse a scope name that is not a scope token", () => {
		for (const name of ["two words", 'quo"te', "back\\slash", ""]) {
			throws(
				() => new AuthDanceApi({ ...apiOptions, tokens: { issuer: TEST_ISSUER, scopes: { [name]: { description: "x" } } } }),
				TypeError,
			);
		}
	});
	it("should keep the tokens of an older key valid after a rotation", async () => {
		await johnDoe();
		const { tokens } = await signInAsJohnDoe(api);
		const newer = await generateSigningKey();
		const rotated = new AuthDanceApi({ ...apiOptions, keys: [newer, ...TEST_SIGNING_KEYS] });
		deepEqual((await rotated.verifyAccessToken(tokens.access_token)).session_id, decodeJwt(tokens.access_token).sid);
		const refreshed = await rotated.refreshToken(tokens.refresh_token);
		deepEqual(decodeProtectedHeader(refreshed.tokens.access_token).kid, newer.kid);
		deepEqual(
			rotated.jwks().keys.map((jwk) => (jwk as { kid?: string }).kid),
			[newer.kid, TEST_SIGNING_KEYS[0].kid],
		);
		// Once the older key leaves the list, its tokens fail.
		const retired = new AuthDanceApi({ ...apiOptions, keys: [newer] });
		await rejects(
			() => retired.verifyAccessToken(tokens.access_token),
			(error) => error instanceof AuthDanceError && error.code === "INVALID_ACCESS_TOKEN",
		);
		await retired.verifyAccessToken(refreshed.tokens.access_token);
	});
	it("should refuse a token for another audience, or with no audience", async () => {
		await johnDoe();
		const { tokens } = await signInAsJohnDoe(api);
		const { aud: _aud, ...payload } = decodeJwt(tokens.access_token);
		const keys = new AuthDanceKeys(TEST_SIGNING_KEYS);
		for (const forged of [await keys.sign({ ...payload, aud: "cli_other" }), await keys.sign(payload)]) {
			await rejects(
				() => api.verifyAccessToken(forged),
				(error) => error instanceof AuthDanceError && error.code === "INVALID_ACCESS_TOKEN",
			);
		}
	});
	it("should refuse an HS256 token signed with the secret", async () => {
		await johnDoe();
		const { tokens } = await signInAsJohnDoe(api);
		const payload = decodeJwt(tokens.access_token);
		const secret = decodeBase64Url(apiOptions.secret);
		for (const header of [{ alg: "HS256" }, { alg: "HS256", kid: TEST_SIGNING_KEYS[0].kid }]) {
			const forged = await new SignJWT(payload).setProtectedHeader(header).sign(secret);
			await rejects(
				() => api.verifyAccessToken(forged),
				(error) => error instanceof AuthDanceError && error.code === "INVALID_ACCESS_TOKEN",
			);
		}
	});
	it("should refuse an issuer that is not an https URL", () => {
		for (const issuer of [
			"acme",
			"",
			"http://auth.example.com",
			"ftp://auth.example.com",
			"https://auth.example.com/?tenant=1",
			"https://auth.example.com?",
			"https://auth.example.com/#top",
		]) {
			throws(() => new AuthDanceApi({ ...apiOptions, tokens: { issuer } }), TypeError, issuer);
		}
		throws(() => new AuthDanceApi({ ...apiOptions, tokens: undefined as never }), TypeError);
		for (const issuer of [
			"https://auth.example.com",
			"https://auth.example.com/tenant",
			"http://localhost:8787",
			"http://127.0.0.1",
			"http://[::1]:3000",
		]) {
			new AuthDanceApi({ ...apiOptions, tokens: { issuer } });
		}
	});
	it("should refuse signing keys that AuthDanceKeys refuses", () => {
		throws(() => new AuthDanceApi({ ...apiOptions, keys: [] }), TypeError);
		throws(() => new AuthDanceApi({ ...apiOptions, keys: [{ kty: "oct", k: apiOptions.secret, kid: "hmac", alg: "HS256" }] }), TypeError);
	});
	it("should publish the public part of each key", () => {
		const { keys } = api.jwks();
		deepEqual(keys.length, 1);
		deepEqual([keys[0].kty, keys[0].crv, keys[0].x, keys[0].y], ["EC", "P-256", TEST_SIGNING_KEYS[0].x, TEST_SIGNING_KEYS[0].y]);
		ok(!("d" in keys[0]));
	});
	it("should reject a forged state without reaching the flow", async () => {
		await rejects(
			() =>
				api.submitPrompt({
					name: "email",
					value: "john.doe@example.com",
					state: "not-a-jwt",
				}),
			(error) => error instanceof AuthDanceError && error.code === "INVALID_STATE",
		);
	});
	it("should surface an unexpected failure as UNKNOWN, not as a business error", async () => {
		// A provider failure is not a business rule. It must carry no business error code.
		const boom = new TypeError("kv is down");
		const brokenKv: AuthDanceKvProvider = {
			get: () => Promise.reject(boom),
			list: () => Promise.reject(boom),
			set: () => Promise.reject(boom),
			unset: () => Promise.reject(boom),
		};
		const brokenApi = new AuthDanceApi({
			...apiOptions,
			storage: new AuthDanceStorage({
				identity: new MemoryIdentityProvider(),
				kv: brokenKv,
				rate_limiter: new MemoryRateLimiterProvider(),
			}),
		});
		const result1 = await brokenApi.signUp();
		const result2 = await brokenApi.submitPrompt({
			name: "email",
			value: "john.doe@example.com",
			state: result1.state,
		});
		ok("state" in result2);
		// OtpAuthDanceComponent.sendPrompt writes the code to KV and does not catch.
		await rejects(
			() =>
				brokenApi.sendPrompt({
					name: "email",
					locale: "en",
					state: result2.state,
				}),
			(error) => error instanceof AuthDanceError && error.code === "UNKNOWN" && error.cause === boom,
		);
	});

	// A component whose `verifyPrompt` gives one fixed answer, whatever the owner submits.
	function stubComponent(kind: "identification" | "challenge", answer: () => unknown, proves?: boolean): AuthDanceComponent {
		return {
			kind,
			verifiable: false,
			proves,
			getPrompt: async (ctx) => ({ kind: "input", name: ctx.name, type: "pin", sendable: false }),
			getIdentityComponent: async (component, _value, confirmed) => [{ kind: "challenge", component, confirmed, data: {} }],
			verifyPrompt: async () => answer() as boolean | string,
		};
	}

	describe("step result", () => {
		// The audit PoC: a component that forgets `return false` signed anyone in once an earlier step resolved the identity.
		const cases: Array<{ label: string; answer: (ids: { john: string; jane: string }) => unknown; expected: string }> = [
			{ label: "undefined", answer: () => undefined, expected: "INVALID_PROMPT_VALUE" },
			{ label: "null", answer: () => null, expected: "INVALID_PROMPT_VALUE" },
			{ label: "0", answer: () => 0, expected: "INVALID_PROMPT_VALUE" },
			{ label: "an empty string", answer: () => "", expected: "INVALID_PROMPT_VALUE" },
			{ label: "an object", answer: () => ({}), expected: "INVALID_PROMPT_VALUE" },
			{ label: "false", answer: () => false, expected: "INVALID_PROMPT_VALUE" },
			{ label: "true", answer: () => true, expected: "tokens" },
			{ label: "the id of the resolved identity", answer: ({ john }) => john, expected: "tokens" },
			{ label: "the id of another stored identity", answer: ({ jane }) => jane, expected: "IDENTITY_MISMATCH" },
		];
		for (const { label, answer, expected } of cases) {
			it(`should answer ${expected} when the step answers ${label}`, async () => {
				const john = await seedIdentity({ name: "John Doe" }, async () => [
					...(await email.getIdentityComponent("email", "john.doe@example.com", true)),
				]);
				const jane = await seedIdentity({ name: "Jane Doe" }, async () => [
					...(await email.getIdentityComponent("email", "jane.doe@example.com", true)),
				]);
				const api = new AuthDanceApi({
					...apiOptions,
					choreography: sequence("email", "pin"),
					components: { ...apiOptions.components, pin: stubComponent("challenge", () => answer({ john: john.id, jane: jane.id })) },
				});
				const result1 = await api.signIn();
				const result2 = await api.submitPrompt({ name: "email", value: "john.doe@example.com", state: result1.state });
				ok("state" in result2);
				const submit = () => api.submitPrompt({ name: "pin", value: "0000", state: result2.state });
				if (expected === "tokens") {
					const result3 = await submit();
					ok("tokens" in result3);
					deepEqual(result3.identity.id, john.id);
				} else {
					await rejects(submit, (error) => error instanceof AuthDanceError && error.code === expected);
					deepEqual(await storage.listSession(john.id), []);
				}
			});
		}

		it("should refuse an identity id that names no stored identity", async () => {
			const api = new AuthDanceApi({
				...apiOptions,
				choreography: sequence("ghost", "password"),
				components: { ...apiOptions.components, ghost: stubComponent("identification", () => "id_nobody") },
			});
			const result1 = await api.signIn();
			await rejects(
				() => api.submitPrompt({ name: "ghost", value: "anything", state: result1.state }),
				(error) => error instanceof AuthDanceError && error.code === "INVALID_PROMPT_VALUE",
			);
		});
	});

	describe("skip", () => {
		// A challenge that proves nothing. `skipPrompt` gives the answer of `skip` and keeps the context of each call.
		function skippableComponent(
			skip: () => unknown,
			options: { skippable?: boolean; skipPrompt?: boolean } = {},
		): { component: AuthDanceComponent; calls: AuthDanceComponentContext[] } {
			const calls: AuthDanceComponentContext[] = [];
			const component: AuthDanceComponent = {
				kind: "challenge",
				verifiable: false,
				proves: false,
				skippable: options.skippable ?? true,
				getPrompt: async (ctx) => ({ kind: "input", name: ctx.name, type: "notice", sendable: false }),
				getIdentityComponent: async (component, _value, confirmed) => [{ kind: "challenge", component, confirmed, data: {} }],
				verifyPrompt: async () => true,
			};
			if (options.skipPrompt ?? true) {
				component.skipPrompt = async (ctx) => {
					calls.push(ctx);
					return skip() as boolean;
				};
			}
			return { component, calls };
		}

		// The prompt that follows the email step and the password step of John Doe.
		async function afterPassword(api: AuthDanceApi): Promise<Awaited<ReturnType<AuthDanceApi["submitPrompt"]>>> {
			const result1 = await api.signIn();
			const result2 = await api.submitPrompt({ name: "email", value: "john.doe@example.com", state: result1.state });
			ok("state" in result2);
			return api.submitPrompt({ name: "password", value: "foo", state: result2.state });
		}

		it("should go past a step that the identity needs nothing more from", async () => {
			await johnDoe();
			const notice = skippableComponent(() => true);
			const api = new AuthDanceApi({
				...apiOptions,
				choreography: sequence("email", "password", "notice"),
				components: { ...apiOptions.components, notice: notice.component },
			});
			const result = await afterPassword(api);
			ok("tokens" in result);
			deepEqual(notice.calls.length, 1);
			deepEqual(notice.calls[0].name, "notice");
			deepEqual(notice.calls[0].flow, "sign-in");
			deepEqual(notice.calls[0].identity?.id, result.identity.id);
		});

		it("should go past each step in a row, up to the first one that keeps its prompt", async () => {
			await johnDoe();
			const first = skippableComponent(() => true);
			const second = skippableComponent(() => true);
			const third = skippableComponent(() => false);
			const api = new AuthDanceApi({
				...apiOptions,
				choreography: sequence("email", "password", "first", "second", "third"),
				components: { ...apiOptions.components, first: first.component, second: second.component, third: third.component },
			});
			const result3 = await afterPassword(api);
			ok("state" in result3);
			ok(result3.prompt.kind === "input" && result3.prompt.name === "third");
			const result4 = await api.submitPrompt({ name: "third", value: "ok", state: result3.state });
			ok("tokens" in result4);
		});

		for (const answer of [false, undefined, 1, "true"]) {
			it(`should keep the prompt when the component answers ${JSON.stringify(answer) ?? "undefined"}`, async () => {
				await johnDoe();
				const notice = skippableComponent(() => answer);
				const api = new AuthDanceApi({
					...apiOptions,
					choreography: sequence("email", "password", "notice"),
					components: { ...apiOptions.components, notice: notice.component },
				});
				const result3 = await afterPassword(api);
				ok("state" in result3);
				ok(result3.prompt.kind === "input" && result3.prompt.name === "notice");
				deepEqual(notice.calls.length, 1);
			});
		}

		it("should only skip a component that sets skippable and declares skipPrompt", async () => {
			await johnDoe();
			const unflagged = skippableComponent(() => true, { skippable: false });
			const undeclared = skippableComponent(() => true, { skipPrompt: false });
			for (const notice of [unflagged, undeclared]) {
				const api = new AuthDanceApi({
					...apiOptions,
					choreography: sequence("email", "password", "notice"),
					components: { ...apiOptions.components, notice: notice.component },
				});
				const result3 = await afterPassword(api);
				ok("state" in result3);
				ok(result3.prompt.kind === "input" && result3.prompt.name === "notice");
			}
			deepEqual(unflagged.calls, []);
		});

		it("should not skip before a step of the path proves control", async () => {
			await johnDoe();
			const notice = skippableComponent(() => true);
			const api = new AuthDanceApi({
				...apiOptions,
				choreography: sequence("email", "notice", "password"),
				components: { ...apiOptions.components, notice: notice.component },
			});
			const result1 = await api.signIn();
			const result2 = await api.submitPrompt({ name: "email", value: "john.doe@example.com", state: result1.state });
			ok("state" in result2);
			ok(result2.prompt.kind === "input" && result2.prompt.name === "notice");
			const result3 = await api.submitPrompt({ name: "notice", value: "ok", state: result2.state });
			ok("state" in result3);
			ok(result3.prompt.kind === "input" && result3.prompt.name === "password");
			deepEqual(notice.calls, []);
		});

		it("should not skip a branch of a choice", async () => {
			await johnDoe();
			const notice = skippableComponent(() => true);
			const api = new AuthDanceApi({
				...apiOptions,
				choreography: sequence("email", "password", choice("notice", "pin")),
				components: { ...apiOptions.components, notice: notice.component, pin: stubComponent("challenge", () => true) },
			});
			const result3 = await afterPassword(api);
			ok("state" in result3);
			ok(result3.prompt.kind === "choice");
			deepEqual(notice.calls, []);
		});

		it("should never skip in a sign-up", async () => {
			const notice = skippableComponent(() => true);
			const api = new AuthDanceApi({
				...apiOptions,
				choreography: sequence("handle", "password", "notice"),
				components: { ...apiOptions.components, handle: stubComponent("identification", () => false), notice: notice.component },
			});
			const result0 = await api.signUp();
			const result1 = await api.submitPrompt({ name: "handle", value: "john", state: result0.state });
			ok("state" in result1);
			const result2 = await api.submitPrompt({ name: "password", value: "foo", state: result1.state });
			ok("state" in result2);
			ok(result2.prompt.kind === "input" && result2.prompt.name === "notice");
			deepEqual(notice.calls, []);
		});

		it("should go past a step in a recovery dance once the address is proven", async () => {
			await johnDoe();
			const notice = skippableComponent(() => true);
			const api = new AuthDanceApi({
				...apiOptions,
				choreography: sequence("email", "password", "notice"),
				components: { ...apiOptions.components, notice: notice.component },
			});
			const result1 = await api.recover({ name: "password" });
			const result2 = await api.submitPrompt({ name: "email", value: "john.doe@example.com", state: result1.state });
			ok("state" in result2);
			ok(result2.prompt.kind === "input" && result2.prompt.type === "otp");
			deepEqual(notice.calls, []);
			await api.sendPrompt({ name: "email", locale: "en", state: result2.state });
			const result3 = await api.submitPrompt({
				name: "email",
				value: channelEmail.messages.at(-1)!.content["text/x-code"],
				state: result2.state,
			});
			ok("state" in result3);
			// The recovery dance is complete, so the prompt collects the new password.
			ok(result3.prompt.kind === "input" && result3.prompt.name === "password" && result3.prompt.type === "password");
			deepEqual(notice.calls.length, 1);
			deepEqual(notice.calls[0].flow, "recover");
			const result4 = await api.submitPrompt({ name: "password", value: "bar", state: result3.state });
			deepEqual(result4, { success: true });
		});
	});

	describe("choreography check", () => {
		const webauthn = () => new WebAuthnAuthDanceComponent({ rp: { id: "example.com", name: "Example" } });

		it("should refuse a path that only names an identity", () => {
			// The audit PoC: choice("email", "webauthn") minted tokens for typing a known address.
			throws(
				() =>
					new AuthDanceApi({
						...apiOptions,
						choreography: choice("email", "webauthn"),
						components: { ...apiOptions.components, webauthn: webauthn() },
					}),
				(error) => error instanceof AuthDanceError && error.code === "INVALID_CHOREOGRAPHY",
			);
		});

		it("should accept every path that holds a proving step", () => {
			const components = { ...apiOptions.components, webauthn: webauthn() };
			new AuthDanceApi({ ...apiOptions, choreography: sequence("email", "password"), components });
			new AuthDanceApi({ ...apiOptions, choreography: choice(sequence("email", "password"), "webauthn"), components });
			new AuthDanceApi({ ...apiOptions, choreography: sequence("email", "otp"), components });
		});

		it("should read the proves flag of a third-party identification", () => {
			new AuthDanceApi({
				...apiOptions,
				choreography: sequence("badge"),
				components: { ...apiOptions.components, badge: stubComponent("identification", () => false, true) },
			});
			throws(
				() =>
					new AuthDanceApi({
						...apiOptions,
						choreography: sequence("badge"),
						components: { ...apiOptions.components, badge: stubComponent("identification", () => false) },
					}),
				(error) => error instanceof AuthDanceError && error.code === "INVALID_CHOREOGRAPHY",
			);
		});

		it("should sign in through a step that proves nothing before the identification", async () => {
			await johnDoe();
			const api = new AuthDanceApi({
				...apiOptions,
				choreography: sequence("gate", "email", "password"),
				components: { ...apiOptions.components, gate: stubComponent("challenge", () => true, false) },
			});
			const result1 = await api.signIn();
			ok(result1.prompt.kind === "input" && result1.prompt.name === "gate");
			const result2 = await api.submitPrompt({ name: "gate", value: "anything", state: result1.state });
			ok("state" in result2);
			ok(result2.prompt.kind === "input" && result2.prompt.name === "email");
			ok("tokens" in (await signInAsJohnDoe(api, result2)));
		});

		it("should accept more than one step that proves nothing before the identification", () => {
			const gate = stubComponent("challenge", () => true, false);
			new AuthDanceApi({
				...apiOptions,
				choreography: sequence("gate", "gate2", "email", "gate3", "password"),
				components: { ...apiOptions.components, gate, gate2: gate, gate3: gate },
			});
		});

		it("should refuse a step that proves control before the identification", () => {
			const components = {
				...apiOptions.components,
				gate: stubComponent("challenge", () => true, false),
				pin: stubComponent("challenge", () => true),
			};
			for (const choreography of [
				sequence("password", "email"),
				sequence("gate", "pin", "email", "password"),
				choice(sequence("email", "password"), sequence("pin", "email")),
			]) {
				throws(
					() => new AuthDanceApi({ ...apiOptions, choreography, components }),
					(error) => error instanceof AuthDanceError && error.code === "INVALID_CHOREOGRAPHY",
				);
			}
		});

		it("should refuse a proof before an identity when the choreography changes after construction", async () => {
			await johnDoe();
			apiOptions.components.pin = stubComponent("challenge", () => true);
			const api = new AuthDanceApi(apiOptions);
			apiOptions.choreography = sequence("pin", "email");
			const result1 = await api.signIn();
			await rejects(
				() => api.submitPrompt({ name: "pin", value: "0000", state: result1.state }),
				(error) => error instanceof AuthDanceError && error.code === "IDENTITY_NOT_RESOLVED",
			);
		});

		it("should refuse a path that resolves no identity when the choreography changes after construction", async () => {
			apiOptions.components.gate = stubComponent("challenge", () => true, false);
			const api = new AuthDanceApi(apiOptions);
			apiOptions.choreography = sequence("gate");
			const result1 = await api.signIn();
			await rejects(
				() => api.submitPrompt({ name: "gate", value: "anything", state: result1.state }),
				(error) => error instanceof AuthDanceError && error.code === "INVALID_CHOREOGRAPHY",
			);
		});

		it("should refuse an undeclared step at construction", () => {
			throws(
				() => new AuthDanceApi({ ...apiOptions, choreography: sequence("email", "nothing") }),
				(error) => error instanceof AuthDanceError && error.code === "UNKNOWN_COMPONENT",
			);
		});

		it("should refuse to mint tokens when the choreography changes after construction", async () => {
			await johnDoe();
			apiOptions.components.webauthn = webauthn();
			const api = new AuthDanceApi(apiOptions);
			apiOptions.choreography = choice("email", "webauthn");
			const result1 = await api.signIn();
			await rejects(
				() => api.submitPrompt({ name: "email", value: "john.doe@example.com", state: result1.state }),
				(error) => error instanceof AuthDanceError && error.code === "INVALID_CHOREOGRAPHY",
			);
			const identity = await storage.getIdentityByIdentification("email", "john.doe@example.com");
			ok(identity);
			deepEqual(await storage.listSession(identity.id), []);
		});

		it("should sign up by address and code alone", async () => {
			const api = new AuthDanceApi({ ...apiOptions, choreography: sequence("email", "otp") });
			const result1 = await api.signUp();
			const result2 = await api.submitPrompt({ name: "email", value: "john.doe@example.com", state: result1.state });
			ok("state" in result2);
			await api.sendPrompt({ name: "email", locale: "en", state: result2.state });
			const result3 = await api.submitPrompt({
				name: "email",
				value: channelEmail.messages[0].content["text/x-code"],
				state: result2.state,
			});
			// The code that proved the address also proves the challenge the address brought along, so the sign-up skips
			// the `otp` step and sends no second code.
			ok("tokens" in result3);
			deepEqual(channelEmail.messages.length, 1);
			const identity = await storage.getIdentity(result3.identity.id);
			ok(identity?.components.find((c) => c.kind === "identification" && c.component === "email" && c.confirmed));
			ok(identity?.components.find((c) => c.kind === "challenge" && c.component === "otp" && c.confirmed));
			// A sign-in still asks for the `otp` step: there, the address alone proves nothing.
			const signIn1 = await api.signIn();
			const signIn2 = await api.submitPrompt({ name: "email", value: "john.doe@example.com", state: signIn1.state });
			ok("state" in signIn2);
			ok(signIn2.prompt.kind === "input" && signIn2.prompt.name === "otp");
			await api.sendPrompt({ name: "otp", locale: "en", state: signIn2.state });
			const signIn3 = await api.submitPrompt({ name: "otp", value: channelEmail.messages[1].content["text/x-code"], state: signIn2.state });
			ok("tokens" in signIn3);
			deepEqual(signIn3.identity.id, identity?.id);
		});

		// Answers each prompt of a sign-up and records it, until the tokens come back.
		async function signUpPrompts(api: AuthDanceApi): Promise<{ result: AuthDanceResponse; prompts: string[] }> {
			const prompts: string[] = [];
			let result: AuthDanceResponse = await api.signUp();
			for (let round = 0; "state" in result && round < 6; round++) {
				const prompt = result.prompt;
				ok(prompt.kind === "input");
				prompts.push(`${prompt.name}:${prompt.type}`);
				if (prompt.type === "email") {
					result = await api.submitPrompt({ name: prompt.name, value: "john.doe@example.com", state: result.state });
				} else if (prompt.type === "password") {
					result = await api.submitPrompt({ name: prompt.name, value: "foo", state: result.state });
				} else {
					await api.sendPrompt({ name: prompt.name, locale: "en", state: result.state });
					const code = channelEmail.messages.at(-1)?.content["text/x-code"];
					result = await api.submitPrompt({ name: prompt.name, value: code, state: result.state });
				}
			}
			return { result, prompts };
		}

		it.each([
			{ name: "right after the address", choreography: sequence("email", "otp"), prompts: ["email:email", "email:otp"] },
			{
				name: "after another step",
				choreography: sequence("email", "password", "otp"),
				prompts: ["email:email", "email:otp", "password:password"],
			},
		])("should skip in a sign-up the step the address already proved, $name", async ({ choreography, prompts: expected }) => {
			const api = new AuthDanceApi({ ...apiOptions, choreography });
			const { result, prompts } = await signUpPrompts(api);
			ok("tokens" in result, `the sign-up did not end; prompts: ${prompts.join(" -> ")}`);
			deepEqual(prompts, expected);
			deepEqual(channelEmail.messages.length, 1);
			const identity = await storage.getIdentity(result.identity.id);
			ok(identity?.components.find((c) => c.kind === "challenge" && c.component === "otp" && c.confirmed));
		});
	});

	describe("recovery policy", () => {
		let totp: TotpAuthDanceComponent;
		let key: string;

		beforeEach(() => {
			vi.useFakeTimers({ toFake: ["Date"] });
			vi.setSystemTime(1_700_000_000_000);
			totp = new TotpAuthDanceComponent();
			key = generateKey(32);
		});
		afterEach(() => vi.useRealTimers());

		function threeFactorApi(options: Partial<AuthDanceApiOptions> = {}): AuthDanceApi {
			return new AuthDanceApi({
				...apiOptions,
				choreography: sequence("email", "password", "totp"),
				components: { ...apiOptions.components, totp, badge: stubComponent("identification", () => false) },
				...options,
			});
		}

		async function seedThreeFactor(address = "john.doe@example.com", totpKey = key): Promise<AuthDanceIdentity> {
			return seedIdentity({ name: "John Doe" }, async (seed) => [
				...(await email.getIdentityComponent("email", address, true)),
				...(await password.getIdentityComponent("password", "foo", true, seed("password"))),
				...(await totp.getIdentityComponent("totp", totpKey, true, seed("totp"))),
			]);
		}

		// A six-digit code that no step of the drift window accepts.
		async function wrongCode(totpKey: string): Promise<string> {
			const now = Date.now() / 1000;
			const accepted = await Promise.all([-30, 0, 30].map((offset) => totpCode({ key: totpKey, time: now + offset, period: 30 })));
			let candidate = 0;
			while (accepted.includes(candidate.toString().padStart(6, "0"))) {
				candidate++;
			}
			return candidate.toString().padStart(6, "0");
		}

		// The address and its one-time code: the part of a recovery that the owner of the inbox alone can do.
		async function proveInbox(
			api: AuthDanceApi,
			start: AuthDanceResponseState,
			address = "john.doe@example.com",
		): Promise<AuthDanceResponseState> {
			const result2 = await api.submitPrompt({ name: "email", value: address, state: start.state });
			ok("state" in result2);
			ok(result2.prompt.kind === "input" && result2.prompt.type === "otp");
			await api.sendPrompt({ name: "email", locale: "en", state: result2.state });
			const result3 = await api.submitPrompt({
				name: "email",
				value: channelEmail.messages.at(-1)!.content["text/x-code"],
				state: result2.state,
			});
			ok("state" in result3);
			return result3;
		}

		function factorsOf(identity: AuthDanceIdentity | undefined): unknown[] {
			return (identity?.components ?? []).filter((c) => c.kind === "challenge").map((c) => c.data);
		}

		it("should not recover the password through the inbox alone", async () => {
			// The audit PoC: control of the inbox reset the password, then the TOTP key, then signed in through all three.
			const identity = await seedThreeFactor();
			const before = factorsOf(await storage.getIdentity(identity.id));
			const api = threeFactorApi();
			const result1 = await api.recover({ name: "password" });
			ok(result1.prompt.kind === "input" && result1.prompt.name === "email");
			const result3 = await proveInbox(api, result1);
			// The inbox proves the address. The dance then asks for the factor that is left.
			ok(result3.prompt.kind === "input" && result3.prompt.name === "totp" && result3.prompt.type === "totp");
			await rejects(
				async () => api.submitPrompt({ name: "totp", value: await wrongCode(key), state: result3.state }),
				(error) => error instanceof AuthDanceError && error.code === "INVALID_PROMPT_VALUE",
			);
			await rejects(
				() => api.submitPrompt({ name: "password", value: "bar", state: result3.state }),
				(error) => error instanceof AuthDanceError && error.code === "COMPONENT_NOT_IN_CHOREOGRAPHY",
			);
			deepEqual(factorsOf(await storage.getIdentity(identity.id)), before);
		});

		it("should not recover the TOTP key through the inbox alone", async () => {
			const identity = await seedThreeFactor();
			const before = factorsOf(await storage.getIdentity(identity.id));
			const api = threeFactorApi();
			const result3 = await proveInbox(api, await api.recover({ name: "totp" }));
			ok(result3.prompt.kind === "input" && result3.prompt.name === "password");
			await rejects(
				() => api.submitPrompt({ name: "password", value: "bar", state: result3.state }),
				(error) => error instanceof AuthDanceError && error.code === "INVALID_PROMPT_VALUE",
			);
			deepEqual(factorsOf(await storage.getIdentity(identity.id)), before);
		});

		it("should recover the password through the inbox and the TOTP code", async () => {
			await seedThreeFactor();
			const api = threeFactorApi();
			const result3 = await proveInbox(api, await api.recover({ name: "password" }));
			const result4 = await api.submitPrompt({ name: "totp", value: await totpCode({ key, period: 30 }), state: result3.state });
			ok("state" in result4);
			ok(result4.prompt.kind === "input" && result4.prompt.name === "password");
			const result5 = await api.submitPrompt({ name: "password", value: "bar", state: result4.state });
			ok("success" in result5 && result5.success);

			// The next time step, because a TOTP code works one time.
			vi.setSystemTime(Date.now() + 30_000);
			const signIn1 = await api.signIn();
			const signIn2 = await api.submitPrompt({ name: "email", value: "john.doe@example.com", state: signIn1.state });
			ok("state" in signIn2);
			const signIn3 = await api.submitPrompt({ name: "password", value: "bar", state: signIn2.state });
			ok("state" in signIn3);
			const signIn4 = await api.submitPrompt({ name: "totp", value: await totpCode({ key, period: 30 }), state: signIn3.state });
			ok("tokens" in signIn4);
		});

		it("should not recover a component the author marked as not recoverable", async () => {
			await seedThreeFactor();
			const api = threeFactorApi({ recovery: { totp: false } });
			await rejects(
				() => api.recover({ name: "totp" }),
				(error) => error instanceof AuthDanceError && error.code === "COMPONENT_NOT_RECOVERABLE",
			);
			// The other components keep the derived rule.
			ok((await api.recover({ name: "password" })).prompt);
		});

		it("should run the recovery choreography the author declared in place of the derived one", async () => {
			const identity = await seedThreeFactor();
			const api = threeFactorApi({ recovery: { password: sequence("email") } });
			const result3 = await proveInbox(api, await api.recover({ name: "password" }));
			ok(result3.prompt.kind === "input" && result3.prompt.name === "password" && result3.prompt.type === "password");
			const result4 = await api.submitPrompt({ name: "password", value: "bar", state: result3.state });
			ok("success" in result4 && result4.success);
			ok(
				await password.verifyPrompt("bar", {
					storage,
					stateId: "st_check",
					name: "password",
					flow: "sign-in",
					identity: await storage.getIdentity(identity.id),
				}),
			);
		});

		it("should refuse a recovery choreography it cannot run", () => {
			const refused = (recovery: AuthDanceApiOptions["recovery"]) =>
				throws(
					() => threeFactorApi({ recovery }),
					(error) => error instanceof AuthDanceError && error.code === "INVALID_CHOREOGRAPHY",
				);
			// It names the component it resets.
			refused({ password: sequence("email", "password") });
			// It names an undeclared component.
			refused({ password: sequence("email", "nothing") });
			// It starts with a challenge, so nothing resolves the identity.
			refused({ password: sequence("totp", "email") });
			// It proves nothing.
			refused({ password: sequence("badge") });
			// Its key is not a step of the choreography.
			refused({ otp2: false });
		});

		it("should recover through a step that proves nothing before the identification", async () => {
			await seedThreeFactor();
			const api = threeFactorApi({
				components: { ...apiOptions.components, totp, gate: stubComponent("challenge", () => true, false) },
				recovery: { password: sequence("gate", "email", "totp") },
			});
			const result1 = await api.recover({ name: "password" });
			ok(result1.prompt.kind === "input" && result1.prompt.name === "gate");
			await rejects(
				() => api.sendPrompt({ name: "gate", locale: "en", state: result1.state }),
				(error) => error instanceof AuthDanceError && error.code === "RECOVERY_NOT_IDENTIFIED",
			);
			const result2 = await api.submitPrompt({ name: "gate", value: "anything", state: result1.state });
			ok("state" in result2);
			const result3 = await proveInbox(api, result2);
			const result4 = await api.submitPrompt({ name: "totp", value: await totpCode({ key, period: 30 }), state: result3.state });
			ok("state" in result4);
			ok(result4.prompt.kind === "input" && result4.prompt.name === "password");
			const result5 = await api.submitPrompt({ name: "password", value: "bar", state: result4.state });
			ok("success" in result5 && result5.success);
		});

		it("should refuse a recovery step that proves control before the identification", () => {
			throws(
				() =>
					threeFactorApi({
						components: { ...apiOptions.components, totp, gate: stubComponent("challenge", () => true, false) },
						recovery: { password: sequence("gate", "totp", "email") },
					}),
				(error) => error instanceof AuthDanceError && error.code === "INVALID_CHOREOGRAPHY",
			);
		});

		it("should refuse a TOTP code of another identity after the address of the first", async () => {
			await seedThreeFactor();
			const janeKey = generateKey(32);
			await seedThreeFactor("jane.doe@example.com", janeKey);
			const api = threeFactorApi();
			const result3 = await proveInbox(api, await api.recover({ name: "password" }));
			const janeCode = await totpCode({ key: janeKey, period: 30 });
			// A code of Jane that is also a code of John proves John, so the case needs two different codes.
			ok(janeCode !== (await totpCode({ key, period: 30 })));
			await rejects(
				() => api.submitPrompt({ name: "totp", value: janeCode, state: result3.state }),
				(error) => error instanceof AuthDanceError && (error.code === "INVALID_PROMPT_VALUE" || error.code === "IDENTITY_MISMATCH"),
			);
		});

		it("should not recover a passkey that another path can do without", async () => {
			// The owner signs in through email + password, and enrolls a new passkey.
			const api = new AuthDanceApi({
				...apiOptions,
				choreography: choice(sequence("email", "password"), "passkey"),
				components: { ...apiOptions.components, passkey: new WebAuthnAuthDanceComponent({ rp: { id: "example.com", name: "Example" } }) },
			});
			await rejects(
				() => api.recover({ name: "passkey" }),
				(error) => error instanceof AuthDanceError && error.code === "COMPONENT_NOT_RECOVERABLE",
			);
		});
	});

	const failsWith = (code: string) => (error: unknown) => error instanceof AuthDanceError && error.code === code;

	describe("refresh token", () => {
		afterEach(() => vi.useRealTimers());

		it("should give a new refresh token at each refresh, and count the refreshes on the session", async () => {
			await johnDoe();
			const signedIn = await signInAsJohnDoe(api);
			const first = await api.refreshToken(signedIn.tokens.refresh_token);
			const second = await api.refreshToken(first.tokens.refresh_token);
			deepEqual(decodeJwt(signedIn.tokens.refresh_token).refresh_counter, 0);
			deepEqual(decodeJwt(second.tokens.refresh_token).refresh_counter, 2);
			deepEqual(second.session.refreshCounter, 2);
			deepEqual((await storage.getSession(signedIn.session.id))?.refreshCounter, 2);
			deepEqual(await storage.listKv(`session/${signedIn.session.id}/`), []);
			await api.signOut(second.tokens.access_token);
			await rejects(() => api.refreshToken(second.tokens.refresh_token), failsWith("SESSION_NOT_FOUND"));
		});

		it("should revoke the session when a refresh token comes back after its refresh", async () => {
			await johnDoe();
			const signedIn = await signInAsJohnDoe(api);
			const deleted: string[] = [];
			const watched = new AuthDanceApi({
				...apiOptions,
				hooks: { onSessionDeleted: ({ flow, session }) => void deleted.push(`${flow}:${session.id}`) },
			});
			const owner = await watched.refreshToken(signedIn.tokens.refresh_token);
			await rejects(() => watched.refreshToken(signedIn.tokens.refresh_token), failsWith("INVALID_REFRESH_TOKEN"));
			deepEqual(deleted, [`refresh:${signedIn.session.id}`]);
			deepEqual(await storage.getSession(signedIn.session.id), undefined);
			await rejects(() => watched.refreshToken(owner.tokens.refresh_token), failsWith("SESSION_NOT_FOUND"));
			await rejects(() => watched.verifyAccessToken(owner.tokens.access_token, { session: true }), failsWith("SESSION_NOT_FOUND"));
		});

		it("should refuse a refresh token without a refresh_counter, and keep its session", async () => {
			await johnDoe();
			const signedIn = await signInAsJohnDoe(api);
			const { refresh_counter: _, ...claims } = decodeJwt(signedIn.tokens.refresh_token);
			const stripped = await new AuthDanceKeys(TEST_SIGNING_KEYS).sign(claims, { typ: REFRESH_TOKEN_TYPE });
			await rejects(() => api.refreshToken(stripped), failsWith("INVALID_REFRESH_TOKEN"));
			ok(await api.refreshToken(signedIn.tokens.refresh_token));
		});

		it("should expire the refresh token with its session", async () => {
			vi.useFakeTimers({ toFake: ["Date"] });
			await johnDoe();
			const signedIn = await signInAsJohnDoe(api);
			vi.setSystemTime(Date.now() + 23 * 60 * 60 * 1000);
			const refreshed = await api.refreshToken(signedIn.tokens.refresh_token);
			// A refresh never extends the session, so the new refresh token ends at the same moment.
			deepEqual(decodeJwt(refreshed.tokens.refresh_token).exp, decodeJwt(signedIn.tokens.refresh_token).exp);
			vi.setSystemTime(Date.now() + 60 * 60 * 1000 + 1000);
			await rejects(() => api.refreshToken(refreshed.tokens.refresh_token), failsWith("INVALID_REFRESH_TOKEN"));
		});

		it("should refuse a refresh token as an access token", async () => {
			await johnDoe();
			const signedIn = await signInAsJohnDoe(api);
			await rejects(() => api.verifyAccessToken(signedIn.tokens.refresh_token), failsWith("INVALID_ACCESS_TOKEN"));
			await rejects(() => api.enroll({ name: "password", access_token: signedIn.tokens.refresh_token }), failsWith("INVALID_ACCESS_TOKEN"));
		});

		it("should narrow the scope of a refresh, and refuse a wider one", async () => {
			await johnDoe();
			const signedIn = await signInAsJohnDoe(api);
			const narrowed = await api.refreshToken(signedIn.tokens.refresh_token, { scope: ["account"] });
			deepEqual(narrowed.tokens.scope, "account");
			// The refresh token keeps every scope the session holds, so a later refresh takes them back.
			deepEqual(decodeJwt(narrowed.tokens.refresh_token).scope, signedIn.tokens.scope);
			for (const scope of [[], ["account", "profile"]]) {
				await rejects(() => api.refreshToken(signedIn.tokens.refresh_token, { scope }), failsWith("INSUFFICIENT_SCOPE"));
			}
		});

		it("should refresh the token of another client only for that client", async () => {
			await johnDoe();
			const signedIn = await signInAsJohnDoe(api);
			const identity = (await storage.getIdentity(signedIn.identity.id))!;
			const session = await storage.createSession({
				identityId: identity.id,
				client_id: "cli_tv",
				scopes: ["account"],
				expireAt: new Date(signedIn.session.expireAt),
			});
			const { tokens } = await api.mintTokens({
				client_id: "cli_tv",
				scopes: ["account"],
				grant_type: "authorization_code",
				session,
				identity,
				authTime: 1,
			});
			ok(tokens.refresh_token);
			await rejects(() => api.refreshToken(tokens.refresh_token!), failsWith("INVALID_REFRESH_TOKEN"));
			const refreshed = await api.refreshToken(tokens.refresh_token, { client_id: "cli_tv", audience: "https://api.example.com" });
			deepEqual(
				[decodeJwt(refreshed.tokens.access_token).client_id, decodeJwt(refreshed.tokens.access_token).aud],
				["cli_tv", "https://api.example.com"],
			);
			// The access token of the client manages the account like the token of a dance, scope `account` held.
			deepEqual((await api.verifyAccessToken(tokens.access_token, { scope: "account", session: true })).subject, identity.id);
			await rejects(() => api.verifyAccessToken(refreshed.tokens.access_token), failsWith("INVALID_ACCESS_TOKEN"));
		});

		it("should check the session of an access token only on demand", async () => {
			await johnDoe();
			const signedIn = await signInAsJohnDoe(api);
			await api.signOut(signedIn.tokens.access_token);
			// Without a session read, the token answers until it expires. This is the documented window.
			deepEqual((await api.verifyAccessToken(signedIn.tokens.access_token)).session_id, signedIn.session.id);
			await rejects(() => api.verifyAccessToken(signedIn.tokens.access_token, { session: true }), failsWith("SESSION_NOT_FOUND"));
		});
	});

	describe("account scope", () => {
		it("should refuse a management route to a token without account", async () => {
			await johnDoe();
			const signedIn = await signInAsJohnDoe(api);
			const narrowed = await api.refreshToken(signedIn.tokens.refresh_token, { scope: ["account"] });
			const identity = (await storage.getIdentity(signedIn.identity.id))!;
			const { tokens } = await api.mintTokens({
				client_id: api.clientId,
				scopes: [],
				grant_type: "refresh_token",
				session: signedIn.session,
				identity,
				authTime: Math.floor(Date.now() / 1000),
			});
			for (const call of [
				() => api.enroll({ name: "password", access_token: tokens.access_token }),
				() => api.delete({ access_token: tokens.access_token }),
				() => api.signOut(tokens.access_token),
			]) {
				await rejects(call, failsWith("INSUFFICIENT_SCOPE"));
			}
			ok("state" in (await api.delete({ access_token: narrowed.tokens.access_token })));
		});

		it("should leave the grants of the oauth2 module through a sign-out, of one session or of all", async () => {
			await johnDoe();
			const signedIn = await signInAsJohnDoe(api);
			const other = await signInAsJohnDoe(api);
			const grant = await storage.createSession({
				identityId: signedIn.identity.id,
				client_id: "cli_tv",
				scopes: ["profile"],
				expireAt: new Date(signedIn.session.expireAt),
			});
			await api.signOut(signedIn.tokens.access_token);
			deepEqual((await storage.listSession(signedIn.identity.id)).map((s) => s.id).sort(), [other.session.id, grant.id].sort());
			await api.signOut(other.tokens.access_token, true);
			deepEqual(
				(await storage.listSession(signedIn.identity.id)).map((s) => s.id),
				[grant.id],
			);
		});
	});

	describe("choreography function", () => {
		// An account at the identity provider of one organization. The step proves control, and names the identity the
		// provider vouches for when the owner gives the code of the provider.
		function ssoComponent(identityId: () => string): AuthDanceComponent {
			return {
				kind: "identification",
				verifiable: false,
				proves: true,
				getPrompt: async (ctx) => ({ kind: "input", name: ctx.name, type: "oauth2", sendable: false }),
				getIdentityComponent: async (component, _value, confirmed) => [
					{ kind: "identification", component, identification: "sub-ada", confirmed },
				],
				verifyPrompt: async (value) => (value === "provider-code" ? identityId() : false),
			};
		}

		// Ada works at an organization that signs in through its own identity provider.
		async function ada(): Promise<AuthDanceIdentity> {
			return seedIdentity({ name: "Ada" }, async (seed) => [
				...(await email.getIdentityComponent("email", "ada@acme.example", true)),
				...(await password.getIdentityComponent("password", "foo", true, seed("password"))),
				{ kind: "identification", component: "sso:acme", identification: "sub-ada", confirmed: true },
			]);
		}

		// The domain of the address decides the policy: the organization goes to its identity provider.
		function byDomain({ identity }: AuthDanceChoreographyContext): AuthDanceChoreography {
			const address = identity?.components.find((c) => c.kind === "identification" && c.component === "email");
			return address?.kind === "identification" && address.identification.endsWith("@acme.example")
				? sequence("email", "sso:acme")
				: sequence("email", "password");
		}

		async function signInAsAda(api: AuthDanceApi): Promise<AuthDanceResponseTokens> {
			const result1 = await api.signIn();
			const result2 = await api.submitPrompt({ name: "email", value: "ada@acme.example", state: result1.state });
			ok("state" in result2);
			ok(result2.prompt.kind === "input" && result2.prompt.name === "sso:acme");
			const result3 = await api.submitPrompt({ name: "sso:acme", value: "provider-code", state: result2.state });
			ok("tokens" in result3);
			return result3;
		}

		// The function of a deployment that disables the flows in `disabled`.
		function without(disabled: Set<string>): (context: AuthDanceChoreographyContext) => AuthDanceChoreography | false {
			return ({ flow }) => !disabled.has(flow) && sequence("email", "password");
		}

		it("should hand the flow, the path and the identity to the function", async () => {
			await johnDoe();
			const contexts: AuthDanceChoreographyContext[] = [];
			const api = new AuthDanceApi({
				...apiOptions,
				choreography: (context) => {
					contexts.push({ ...context, path: [...context.path] });
					// The path is a copy. A change to it does not reach the state.
					context.path.push("tampered");
					return sequence("email", "password");
				},
			});
			// The constructor reads no function.
			deepEqual(contexts, []);
			const { identity } = await signInAsJohnDoe(api);
			deepEqual(contexts[0], { flow: "sign-in", path: [] });
			ok(contexts.some((c) => c.path.join() === "email" && c.identity?.id === identity.id));
			ok(contexts.every((c) => c.flow === "sign-in"));
		});

		it("should route an identity to the step the function picks after the address", async () => {
			await johnDoe();
			const identity = await ada();
			const api = new AuthDanceApi({
				...apiOptions,
				choreography: byDomain,
				components: { email, password, "sso:acme": ssoComponent(() => identity.id) },
			});
			const result1 = await api.signIn();
			const result2 = await api.submitPrompt({ name: "email", value: "ada@acme.example", state: result1.state });
			ok("state" in result2);
			ok(result2.prompt.kind === "input" && result2.prompt.name === "sso:acme");
			// The password of the identity goes to the step of the provider, which refuses it.
			await rejects(() => api.submitPrompt({ name: "password", value: "foo", state: result2.state }), isCode("INVALID_PROMPT_VALUE"));
			// A step back asks the function again, for the path as it stands.
			const back = await api.back({ state: result2.state });
			ok(back.prompt.kind === "input" && back.prompt.name === "email");
			const result3 = await api.submitPrompt({ name: "sso:acme", value: "provider-code", state: result2.state });
			ok("tokens" in result3);
			deepEqual(result3.identity.id, identity.id);
			// An address outside the organization keeps the password.
			await signInAsJohnDoe(api);
		});

		it("should sign up through the branch the function picks once the address is proven", async () => {
			const contexts: AuthDanceChoreographyContext[] = [];
			const api = new AuthDanceApi({
				...apiOptions,
				choreography: (context) => {
					contexts.push(structuredClone(context));
					return byDomain(context);
				},
				components: { email, password, otp, "sso:acme": ssoComponent(() => "") },
			});
			const result1 = await api.signUp();
			const result2 = await api.submitPrompt({ name: "email", value: "ada@acme.example", state: result1.state });
			ok("state" in result2);
			await api.sendPrompt({ name: "email", locale: "en", state: result2.state });
			const code = channelEmail.messages.at(-1)!.content["text/x-code"];
			const result3 = await api.submitPrompt({ name: "email", value: code, state: result2.state });
			ok("state" in result3);
			ok(result3.prompt.kind === "input" && result3.prompt.name === "sso:acme");
			const result4 = await api.submitPrompt({ name: "sso:acme", value: "provider-code", state: result3.state });
			ok("tokens" in result4);
			const identity = await storage.getIdentity(result4.identity.id);
			ok(identity?.components.some((c) => c.kind === "identification" && c.component === "sso:acme" && c.confirmed));
			ok(!identity?.components.some((c) => c.component === "password"));
			// Before its code, the function sees the address as a claim.
			ok(
				contexts.some(
					(c) => c.flow === "sign-up" && c.path.length === 0 && c.identity?.components.some((r) => r.component === "email" && !r.confirmed),
				),
			);
		});

		it("should check each tree the function returns", async () => {
			const cases: Array<[unknown, string]> = [
				[sequence("email"), "INVALID_CHOREOGRAPHY"],
				[sequence("password", "email"), "INVALID_CHOREOGRAPHY"],
				[sequence("email", "nothing"), "UNKNOWN_COMPONENT"],
				[undefined, "INVALID_CHOREOGRAPHY"],
				[true, "INVALID_CHOREOGRAPHY"],
			];
			for (const [tree, code] of cases) {
				const api = new AuthDanceApi({ ...apiOptions, choreography: () => tree as AuthDanceChoreography });
				await rejects(() => api.signIn(), isCode(code));
			}
		});

		it("should check a tree object one time", async () => {
			await johnDoe();
			const tree = sequence("email", "password");
			let proofs = 0;
			const counted: AuthDanceComponent = {
				kind: "challenge",
				verifiable: false,
				get proves() {
					proofs++;
					return true;
				},
				getPrompt: (ctx) => password.getPrompt(ctx),
				getIdentityComponent: (...args) => password.getIdentityComponent(...args),
				verifyPrompt: (value, ctx) => password.verifyPrompt(value, ctx),
			};
			const api = new AuthDanceApi({ ...apiOptions, choreography: () => tree, components: { email, password: counted } });
			await api.signIn();
			const afterFirst = proofs;
			ok(afterFirst > 0);
			await api.signIn();
			deepEqual(proofs, afterFirst);
		});

		it("should refuse a step when the tree no longer holds the steps already done", async () => {
			await johnDoe();
			const api = new AuthDanceApi({
				...apiOptions,
				choreography: ({ path }) => (path.length === 0 ? sequence("email", "password") : sequence("email2", "password")),
			});
			const result1 = await api.signIn();
			await rejects(
				() => api.submitPrompt({ name: "email", value: "john.doe@example.com", state: result1.state }),
				isCode("COMPONENT_NOT_IN_CHOREOGRAPHY"),
			);
		});

		it("should check a removal against the tree of the identity", async () => {
			const identity = await ada();
			const api = new AuthDanceApi({
				...apiOptions,
				choreography: byDomain,
				components: { email, password, "sso:acme": ssoComponent(() => identity.id) },
			});
			const { tokens } = await signInAsAda(api);
			// The organization signs in through its provider, so the identity needs no password.
			const removal = await api.unenroll({ name: "password", access_token: tokens.access_token });
			ok(removal.prompt.kind === "input" && removal.prompt.type === "confirmation");
			ok("success" in (await api.submitPrompt({ name: "password", value: true, state: removal.state })));
			await rejects(() => api.unenroll({ name: "sso:acme", access_token: tokens.access_token }), isCode("WOULD_LOCK_OUT"));
		});

		it("should derive the recovery from the tree of the identity", async () => {
			await johnDoe();
			await ada();
			const api = new AuthDanceApi({
				...apiOptions,
				choreography: byDomain,
				components: { email, password, "sso:acme": ssoComponent(() => "") },
			});
			async function proveInbox(address: string): Promise<() => Promise<unknown>> {
				const result1 = await api.recover({ name: "password" });
				ok(result1.prompt.kind === "input" && result1.prompt.name === "email");
				const result2 = await api.submitPrompt({ name: "email", value: address, state: result1.state });
				ok("state" in result2);
				await api.sendPrompt({ name: "email", locale: "en", state: result2.state });
				const code = channelEmail.messages.at(-1)!.content["text/x-code"];
				return () => api.submitPrompt({ name: "email", value: code, state: result2.state });
			}
			// Once the address is proven, the tree of the organization holds no password to recover.
			await rejects(await proveInbox("ada@acme.example"), isCode("COMPONENT_NOT_RECOVERABLE"));
			// An address outside the organization recovers its password.
			const result3 = (await (await proveInbox("john.doe@example.com"))()) as AuthDanceResponseState;
			ok(result3.prompt.kind === "input" && result3.prompt.name === "password");
		});

		it("should disable the flow the function returns false for, and no other", async () => {
			await johnDoe();
			const { tokens } = await signInAsJohnDoe(api);
			const access_token = tokens.access_token;
			const starts: Record<AuthDanceChoreographyFlow, (on: AuthDanceApi) => Promise<unknown>> = {
				"sign-in": (on) => on.signIn(),
				"sign-up": (on) => on.signUp(),
				enroll: (on) => on.enroll({ name: "email2", access_token }),
				unenroll: (on) => on.unenroll({ name: "password", access_token }),
				rotate: (on) => on.rotate({ name: "password", access_token }),
				recover: (on) => on.recover({ name: "password" }),
				subscribe: (on) => on.subscribe({ name: "sms", access_token }),
				unsubscribe: (on) => on.unsubscribe({ name: "sms", access_token }),
				delete: (on) => on.delete({ access_token }),
			};
			const flows = Object.keys(starts) as AuthDanceChoreographyFlow[];
			for (const disabled of flows) {
				const asked = new Set<string>();
				const api = new AuthDanceApi({
					...apiOptions,
					// One session starts every management flow nine times.
					limits: { identity: { manage: { limit: 100, window: 300 } } },
					choreography: (context) => {
						asked.add(context.flow);
						return without(new Set([disabled]))(context);
					},
				});
				for (const flow of flows) {
					const failure = await starts[flow](api).then(
						() => undefined,
						(error) => (error instanceof AuthDanceError ? error.code : String(error)),
					);
					deepEqual(failure === "FLOW_DISABLED", flow === disabled, `${flow} with ${disabled} disabled: ${failure}`);
				}
				// Each flow asks under its own name, a flow that walks no tree included.
				deepEqual([...asked].sort(), [...flows].sort());
			}
		});

		it("should run every flow of a tree, which disables none", async () => {
			await johnDoe();
			const { tokens } = await signInAsJohnDoe(api);
			const started = await api.delete({ access_token: tokens.access_token });
			ok(started.prompt.kind === "input" && started.prompt.type === "confirmation");
			ok("state" in (await api.signUp()));
		});

		it("should stop a dance in progress once the function returns false for its flow", async () => {
			await johnDoe();
			const disabled = new Set<string>();
			const api = new AuthDanceApi({ ...apiOptions, choreography: without(disabled) });
			const { tokens, identity } = await signInAsJohnDoe(api);
			const access_token = tokens.access_token;

			const signIn = await api.signIn();
			const signUp = await api.signUp();
			const recover = await api.recover({ name: "password" });
			const enroll = await api.enroll({ name: "email2", access_token });
			const rotate = await api.rotate({ name: "password", access_token });
			const subscribe = await api.subscribe({ name: "sms", access_token });
			const remove = await api.delete({ access_token });
			for (const flow of ["sign-in", "sign-up", "recover", "enroll", "rotate", "subscribe", "delete"]) {
				disabled.add(flow);
			}
			const address = "john.doe@example.com";
			await rejects(() => api.submitPrompt({ name: "email", value: address, state: signIn.state }), isCode("FLOW_DISABLED"));
			await rejects(() => api.sendPrompt({ name: "email", locale: "en", state: signIn.state }), isCode("FLOW_DISABLED"));
			await rejects(() => api.submitPrompt({ name: "email", value: "jane@example.com", state: signUp.state }), isCode("FLOW_DISABLED"));
			await rejects(() => api.submitPrompt({ name: "email", value: address, state: recover.state }), isCode("FLOW_DISABLED"));
			await rejects(() => api.submitPrompt({ name: "email2", value: "john2@example.com", state: enroll.state }), isCode("FLOW_DISABLED"));
			await rejects(() => api.submitPrompt({ name: "password", value: "bar", state: rotate.state }), isCode("FLOW_DISABLED"));
			await rejects(() => api.submitPrompt({ name: "sms", value: "5551234567", state: subscribe.state }), isCode("FLOW_DISABLED"));
			await rejects(() => api.submitPrompt({ name: "identity", value: true, state: remove.state }), isCode("FLOW_DISABLED"));
			// The delete did not run.
			ok(await storage.getIdentity(identity.id));
			deepEqual(channelEmail.messages, []);
		});

		it("should stop a removal at its confirmation once the function returns false for its flow", async () => {
			await seedIdentity({ name: "John Doe" }, async (seed) => [
				...(await email.getIdentityComponent("email", "john.doe@example.com", true)),
				...(await email2.getIdentityComponent("email2", "john.doe2@example.com", true)),
				...(await password.getIdentityComponent("password", "foo", true, seed("password"))),
			]);
			const disabled = new Set<string>();
			const api = new AuthDanceApi({ ...apiOptions, choreography: without(disabled) });
			const { tokens, identity } = await signInAsJohnDoe(api);
			const unenroll = await api.unenroll({ name: "email2", access_token: tokens.access_token });
			disabled.add("unenroll");
			await rejects(() => api.submitPrompt({ name: "email2", value: true, state: unenroll.state }), isCode("FLOW_DISABLED"));
			ok((await storage.getIdentity(identity.id))?.components.some((c) => c.component === "email2"));
		});

		it("should disable a flow for one identity", async () => {
			await johnDoe();
			const suspended = await seedIdentity({ name: "Jane Doe", suspended: true }, async (seed) => [
				...(await email.getIdentityComponent("email", "jane.doe@example.com", true)),
				...(await password.getIdentityComponent("password", "foo", true, seed("password"))),
			]);
			const api = new AuthDanceApi({
				...apiOptions,
				// The answer changes only once the password proved control, so the address alone learns nothing.
				choreography: ({ flow, path, identity }) =>
					!(flow === "sign-in" && path.includes("password") && identity?.data?.suspended) && sequence("email", "password"),
			});
			const result1 = await api.signIn();
			const result2 = await api.submitPrompt({ name: "email", value: "jane.doe@example.com", state: result1.state });
			ok("state" in result2);
			ok(promptType(result2) === "password");
			await rejects(() => api.submitPrompt({ name: "password", value: "bar", state: result2.state }), isCode("INVALID_PROMPT_VALUE"));
			await rejects(() => api.submitPrompt({ name: "password", value: "foo", state: result2.state }), isCode("FLOW_DISABLED"));
			deepEqual(await storage.listSession(suspended.id), []);
			await signInAsJohnDoe(api);
		});

		it("should disable a recover that has an entry in the recovery option", async () => {
			await johnDoe();
			const api = new AuthDanceApi({
				...apiOptions,
				choreography: without(new Set(["recover"])),
				// With a function, the constructor does not check that the key is a step of the choreography.
				recovery: { password: sequence("email") },
			});
			await rejects(() => api.recover({ name: "password" }), isCode("FLOW_DISABLED"));
			await signInAsJohnDoe(api);
		});

		it("should stop a recovery after its dance once the function returns false for a recover", async () => {
			await johnDoe();
			const disabled = new Set<string>();
			const api = new AuthDanceApi({ ...apiOptions, choreography: without(disabled) });
			const result1 = await api.recover({ name: "password" });
			const result2 = await api.submitPrompt({ name: "email", value: "john.doe@example.com", state: result1.state });
			ok("state" in result2);
			await api.sendPrompt({ name: "email", locale: "en", state: result2.state });
			const code = channelEmail.messages.at(-1)!.content["text/x-code"];
			const result3 = await api.submitPrompt({ name: "email", value: code, state: result2.state });
			ok("state" in result3);
			ok(promptType(result3) === "password");
			disabled.add("recover");
			// The recovery dance is complete. The step that collects the replacement walks no tree.
			await rejects(() => api.submitPrompt({ name: "password", value: "bar", state: result3.state }), isCode("FLOW_DISABLED"));
			await rejects(() => api.sendPrompt({ name: "email", locale: "en", state: result2.state }), isCode("FLOW_DISABLED"));
			await rejects(() => api.back({ state: result3.state }), isCode("FLOW_DISABLED"));
		});
	});

	describe("reset", () => {
		// The address, its one-time code and the new password.
		async function recoverPassword(on: AuthDanceApi): Promise<void> {
			const result1 = await on.recover({ name: "password" });
			const result2 = await on.submitPrompt({ name: "email", value: "john.doe@example.com", state: result1.state });
			ok("state" in result2);
			await on.sendPrompt({ name: "email", locale: "en", state: result2.state });
			const result3 = await on.submitPrompt({
				name: "email",
				value: channelEmail.messages.at(-1)!.content["text/x-code"],
				state: result2.state,
			});
			ok("state" in result3);
			const result4 = await on.submitPrompt({ name: "password", value: "bar", state: result3.state });
			ok("success" in result4);
		}

		async function rotatePassword(on: AuthDanceApi, access_token: string): Promise<void> {
			const result1 = await on.rotate({ name: "password", access_token });
			const result2 = await on.submitPrompt({ name: "password", value: "bar", state: result1.state });
			ok("success" in result2);
		}

		it("should end every session when the owner recovers the password", async () => {
			// The audit PoC: a thief kept a session after the owner reset the password.
			await johnDoe();
			const owner = await signInAsJohnDoe(api);
			const thief = await signInAsJohnDoe(api);
			await recoverPassword(api);
			await rejects(() => api.refreshToken(thief.tokens.refresh_token), failsWith("SESSION_NOT_FOUND"));
			await rejects(() => api.refreshToken(owner.tokens.refresh_token), failsWith("SESSION_NOT_FOUND"));
		});

		it("should end every other session when the owner rotates the password, the grants of the oauth2 module too", async () => {
			await johnDoe();
			const owner = await signInAsJohnDoe(api);
			const thief = await signInAsJohnDoe(api);
			// A thief with a session can give a grant to a client of their own.
			await storage.createSession({
				identityId: owner.identity.id,
				client_id: "cli_thief",
				scopes: ["account"],
				expireAt: new Date(owner.session.expireAt),
			});
			await rotatePassword(api, owner.tokens.access_token);
			await rejects(() => api.refreshToken(thief.tokens.refresh_token), failsWith("SESSION_NOT_FOUND"));
			ok(await api.refreshToken(owner.tokens.refresh_token));
			deepEqual(
				(await storage.listSession(owner.identity.id)).map((session) => session.id),
				[owner.session.id],
			);
		});

		it("should keep the other sessions when the deployment opts out", async () => {
			const keeping = new AuthDanceApi({ ...apiOptions, revokeSessionsOnReset: false });
			await johnDoe();
			const owner = await signInAsJohnDoe(keeping);
			const other = await signInAsJohnDoe(keeping);
			await rotatePassword(keeping, owner.tokens.access_token);
			ok(await keeping.refreshToken(other.tokens.refresh_token));
		});

		it("should keep the other sessions when the owner enrolls a component", async () => {
			await johnDoe();
			const owner = await signInAsJohnDoe(api);
			const other = await signInAsJohnDoe(api);
			const result1 = await api.enroll({ name: "email2", access_token: owner.tokens.access_token });
			const result2 = await api.submitPrompt({ name: "email2", value: "john.doe2@example.com", state: result1.state });
			ok("state" in result2);
			await api.sendPrompt({ name: "email2", locale: "en", state: result2.state });
			const result3 = await api.submitPrompt({
				name: "email2",
				value: channelEmail2.messages[0].content["text/x-code"],
				state: result2.state,
			});
			ok("success" in result3);
			ok(await api.refreshToken(other.tokens.refresh_token));
		});
	});

	describe("email address", () => {
		// The three steps of a sign-up through sequence("email", "password").
		async function signUp(address: unknown): Promise<AuthDanceResponseTokens> {
			const result1 = await api.signUp();
			const result2 = await api.submitPrompt({ name: "email", value: address, state: result1.state });
			ok("state" in result2);
			await api.sendPrompt({ name: "email", locale: "en", state: result2.state });
			const result3 = await api.submitPrompt({
				name: "email",
				value: channelEmail.messages.at(-1)!.content["text/x-code"],
				state: result2.state,
			});
			ok("state" in result3);
			const result4 = await api.submitPrompt({ name: "password", value: "foo", state: result3.state });
			ok("tokens" in result4);
			return result4;
		}

		it("should refuse a second identity for one mailbox", async () => {
			// The audit PoC: Victim@Example.com and victim@example.com were two identities for one inbox.
			await signUp("Victim@Example.com");
			await rejects(() => signUp("victim@example.com"), failsWith("IDENTIFICATION_TAKEN"));
		});

		it("should sign in with another spelling of the address", async () => {
			const signedUp = await signUp("victim@example.com");
			const result1 = await api.signIn();
			const result2 = await api.submitPrompt({ name: "email", value: "  VICTIM@example.COM ", state: result1.state });
			ok("state" in result2);
			const result3 = await api.submitPrompt({ name: "password", value: "foo", state: result2.state });
			ok("tokens" in result3);
			deepEqual(result3.identity.id, signedUp.identity.id);
		});

		it("should refuse a value that is not one address", async () => {
			const result1 = await api.signUp();
			await rejects(() => api.submitPrompt({ name: "email", value: {}, state: result1.state }), failsWith("INVALID_PROMPT_VALUE"));
		});

		it("should send the code to the normalized address", async () => {
			const signedUp = await signUp("Victim@Example.com");
			deepEqual(channelEmail.messages[0].recipient.data, { email: "victim@example.com" });
			const identity = await storage.getIdentity(signedUp.identity.id);
			ok(identity?.components.some((c) => c.kind === "identification" && c.identification === "victim@example.com"));
			ok(identity?.components.some((c) => c.kind === "challenge" && c.component === "otp" && c.data?.recipient === "victim@example.com"));
		});
	});

	describe("subscribe recipient", () => {
		async function startSubscribe(on: AuthDanceApi, name: string): Promise<AuthDanceResponseState> {
			await johnDoe();
			const signedIn = await signInAsJohnDoe(on);
			return on.subscribe({ name, access_token: signedIn.tokens.access_token });
		}

		it("should refuse a recipient that is not one clean string", async () => {
			// The audit PoC: an array and a header injection reached the delivery adapter as they came.
			const started = await startSubscribe(api, "sms");
			for (const value of [["a@x", "b@x"], { to: "a@x" }, "victim@example.com\r\nBcc: other@example.com", "", "  "]) {
				await rejects(() => api.submitPrompt({ name: "sms", value, state: started.state }), failsWith("INVALID_PROMPT_VALUE"));
			}
			deepEqual(channelSms.messages, []);
		});

		it("should take a recipient of any length", async () => {
			// A push subscription, an endpoint and two keys, is longer than any email address.
			const recipient = JSON.stringify({ endpoint: `https://push.example.com/${"x".repeat(2000)}`, p256dh: "y", auth: "z" });
			const started = await startSubscribe(api, "sms");
			const result1 = await api.submitPrompt({ name: "sms", value: recipient, state: started.state });
			ok("state" in result1);
			await api.sendPrompt({ name: "sms", locale: "en", state: result1.state });
			deepEqual(channelSms.messages[0].recipient.data, { sms: recipient });
		});

		it("should store the record the channel builds, and send the code to it", async () => {
			const received: unknown[] = [];
			const spy: AuthDanceChannel = {
				sendMessage: (message) => channelSms.sendMessage(message),
				getPrompt: (context) => channelSms.getPrompt(context),
				getIdentityChannel: async (channel, value, confirmed) => {
					received.push(value);
					return { kind: "channel", component: channel, confirmed, data: { phone: `+1${value}` } };
				},
			};
			const spied = new AuthDanceApi({ ...apiOptions, channels: { ...apiOptions.channels, sms: spy } });
			const started = await startSubscribe(spied, "sms");
			const result1 = await spied.submitPrompt({ name: "sms", value: " 5551234567 ", state: started.state });
			ok("state" in result1);
			// The library trims the value before the channel reads it.
			deepEqual(received, ["5551234567"]);
			await spied.sendPrompt({ name: "sms", locale: "en", state: result1.state });
			deepEqual(channelSms.messages[0].recipient.data, { phone: "+15551234567" });
			const result2 = await spied.submitPrompt({ name: "sms", value: channelSms.messages[0].content["text/x-code"], state: result1.state });
			ok("success" in result2);
			const identity = await storage.getIdentityByIdentification("email", "john.doe@example.com");
			deepEqual(
				identity?.components.find((c) => c.kind === "channel" && c.component === "sms"),
				{ kind: "channel", component: "sms", confirmed: true, data: { phone: "+15551234567" } },
			);
		});

		it("should refuse a recipient when the channel fails on it", async () => {
			const broken: AuthDanceChannel = {
				sendMessage: () => Promise.resolve(),
				getPrompt: (context) => channelSms.getPrompt(context),
				getIdentityChannel: () => Promise.reject(new Error("the channel holds the raw value 5551234567")),
			};
			const api2 = new AuthDanceApi({ ...apiOptions, channels: { ...apiOptions.channels, sms: broken } });
			const started = await startSubscribe(api2, "sms");
			await rejects(
				() => api2.submitPrompt({ name: "sms", value: "5551234567", state: started.state }),
				(error) => error instanceof AuthDanceError && error.code === "INVALID_PROMPT_VALUE" && error.cause === undefined,
			);
		});

		it("should refuse a record under another name", async () => {
			const renaming: AuthDanceChannel = {
				sendMessage: () => Promise.resolve(),
				getPrompt: (context) => channelSms.getPrompt(context),
				getIdentityChannel: async (_channel, value, confirmed) => ({
					kind: "channel",
					component: "email",
					confirmed,
					data: { email: value },
				}),
			};
			const api2 = new AuthDanceApi({ ...apiOptions, channels: { ...apiOptions.channels, sms: renaming } });
			const started = await startSubscribe(api2, "sms");
			await rejects(() => api2.submitPrompt({ name: "sms", value: "5551234567", state: started.state }), failsWith("INVALID_PROMPT_VALUE"));
		});
	});

	// These buckets are keyed on the identity or session. Per-address buckets live at the edge, see app.test.ts.
	describe("rate limit", () => {
		function limitedApi(options: Pick<AuthDanceApiOptions, "durations" | "limits">): AuthDanceApi {
			return new AuthDanceApi({ ...apiOptions, ...options });
		}

		it("should stop guessing a password once the verify bucket is exhausted", async () => {
			const api = limitedApi({
				limits: { identity: { verify: { limit: 2, window: 60 } } },
			});
			await johnDoe();
			const result1 = await api.signIn();
			// The identification resolves the identity. Every guess after it is attributable to that identity.
			const result2 = await api.submitPrompt({
				name: "email",
				value: "john.doe@example.com",
				state: result1.state,
			});
			ok("state" in result2);
			for (let attempt = 0; attempt < 2; attempt++) {
				await rejects(
					() =>
						api.submitPrompt({
							name: "password",
							value: "nope",
							state: result2.state,
						}),
					(error) => error instanceof AuthDanceError && error.code === "INVALID_PROMPT_VALUE",
				);
			}
			await rejects(
				() =>
					api.submitPrompt({
						name: "password",
						value: "nope",
						state: result2.state,
					}),
				(error) => error instanceof AuthDanceError && error.code === "RATE_LIMITED",
			);
			// The bucket is consumed before the value is read, so the correct password fares no better.
			await rejects(
				() =>
					api.submitPrompt({
						name: "password",
						value: "foo",
						state: result2.state,
					}),
				(error) => error instanceof AuthDanceError && error.code === "RATE_LIMITED",
			);
		});

		it("should not bucket a step no identity is attributable to yet", async () => {
			const api = limitedApi({
				limits: { identity: { verify: { limit: 1, window: 60 } } },
			});
			// Probing for addresses resolves nothing, so there is no subject to bucket on.
			for (let attempt = 0; attempt < 4; attempt++) {
				const result = await api.signIn();
				await rejects(
					() =>
						api.submitPrompt({
							name: "email",
							value: `nobody${attempt}@example.com`,
							state: result.state,
						}),
					(error) => error instanceof AuthDanceError && error.code === "INVALID_PROMPT_VALUE",
				);
			}
		});

		it("should stop starting management flows once the manage bucket is exhausted", async () => {
			const api = limitedApi({
				limits: { identity: { manage: { limit: 1, window: 60 } } },
			});
			await johnDoe();
			const result1 = await api.signIn();
			const result2 = await api.submitPrompt({
				name: "email",
				value: "john.doe@example.com",
				state: result1.state,
			});
			ok("state" in result2);
			const result3 = await api.submitPrompt({
				name: "password",
				value: "foo",
				state: result2.state,
			});
			ok("tokens" in result3);
			const access_token = result3.tokens.access_token;
			const enrolled = await api.enroll({ name: "email2", access_token });
			ok(enrolled.state);
			// One bucket for every management flow, keyed on the session.
			await rejects(
				() => api.unenroll({ name: "password", access_token }),
				(error) => error instanceof AuthDanceError && error.code === "RATE_LIMITED",
			);
		});

		it("should stop draining a channel once the send bucket is exhausted", async () => {
			const api = limitedApi({
				limits: { identity: { send: { limit: 1, window: 60 } } },
			});
			await johnDoe();
			const result1 = await api.signIn();
			const result2 = await api.submitPrompt({
				name: "email",
				value: "john.doe@example.com",
				state: result1.state,
			});
			ok("state" in result2);
			// The bucket is on sending, not on the flow.
			const result3 = await api.submitPrompt({
				name: "password",
				value: "foo",
				state: result2.state,
			});
			ok("tokens" in result3);
			const rotating = await api.rotate({
				name: "email",
				access_token: result3.tokens.access_token,
			});
			const sent = await api.sendPrompt({
				name: "email",
				locale: "en",
				state: rotating.state,
			});
			ok(sent.success);
			deepEqual(channelEmail.messages.length, 1);
			await rejects(
				() =>
					api.sendPrompt({
						name: "email",
						locale: "en",
						state: rotating.state,
					}),
				(error) => error instanceof AuthDanceError && error.code === "RATE_LIMITED",
			);
			deepEqual(channelEmail.messages.length, 1);
		});

		it("should stop guessing a sign-up code once the verify bucket is exhausted, across replays", async () => {
			const api = limitedApi({});
			const result1 = await api.signUp();
			// The address is the first hit on the identity the state carries.
			const result2 = await api.submitPrompt({ name: "email", value: "john.doe@example.com", state: result1.state });
			ok("state" in result2);
			for (let attempt = 0; attempt < 9; attempt++) {
				await rejects(
					() => api.submitPrompt({ name: "email", value: "not-a-code", state: result2.state }),
					(error) => error instanceof AuthDanceError && error.code === "INVALID_VALIDATION_VALUE",
				);
			}
			await rejects(
				() => api.submitPrompt({ name: "email", value: "not-a-code", state: result2.state }),
				(error) => error instanceof AuthDanceError && error.code === "RATE_LIMITED",
			);
			// A replay of the first state keeps the identity id, and so the bucket.
			await rejects(
				() => api.submitPrompt({ name: "email", value: "john.doe@example.com", state: result1.state }),
				(error) => error instanceof AuthDanceError && error.code === "RATE_LIMITED",
			);
		});

		it("should stop mailing one address from many sign-up states", async () => {
			// The audit PoC: one sign-up state per message mailed one address without limit.
			const api = limitedApi({});
			const sendFromNewState = async (address: string) => {
				const result1 = await api.signUp();
				const result2 = await api.submitPrompt({ name: "email", value: address, state: result1.state });
				ok("state" in result2);
				return api.sendPrompt({ name: "email", locale: "en", state: result2.state });
			};
			for (let attempt = 0; attempt < 5; attempt++) {
				ok((await sendFromNewState("victim@example.com")).success);
			}
			await rejects(
				() => sendFromNewState("victim@example.com"),
				(error) => error instanceof AuthDanceError && error.code === "RATE_LIMITED",
			);
			deepEqual(channelEmail.messages.length, 5);
			// Another address keeps its own bucket.
			ok((await sendFromNewState("other@example.com")).success);
		});

		it("should key the recipient bucket on a hash, never on the address", async () => {
			const keys: string[] = [];
			const limiter = new MemoryRateLimiterProvider();
			const api = new AuthDanceApi({
				...apiOptions,
				storage: new AuthDanceStorage({
					identity: new MemoryIdentityProvider(),
					kv: new MemoryKvProvider(),
					rate_limiter: {
						limit: (key, limit, window) => {
							keys.push(key);
							return limiter.limit(key, limit, window);
						},
					},
				}),
			});
			const result1 = await api.signUp();
			const result2 = await api.submitPrompt({ name: "email", value: "victim@example.com", state: result1.state });
			ok("state" in result2);
			await api.sendPrompt({ name: "email", locale: "en", state: result2.state });
			const recipientKeys = keys.filter((key) => key.startsWith("recipient:"));
			deepEqual(recipientKeys.length, 1);
			ok(/^recipient:[0-9a-f]{64}$/.test(recipientKeys[0]));
			ok(!keys.some((key) => key.includes("@")));
		});

		it("should keep the retryAfter hint out of the serialised error", async () => {
			const api = limitedApi({
				limits: { identity: { refresh: { limit: 1, window: 60 } } },
			});
			await johnDoe();
			const result1 = await api.signIn();
			const result2 = await api.submitPrompt({
				name: "email",
				value: "john.doe@example.com",
				state: result1.state,
			});
			ok("state" in result2);
			const result3 = await api.submitPrompt({
				name: "password",
				value: "foo",
				state: result2.state,
			});
			ok("tokens" in result3);
			await api.refreshToken(result3.tokens.refresh_token);
			await rejects(
				() => api.refreshToken(result3.tokens.refresh_token),
				(error) => error instanceof AuthDanceError && error.code === "RATE_LIMITED",
			);
		});
	});

	// A hook tells a deployment that something changed. These cases assert which hook fires, in which order, and with what on it.
	describe("hooks", () => {
		interface HookRecord {
			hook: string;
			flow: string;
			identityId: string;
			name?: string;
			sessionId?: string;
		}

		function recorder(): { records: HookRecord[]; hooks: AuthDanceApiHooks } {
			const records: HookRecord[] = [];
			const identityHook =
				(hook: string) =>
				(event: AuthDanceIdentityEvent): void => {
					records.push({ hook, flow: event.flow, identityId: event.identity.id, name: event.name });
				};
			const sessionHook =
				(hook: string) =>
				(event: AuthDanceSessionEvent): void => {
					records.push({ hook, flow: event.flow, identityId: event.identity.id, sessionId: event.session.id });
				};
			return {
				records,
				hooks: {
					onIdentityCreated: identityHook("onIdentityCreated"),
					onIdentityUpdated: identityHook("onIdentityUpdated"),
					onIdentityDeleted: identityHook("onIdentityDeleted"),
					onSessionCreated: sessionHook("onSessionCreated"),
					onSessionRefreshed: sessionHook("onSessionRefreshed"),
					onSessionDeleted: sessionHook("onSessionDeleted"),
				},
			};
		}

		function recordingApi(): { records: HookRecord[]; api: AuthDanceApi } {
			const { records, hooks } = recorder();
			return { records, api: new AuthDanceApi({ ...apiOptions, hooks }) };
		}

		it("should report a sign-up as a new identity and then its first session", async () => {
			const { records, api } = recordingApi();
			const result1 = await api.signUp();
			const result2 = await api.submitPrompt({
				name: "email",
				value: "john.doe@example.com",
				state: result1.state,
			});
			ok("state" in result2);
			await api.sendPrompt({ name: "email", locale: "en", state: result2.state });
			const code = channelEmail.messages[0].content["text/x-code"];
			ok(code);
			const result3 = await api.submitPrompt({
				name: "email",
				value: code,
				state: result2.state,
			});
			ok("state" in result3);
			// A half-walked sign-up reports nothing. A hook never names an identity a later step could reject.
			deepEqual(records, []);
			const result4 = await api.submitPrompt({
				name: "password",
				value: "bar",
				state: result3.state,
			});
			ok("tokens" in result4);
			// The identity exists before the session that signs it in, and both name the flow that produced them.
			deepEqual(
				records.map((r) => r.hook),
				["onIdentityCreated", "onSessionCreated"],
			);
			deepEqual(
				records.map((r) => r.flow),
				["sign-up", "sign-up"],
			);
			deepEqual(records[0].identityId, result4.identity.id);
			deepEqual(records[1].sessionId, result4.session.id);
		});

		it("should report a sign-in as a session alone", async () => {
			const { records, api } = recordingApi();
			await johnDoe();
			const signedIn = await signInAsJohnDoe(api);
			// A sign-in changes nothing on the identity, so no identity hook fires.
			deepEqual(
				records.map((r) => r.hook),
				["onSessionCreated"],
			);
			deepEqual(records[0].flow, "sign-in");
			deepEqual(records[0].sessionId, signedIn.session.id);
			deepEqual(records[0].identityId, signedIn.identity.id);
		});

		it("should report a refresh on the session the sign-in created", async () => {
			const { records, api } = recordingApi();
			await johnDoe();
			const signedIn = await signInAsJohnDoe(api);
			const refreshed = await api.refreshToken(signedIn.tokens.refresh_token);
			// A refresh mints new tokens on the session that already exists. It creates none.
			deepEqual(
				records.map((r) => r.hook),
				["onSessionCreated", "onSessionRefreshed"],
			);
			deepEqual(records[1].flow, "refresh");
			deepEqual(records[1].sessionId, signedIn.session.id);
			deepEqual(refreshed.session.id, signedIn.session.id);
		});

		it("should report every session a sign-out destroys", async () => {
			const { records, api } = recordingApi();
			await johnDoe();
			const first = await signInAsJohnDoe(api);
			const second = await signInAsJohnDoe(api);
			const signedOut = await api.signOut(first.tokens.access_token, true);
			ok(signedOut.success);
			// One event for each session, not one for the sweep.
			const deleted = records.filter((r) => r.hook === "onSessionDeleted");
			deepEqual(
				deleted.map((r) => r.flow),
				["sign-out", "sign-out"],
			);
			deepEqual(deleted.map((r) => r.sessionId).sort(), [first.session.id, second.session.id].sort());
		});

		it("should report an enroll with the component it added", async () => {
			const { records, api } = recordingApi();
			await johnDoe();
			const signedIn = await signInAsJohnDoe(api);
			const enrolling = await api.enroll({
				name: "email2",
				access_token: signedIn.tokens.access_token,
			});
			const collected = await api.submitPrompt({
				name: "email2",
				value: "john.doe2@example.com",
				state: enrolling.state,
			});
			ok("state" in collected);
			await api.sendPrompt({ name: "email2", locale: "en", state: collected.state });
			const code = channelEmail2.messages[0].content["text/x-code"];
			ok(code);
			const done = await api.submitPrompt({
				name: "email2",
				value: code,
				state: collected.state,
			});
			ok("success" in done);
			const updated = records.filter((r) => r.hook === "onIdentityUpdated");
			deepEqual(updated.length, 1);
			deepEqual(updated[0].flow, "enroll");
			deepEqual(updated[0].name, "email2");
			deepEqual(updated[0].identityId, signedIn.identity.id);
		});

		it("should report a subscribe with the channel it added", async () => {
			const { records, api } = recordingApi();
			await johnDoe();
			const signedIn = await signInAsJohnDoe(api);
			const subscribing = await api.subscribe({
				name: "sms",
				access_token: signedIn.tokens.access_token,
			});
			const collected = await api.submitPrompt({
				name: "sms",
				value: "5551234567",
				state: subscribing.state,
			});
			ok("state" in collected);
			await api.sendPrompt({ name: "sms", locale: "en", state: collected.state });
			const code = channelSms.messages[0].content["text/x-code"];
			ok(code);
			const done = await api.submitPrompt({
				name: "sms",
				value: code,
				state: collected.state,
			});
			ok("success" in done);
			const updated = records.filter((r) => r.hook === "onIdentityUpdated");
			deepEqual(updated.length, 1);
			deepEqual(updated[0].flow, "subscribe");
			// A channel names itself the same way a component does, so one field carries both.
			deepEqual(updated[0].name, "sms");
		});

		it("should report an unenroll with the component it removed", async () => {
			const { records, api } = recordingApi();
			await seedIdentity({ name: "John Doe" }, async (seed) => [
				...(await email.getIdentityComponent("email", "john.doe@example.com", true)),
				...(await password.getIdentityComponent("password", "foo", true, seed("password"))),
				...(await email2.getIdentityComponent("email2", "john.doe2@example.com", true)),
			]);
			const signedIn = await signInAsJohnDoe(api);
			const unenrolling = await api.unenroll({
				name: "email2",
				access_token: signedIn.tokens.access_token,
			});
			const done = await api.submitPrompt({
				name: "email2",
				value: true,
				state: unenrolling.state,
			});
			ok("success" in done);
			const updated = records.filter((r) => r.hook === "onIdentityUpdated");
			deepEqual(updated.length, 1);
			deepEqual(updated[0].flow, "unenroll");
			deepEqual(updated[0].name, "email2");
		});

		it("should report a recovery one time, and mint no session for it", async () => {
			const { records, api } = recordingApi();
			await johnDoe();
			const result1 = await api.recover({ name: "password" });
			const result2 = await api.submitPrompt({
				name: "email",
				value: "john.doe@example.com",
				state: result1.state,
			});
			ok("state" in result2);
			await api.sendPrompt({ name: "email", locale: "en", state: result2.state });
			const code = channelEmail.messages[0].content["text/x-code"];
			ok(code);
			const result3 = await api.submitPrompt({
				name: "email",
				value: code,
				state: result2.state,
			});
			ok("state" in result3);
			const result4 = await api.submitPrompt({
				name: "password",
				value: "bar",
				state: result3.state,
			});
			ok("success" in result4);
			// A recovery reports no session. The identity event names the component it reset.
			deepEqual(
				records.map((r) => r.hook),
				["onIdentityUpdated"],
			);
			deepEqual(records[0].flow, "recover");
			deepEqual(records[0].name, "password");
		});

		it("should report only the sessions of a dance a sign-out of all takes", async () => {
			const { records, api } = recordingApi();
			await johnDoe();
			const signedIn = await signInAsJohnDoe(api);
			await storage.createSession({
				identityId: signedIn.identity.id,
				client_id: "cli_tv",
				scopes: [],
				expireAt: new Date(signedIn.session.expireAt),
			});
			await api.signOut(signedIn.tokens.access_token, true);
			const deleted = records.filter((r) => r.hook === "onSessionDeleted").map((r) => [r.flow, r.sessionId]);
			deepEqual(deleted, [["sign-out", signedIn.session.id]]);
		});

		it("should report the sessions a reset deletes after the identity it changed", async () => {
			const { records, api } = recordingApi();
			await johnDoe();
			const owner = await signInAsJohnDoe(api);
			const other = await signInAsJohnDoe(api);
			records.length = 0;
			const rotated = await api.rotate({ name: "password", access_token: owner.tokens.access_token });
			ok("success" in (await api.submitPrompt({ name: "password", value: "bar", state: rotated.state })));
			deepEqual(
				records.map((r) => [r.hook, r.flow, r.sessionId]),
				[
					["onIdentityUpdated", "rotate", undefined],
					["onSessionDeleted", "rotate", other.session.id],
				],
			);

			records.length = 0;
			const result1 = await api.recover({ name: "password" });
			const result2 = await api.submitPrompt({ name: "email", value: "john.doe@example.com", state: result1.state });
			ok("state" in result2);
			await api.sendPrompt({ name: "email", locale: "en", state: result2.state });
			const result3 = await api.submitPrompt({
				name: "email",
				value: channelEmail.messages.at(-1)!.content["text/x-code"],
				state: result2.state,
			});
			ok("state" in result3);
			ok("success" in (await api.submitPrompt({ name: "password", value: "baz", state: result3.state })));
			deepEqual(
				records.map((r) => [r.hook, r.flow, r.sessionId]),
				[
					["onIdentityUpdated", "recover", undefined],
					["onSessionDeleted", "recover", owner.session.id],
				],
			);
		});

		it("should report every session of a delete before the identity itself", async () => {
			const { records, api } = recordingApi();
			await johnDoe();
			const first = await signInAsJohnDoe(api);
			const second = await signInAsJohnDoe(api);
			const deleting = await api.delete({ access_token: first.tokens.access_token });
			const done = await api.submitPrompt({
				name: "identity",
				value: true,
				state: deleting.state,
			});
			ok("success" in done);
			deepEqual(
				records.map((r) => r.hook),
				["onSessionCreated", "onSessionCreated", "onSessionDeleted", "onSessionDeleted", "onIdentityDeleted"],
			);
			deepEqual(
				records
					.slice(2, 4)
					.map((r) => r.sessionId)
					.sort(),
				[first.session.id, second.session.id].sort(),
			);
			// The identity comes last and carries the record as it stood before the delete.
			deepEqual(records[4].flow, "delete");
			deepEqual(records[4].identityId, first.identity.id);
			deepEqual(await storage.getIdentity(first.identity.id), undefined);
		});

		it("should await a hook before it answers the caller", async () => {
			let published = false;
			const api = new AuthDanceApi({
				...apiOptions,
				hooks: {
					onSessionCreated: async () => {
						await new Promise((resolve) => setTimeout(resolve, 10));
						published = true;
					},
				},
			});
			await johnDoe();
			await signInAsJohnDoe(api);
			// The hook finishes before the caller reads the tokens.
			ok(published);
		});

		it("should not fail a flow when a hook rejects", async () => {
			const boom = new Error("the queue is down");
			const errors: AuthDanceHookErrorEvent[] = [];
			const api = new AuthDanceApi({
				...apiOptions,
				hooks: {
					onSessionCreated: () => Promise.reject(boom),
					onError: (event) => {
						errors.push(event);
					},
				},
			});
			await johnDoe();
			// The tokens are minted before the hook runs.
			const signedIn = await signInAsJohnDoe(api);
			ok(signedIn.tokens.access_token);
			deepEqual(errors.length, 1);
			deepEqual(errors[0].hook, "onSessionCreated");
			deepEqual(errors[0].cause, boom);
		});

		it("should keep a rejecting onError out of the flow too", async () => {
			const api = new AuthDanceApi({
				...apiOptions,
				hooks: {
					onSessionCreated: () => Promise.reject(new Error("the queue is down")),
					onError: () => Promise.reject(new Error("the log is down as well")),
				},
			});
			await johnDoe();
			const signedIn = await signInAsJohnDoe(api);
			ok(signedIn.tokens.access_token);
		});
	});

	describe("follow-up prompt", () => {
		let followed: AuthDanceComponentContext[];

		// A step of two rounds: an address, then the account at the provider of that address. The second value is an
		// object, as the answer of a provider is.
		const sso: AuthDanceComponent = {
			kind: "identification",
			verifiable: false,
			proves: true,
			getPrompt: async (context) => ({ kind: "input", name: context.name, type: "email", sendable: false }),
			followPrompt: async (value, context) => {
				followed.push(context);
				if (typeof value !== "string") {
					return undefined;
				}
				return {
					prompt: { kind: "input", name: "anything", type: "oauth2", sendable: false, options: { address: value } },
					followUp: { address: value },
				};
			},
			// The second round needs the address of the first one, which the state carries.
			verifyPrompt: async (value, context) =>
				typeof (context.followUp as { address?: unknown } | undefined)?.address === "string" &&
				((await context.storage.getIdentityByIdentification(context.name, (value as { account: string }).account))?.id ?? false),
			getIdentityComponent: async (component, value, confirmed) => [
				{ kind: "identification", component, identification: (value as { account: string }).account, confirmed },
			],
		};

		// The round in progress that a state carries. Only the server can read it: the state is encrypted.
		async function followUpOf(state: string): Promise<unknown> {
			const { payload } = await jwtDecrypt(state, decodeBase64Url(apiOptions.secret));
			return (payload.state as { followUp?: unknown }).followUp;
		}

		function build(overrides: Partial<AuthDanceApiOptions> = {}): AuthDanceApi {
			return new AuthDanceApi({
				...apiOptions,
				choreography: choice(sequence("email", "password"), "sso"),
				components: { ...apiOptions.components, sso },
				...overrides,
			});
		}

		beforeEach(() => {
			followed = [];
		});

		it("should answer a sign-in step at a choice with the next prompt of the same step", async () => {
			const api = build();
			const ada = await seedIdentity({}, () =>
				sso.getIdentityComponent("sso", { account: "account-1" }, true, {} as AuthDanceComponentContext),
			);
			const result1 = await api.signIn();
			ok(result1.prompt.kind === "choice");
			const result2 = await api.submitPrompt({ name: "sso", value: "ada@acme.example", state: result1.state });
			ok("state" in result2);
			// The library gives the prompt the name of the step.
			deepEqual(result2.prompt, { kind: "input", name: "sso", type: "oauth2", sendable: false, options: { address: "ada@acme.example" } });
			const result3 = await api.submitPrompt({ name: "sso", value: { account: "account-1" }, state: result2.state });
			ok("tokens" in result3);
			deepEqual(result3.identity.id, ada.id);
			// The state did not move: the other alternative of the choice is still open after the first round.
			await johnDoe();
			ok((await signInAsJohnDoe(api, result2)).tokens.access_token);
		});

		it("should give no identity to a follow-up of a sign-in", async () => {
			const api = build({ choreography: sequence("email", "sso") });
			await seedIdentity({}, async () => [
				...(await email.getIdentityComponent("email", "john.doe@example.com", true)),
				...(await sso.getIdentityComponent("sso", { account: "account-1" }, true, {} as AuthDanceComponentContext)),
			]);
			const result1 = await api.signIn();
			const result2 = await api.submitPrompt({ name: "email", value: "john.doe@example.com", state: result1.state });
			ok("state" in result2);
			const result3 = await api.submitPrompt({ name: "sso", value: "john.doe@example.com", state: result2.state });
			ok("state" in result3);
			const result4 = await api.submitPrompt({ name: "sso", value: { account: "account-1" }, state: result3.state });
			ok("tokens" in result4);
			deepEqual(
				followed.map((context) => ({ flow: context.flow, name: context.name, identity: context.identity, followUp: context.followUp })),
				[
					{ flow: "sign-in", name: "sso", identity: undefined, followUp: undefined },
					{ flow: "sign-in", name: "sso", identity: undefined, followUp: { address: "john.doe@example.com" } },
				],
			);
		});

		it("should keep what a round kept in the state, for the next round of the same step only", async () => {
			const api = build();
			await seedIdentity({}, () => sso.getIdentityComponent("sso", { account: "account-1" }, true, {} as AuthDanceComponentContext));
			const result1 = await api.signIn();
			// Without the first round, the state carries no address, and the second-round value is refused.
			await rejects(
				api.submitPrompt({ name: "sso", value: { account: "account-1" }, state: result1.state }),
				(error) => error instanceof AuthDanceError && error.code === "INVALID_PROMPT_VALUE",
			);
			const result2 = await api.submitPrompt({ name: "sso", value: "ada@acme.example", state: result1.state });
			ok("state" in result2);
			// A refused value leaves the state of the client as it was, so the client can answer the round again.
			await rejects(
				api.submitPrompt({ name: "sso", value: { account: "unknown" }, state: result2.state }),
				(error) => error instanceof AuthDanceError && error.code === "INVALID_PROMPT_VALUE",
			);
			ok("tokens" in (await api.submitPrompt({ name: "sso", value: { account: "account-1" }, state: result2.state })));
		});

		it("should drop what a round kept from a state that does not come from a follow-up", async () => {
			const api = build({ choreography: sequence("sso", "email") });
			await seedIdentity({}, async () => [
				...(await sso.getIdentityComponent("sso", { account: "account-1" }, true, {} as AuthDanceComponentContext)),
				...(await email.getIdentityComponent("email", "john.doe@example.com", true)),
			]);
			const result1 = await api.signIn();
			const result2 = await api.submitPrompt({ name: "sso", value: "ada@acme.example", state: result1.state });
			ok("state" in result2);
			deepEqual(await followUpOf(result2.state), { component: "sso", data: { address: "ada@acme.example" } });
			const result3 = await api.submitPrompt({ name: "sso", value: { account: "account-1" }, state: result2.state });
			ok("state" in result3);
			deepEqual(await followUpOf(result3.state), undefined);
		});

		it("should drop what a round kept when the owner takes another step of a choice", async () => {
			const api = build();
			await johnDoe();
			const result1 = await api.signIn();
			const result2 = await api.submitPrompt({ name: "sso", value: "ada@acme.example", state: result1.state });
			ok("state" in result2);
			const result3 = await api.submitPrompt({ name: "email", value: "john.doe@example.com", state: result2.state });
			ok("state" in result3);
			deepEqual(await followUpOf(result3.state), undefined);
		});

		it("should answer a sign-up step at a choice with the next prompt of the same step", async () => {
			const api = build();
			const result1 = await api.signUp();
			const result2 = await api.submitPrompt({ name: "sso", value: "ada@acme.example", state: result1.state });
			ok("state" in result2 && result2.prompt.kind === "input" && result2.prompt.name === "sso" && result2.prompt.type === "oauth2");
			const result3 = await api.submitPrompt({ name: "sso", value: { account: "account-1" }, state: result2.state });
			ok("tokens" in result3);
			const identity = await storage.getIdentity(result3.identity.id);
			deepEqual(
				identity?.components.map((c) => c.component),
				["sso"],
			);
			deepEqual(channelEmail.messages.length, 0);
		});

		it("should refuse a follow-up that is not one input prompt", async () => {
			const broken = { ...sso, followPrompt: async () => ({ prompt: { kind: "choice", components: [] } }) as never };
			const api = build({ components: { ...apiOptions.components, sso: broken } });
			const result1 = await api.signIn();
			await rejects(
				api.submitPrompt({ name: "sso", value: "ada@acme.example", state: result1.state }),
				(error) => error instanceof AuthDanceError && error.code === "UNKNOWN",
			);
		});

		it("should not call it for the answer to a validation", async () => {
			let calls = 0;
			const counting = Object.assign(new EmailAuthDanceComponent({ channel: "email", challenge: "otp" }), {
				followPrompt: async () => {
					calls++;
					return undefined;
				},
			});
			const api = build({ choreography: sequence("email", "password"), components: { ...apiOptions.components, email: counting } });
			const result1 = await api.signUp();
			const result2 = await api.submitPrompt({ name: "email", value: "john.doe@example.com", state: result1.state });
			ok("state" in result2);
			await api.sendPrompt({ name: "email", locale: "en", state: result2.state });
			await api.submitPrompt({ name: "email", value: channelEmail.messages[0].content["text/x-code"], state: result2.state });
			deepEqual(calls, 1);
		});
	});

	describe("back", () => {
		function build(overrides: Partial<AuthDanceApiOptions> = {}): AuthDanceApi {
			api = new AuthDanceApi({
				...apiOptions,
				components: {
					...apiOptions.components,
					notice: stub("notice", { skippable: true }),
					extra: stub("extra"),
					gate: stub("gate", { rounds: true }),
				},
				...overrides,
			});
			return api;
		}

		// The one-time code of the last message the channel took, once the library delivered the prompt.
		async function send(state: string, name: string = "email", channel: MemoryAuthDanceChannel = channelEmail): Promise<string> {
			await api.sendPrompt({ name, locale: "en", state });
			const code = channel.messages.at(-1)?.content["text/x-code"];
			ok(code);
			return code;
		}

		beforeEach(async () => {
			build();
			await johnDoe();
		});

		describe("sign-in", () => {
			it("should refuse to go back from the first prompt", async () => {
				const started = await api.signIn();
				await rejects(() => api.back({ state: started.state }), isCode("NO_PREVIOUS_STEP"));
			});

			it("should take back the step and the identity it resolved", async () => {
				const jane = await seedIdentity({ name: "Jane Doe" }, async (seed) => [
					...(await email.getIdentityComponent("email", "jane.doe@example.com", true)),
					...(await password.getIdentityComponent("password", "bar", true, seed("password"))),
				]);
				const started = await api.signIn();
				const next = await api.submitPrompt({ name: "email", value: "john.doe@example.com", state: started.state });
				deepEqual(promptType(next), "password");
				const back = await api.back({ state: (next as AuthDanceResponseState).state });
				deepEqual(promptType(back), "email");
				// Another address resolves another identity: the state holds no identity any more.
				const other = await api.submitPrompt({ name: "email", value: "jane.doe@example.com", state: back.state });
				ok("state" in other);
				const done = await api.submitPrompt({ name: "password", value: "bar", state: other.state });
				ok("tokens" in done);
				deepEqual(done.identity.id, jane.id);
			});

			it("should take back the steps the library skipped with the step before them", async () => {
				build({ choreography: sequence("email", "password", "notice", "extra") });
				const started = await api.signIn();
				const next = await api.submitPrompt({ name: "email", value: "john.doe@example.com", state: started.state });
				ok("state" in next);
				const past = await api.submitPrompt({ name: "password", value: "foo", state: next.state });
				// The notice needs nothing more, so the library went past it.
				deepEqual(promptType(past), "extra");
				const back = await api.back({ state: (past as AuthDanceResponseState).state });
				deepEqual(promptType(back), "password");
				const again = await api.submitPrompt({ name: "password", value: "foo", state: back.state });
				deepEqual(promptType(again), "extra");
				const done = await api.submitPrompt({ name: "extra", value: true, state: (again as AuthDanceResponseState).state });
				ok("tokens" in done);
			});

			it("should take a round in progress back to the first prompt of its step", async () => {
				build({ choreography: sequence("gate", "email", "password") });
				const started = await api.signIn();
				deepEqual(started.prompt.kind === "input" && started.prompt.type, "gate");
				const round = await api.submitPrompt({ name: "gate", value: "x", state: started.state });
				deepEqual(promptType(round), "gate-round");
				const back = await api.back({ state: (round as AuthDanceResponseState).state });
				deepEqual(promptType(back), "gate");
				// The step starts over: the first answer opens the second round again.
				deepEqual(promptType(await api.submitPrompt({ name: "gate", value: "x", state: back.state })), "gate-round");
				await rejects(() => api.back({ state: back.state }), isCode("NO_PREVIOUS_STEP"));
			});
		});

		describe("sign-up", () => {
			it("should take back a value that waits for its validation", async () => {
				const started = await api.signUp();
				const collected = await api.submitPrompt({ name: "email", value: "ada@example.com", state: started.state });
				deepEqual(promptType(collected), "otp");
				const back = await api.back({ state: (collected as AuthDanceResponseState).state });
				deepEqual(promptType(back), "email");
				// The address is gone, so the step collects another one.
				const other = await api.submitPrompt({ name: "email", value: "grace@example.com", state: back.state });
				deepEqual(promptType(other), "otp");
				await rejects(() => api.back({ state: back.state }), isCode("NO_PREVIOUS_STEP"));
			});

			it("should take a validated step back to its validation", async () => {
				const started = await api.signUp();
				const collected = await api.submitPrompt({ name: "email", value: "ada@example.com", state: started.state });
				ok("state" in collected);
				const proven = await api.submitPrompt({ name: "email", value: await send(collected.state), state: collected.state });
				deepEqual(promptType(proven), "password");
				const back = await api.back({ state: (proven as AuthDanceResponseState).state });
				deepEqual(promptType(back), "otp");
				const again = await api.submitPrompt({ name: "email", value: await send(back.state), state: back.state });
				deepEqual(promptType(again), "password");
				const done = await api.submitPrompt({ name: "password", value: "bar", state: (again as AuthDanceResponseState).state });
				ok("tokens" in done);
				const identity = await storage.getIdentity(done.identity.id);
				ok(identity?.components.filter((c) => c.kind !== "channel").every((c) => c.confirmed));
			});

			it("should take back a step with no validation", async () => {
				build({ choreography: sequence("email", "password", "extra") });
				const started = await api.signUp();
				const collected = await api.submitPrompt({ name: "email", value: "ada@example.com", state: started.state });
				ok("state" in collected);
				const proven = await api.submitPrompt({ name: "email", value: await send(collected.state), state: collected.state });
				ok("state" in proven);
				const past = await api.submitPrompt({ name: "password", value: "bar", state: proven.state });
				deepEqual(promptType(past), "extra");
				const back = await api.back({ state: (past as AuthDanceResponseState).state });
				deepEqual(promptType(back), "password");
				// The password is gone, so the step takes another one.
				const again = await api.submitPrompt({ name: "password", value: "baz", state: back.state });
				deepEqual(promptType(again), "extra");
			});
		});

		describe("management", () => {
			it("should take an enroll back to the prompt that collected the value", async () => {
				const { tokens } = await signInAsJohnDoe(api);
				const started = await api.enroll({ name: "email2", access_token: tokens.access_token });
				await rejects(() => api.back({ state: started.state }), isCode("NO_PREVIOUS_STEP"));
				const collected = await api.submitPrompt({ name: "email2", value: "john.doe2@example.com", state: started.state });
				ok("state" in collected);
				const back = await api.back({ state: collected.state });
				deepEqual(back.prompt.kind === "input" && back.prompt.name, "email2");
				ok("state" in (await api.submitPrompt({ name: "email2", value: "john.other@example.com", state: back.state })));
			});

			it("should take a rotate back through both of its rounds", async () => {
				const { tokens } = await signInAsJohnDoe(api);
				const started = await api.rotate({ name: "email", access_token: tokens.access_token });
				deepEqual(started.prompt.kind === "input" && started.prompt.type, "otp");
				await rejects(() => api.back({ state: started.state }), isCode("NO_PREVIOUS_STEP"));
				const proven = await api.submitPrompt({ name: "email", value: await send(started.state), state: started.state });
				deepEqual(promptType(proven), "email");
				const collected = await api.submitPrompt({
					name: "email",
					value: "john.new@example.com",
					state: (proven as AuthDanceResponseState).state,
				});
				deepEqual(promptType(collected), "otp");
				const toCollection = await api.back({ state: (collected as AuthDanceResponseState).state });
				deepEqual(promptType(toCollection), "email");
				const toProof = await api.back({ state: toCollection.state });
				deepEqual(promptType(toProof), "otp");
			});

			it("should take a subscribe back to the prompt of the recipient", async () => {
				const { tokens } = await signInAsJohnDoe(api);
				const started = await api.subscribe({ name: "sms", access_token: tokens.access_token });
				const collected = await api.submitPrompt({ name: "sms", value: "5551234567", state: started.state });
				deepEqual(promptType(collected), "otp");
				const back = await api.back({ state: (collected as AuthDanceResponseState).state });
				deepEqual(promptType(back), "phone");
				await rejects(() => api.back({ state: back.state }), isCode("NO_PREVIOUS_STEP"));
			});

			it("should refuse to go back from a confirmation", async () => {
				const { tokens } = await signInAsJohnDoe(api);
				const started = await api.delete({ access_token: tokens.access_token });
				await rejects(() => api.back({ state: started.state }), isCode("NO_PREVIOUS_STEP"));
			});
		});

		describe("recover", () => {
			it("should take back the address, then the proof of the address", async () => {
				const started = await api.recover({ name: "password" });
				const identified = await api.submitPrompt({ name: "email", value: "john.doe@example.com", state: started.state });
				deepEqual(promptType(identified), "otp");
				const toAddress = await api.back({ state: (identified as AuthDanceResponseState).state });
				deepEqual(promptType(toAddress), "email");
				await rejects(() => api.back({ state: toAddress.state }), isCode("NO_PREVIOUS_STEP"));

				const again = await api.submitPrompt({ name: "email", value: "john.doe@example.com", state: toAddress.state });
				ok("state" in again);
				const verified = await api.submitPrompt({ name: "email", value: await send(again.state), state: again.state });
				deepEqual(promptType(verified), "password");
				const toProof = await api.back({ state: (verified as AuthDanceResponseState).state });
				deepEqual(promptType(toProof), "otp");
				const reverified = await api.submitPrompt({ name: "email", value: await send(toProof.state), state: toProof.state });
				deepEqual(promptType(reverified), "password");
				const done = await api.submitPrompt({ name: "password", value: "bar", state: (reverified as AuthDanceResponseState).state });
				ok("success" in done);
			});
		});
	});

	describe("state store", () => {
		let states: MemoryStateProvider;

		// What the JWE carries. Only the server can read it: the state is encrypted.
		async function payloadOf(state: string): Promise<Record<string, unknown>> {
			return (await jwtDecrypt(state, decodeBase64Url(apiOptions.secret))).payload;
		}

		beforeEach(() => {
			states = new MemoryStateProvider();
			storage = new AuthDanceStorage({
				identity: new MemoryIdentityProvider(),
				kv: new MemoryKvProvider(),
				rate_limiter: new MemoryRateLimiterProvider(),
				state: states,
			});
			api = new AuthDanceApi({ ...apiOptions, storage });
		});

		it("should keep the state in the store, under one id for the whole dance", async () => {
			await johnDoe();
			const started = await api.signIn();
			const first = await payloadOf(started.state);
			ok(typeof first.ref === "string");
			deepEqual(first.state, undefined);
			deepEqual((await states.get(first.ref))?.state.kind, "sign-in");

			const next = await api.submitPrompt({ name: "email", value: "john.doe@example.com", state: started.state });
			ok("state" in next);
			deepEqual((await payloadOf(next.state)).ref, first.ref);
			const record = await states.get(first.ref);
			deepEqual(record?.state.kind === "sign-in" && record.state.path, ["email"]);

			// An earlier JWE of the dance reads the current state: the first JWE answers the password step.
			const done = await api.submitPrompt({ name: "password", value: "foo", state: started.state });
			ok("tokens" in done);
			deepEqual(states.size, 0);
			await rejects(() => api.submitPrompt({ name: "password", value: "foo", state: next.state }), isCode("INVALID_STATE"));
		});

		it("should write a step back to the store", async () => {
			await johnDoe();
			const started = await api.signIn();
			const next = await api.submitPrompt({ name: "email", value: "john.doe@example.com", state: started.state });
			ok("state" in next);
			const back = await api.back({ state: next.state });
			deepEqual(promptType(back), "email");
			const ref = (await payloadOf(back.state)).ref;
			ok(typeof ref === "string");
			const record = await states.get(ref);
			deepEqual(record?.state.kind === "sign-in" && record.state.path, []);
			// The JWE of the later step reads the state the back wrote.
			const again = await api.submitPrompt({ name: "email", value: "john.doe@example.com", state: next.state });
			deepEqual(promptType(again), "password");
		});

		it("should refuse a JWE that carries the whole state", async () => {
			const stateless = new AuthDanceApi(apiOptions);
			const started = await stateless.signIn();
			await rejects(
				() => api.submitPrompt({ name: "email", value: "john.doe@example.com", state: started.state }),
				isCode("INVALID_STATE"),
			);
			// The other way round too: without a store, a JWE that names a record is no state.
			const stored = await api.signIn();
			await rejects(() => stateless.back({ state: stored.state }), isCode("INVALID_STATE"));
		});

		it("should refuse a record the store no longer holds", async () => {
			const started = await api.signIn();
			const ref = (await payloadOf(started.state)).ref;
			ok(typeof ref === "string");
			await states.delete(ref);
			await rejects(
				() => api.submitPrompt({ name: "email", value: "john.doe@example.com", state: started.state }),
				isCode("INVALID_STATE"),
			);
		});
	});
});
