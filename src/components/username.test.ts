import { deepEqual, ok, rejects, throws } from "node:assert";
import { describe, it } from "vitest";
import { AuthDanceApi } from "../api.ts";
import { sequence } from "../choreography.ts";
import type { AuthDanceComponentContext } from "../component.ts";
import { AuthDanceError, InvalidPromptValueError } from "../error.ts";
import { TEST_ISSUER, TEST_SIGNING_KEYS } from "../fixtures.test.ts";
import { MemoryIdentityProvider, MemoryKvProvider, MemoryRateLimiterProvider } from "../providers/memory.ts";
import type { AuthDanceResponse } from "../response.ts";
import { AuthDanceStorage } from "../storage.ts";
import { PasswordAuthDanceComponent, pbkdf2PasswordHasher } from "./password.ts";
import { normalizeUsername, UsernameAuthDanceComponent } from "./username.ts";

const PEPPER = "tQ3vX9pL2mR7wK5nB8cF1hJ4dG6sA0zE";
const SECRET = "zdJXI1jwuXW8A19fns0E_B4HSYm7AUHLGlU9WLo8mxs";

function storage(): AuthDanceStorage {
	return new AuthDanceStorage({
		identity: new MemoryIdentityProvider(),
		kv: new MemoryKvProvider(),
		rate_limiter: new MemoryRateLimiterProvider(),
	});
}

function context(store = storage()): AuthDanceComponentContext {
	return { storage: store, stateId: "state_test", name: "username", flow: "sign-in" };
}

function api(store: AuthDanceStorage): AuthDanceApi {
	return new AuthDanceApi({
		channels: {},
		choreography: sequence("username", "password"),
		components: {
			username: new UsernameAuthDanceComponent(),
			password: new PasswordAuthDanceComponent(PEPPER, pbkdf2PasswordHasher(1)),
		},
		secret: SECRET,
		keys: TEST_SIGNING_KEYS,
		tokens: { issuer: TEST_ISSUER },
		storage: store,
	});
}

async function dance(target: AuthDanceApi, response: AuthDanceResponse, answers: Record<string, unknown>): Promise<AuthDanceResponse> {
	while ("prompt" in response) {
		ok(response.prompt.kind === "input");
		const { name } = response.prompt;
		response = await target.submitPrompt({ name, value: answers[name], state: response.state });
	}
	return response;
}

describe("normalizeUsername", () => {
	it("should trim, fold the width and the case", () => {
		deepEqual(normalizeUsername("  Ada.Lovelace "), "ada.lovelace");
		deepEqual(normalizeUsername("Ａｄａ"), "ada");
		deepEqual(normalizeUsername("Ada", { preserveCase: true }), "Ada");
	});

	it("should refuse a value that is not one username", () => {
		for (const value of [undefined, 42, "", "ab", "a".repeat(33), "ada lovelace", ".ada", "ada-", "аda", "ada@example.com"]) {
			deepEqual(normalizeUsername(value), null, String(value));
		}
	});

	it("should apply the limits and the pattern of the options", () => {
		deepEqual(normalizeUsername("ab", { minLength: 2 }), "ab");
		deepEqual(normalizeUsername("abcdef", { maxLength: 5 }), null);
		deepEqual(normalizeUsername("élodie", { pattern: /^\p{L}+$/u }), "élodie");
	});
});

describe("UsernameAuthDanceComponent", () => {
	it("should be an identification that proves nothing and has no verification", () => {
		const component = new UsernameAuthDanceComponent();
		deepEqual(component.kind, "identification");
		deepEqual(component.verifiable, false);
		deepEqual(component.proves, false);
		ok(!("verificationComponent" in component));
	});

	it("should refuse limits that are not integers in order", () => {
		throws(() => new UsernameAuthDanceComponent({ minLength: 0 }), TypeError);
		throws(() => new UsernameAuthDanceComponent({ minLength: 1.5 }), TypeError);
		throws(() => new UsernameAuthDanceComponent({ minLength: 5, maxLength: 4 }), TypeError);
	});

	it("should give the limits to the client", async () => {
		deepEqual(await new UsernameAuthDanceComponent({ maxLength: 24 }).getPrompt(context()), {
			kind: "input",
			name: "username",
			type: "username",
			sendable: false,
			options: { minLength: 3, maxLength: 24 },
		});
	});

	it("should store the normalized username, and refuse a value that is not one", async () => {
		const component = new UsernameAuthDanceComponent();
		deepEqual(await component.getIdentityComponent("username", " Ada ", false), [
			{ kind: "identification", component: "username", confirmed: false, identification: "ada" },
		]);
		await rejects(component.getIdentityComponent("username", "a b", false), InvalidPromptValueError);
	});

	it("should resolve a confirmed username only", async () => {
		const store = storage();
		const component = new UsernameAuthDanceComponent();
		await store.setIdentity({ id: "id_ada", data: {}, components: await component.getIdentityComponent("username", "ada", true) });
		await store.setIdentity({ id: "id_bob", data: {}, components: await component.getIdentityComponent("username", "bob", false) });
		deepEqual(await component.verifyPrompt("ADA", context(store)), "id_ada");
		deepEqual(await component.verifyPrompt("bob", context(store)), false);
		deepEqual(await component.verifyPrompt("nobody", context(store)), false);
		deepEqual(await component.verifyPrompt("a b", context(store)), false);
	});

	describe("in a dance", () => {
		it("should sign up and sign in with any case of the username", async () => {
			const auth = api(storage());
			const created = await dance(auth, await auth.signUp(), { username: "Ada", password: "correct horse" });
			ok("tokens" in created);
			const signedIn = await dance(auth, await auth.signIn(), { username: " ADA ", password: "correct horse" });
			ok("tokens" in signedIn);
			deepEqual(signedIn.identity.id, created.identity.id);
		});

		it("should refuse a sign-up with a username that another identity holds", async () => {
			const auth = api(storage());
			await dance(auth, await auth.signUp(), { username: "ada", password: "correct horse" });
			await rejects(
				dance(auth, await auth.signUp(), { username: "Ada", password: "another horse" }),
				(error) => error instanceof AuthDanceError && error.code === "IDENTIFICATION_TAKEN",
			);
		});
	});
});
