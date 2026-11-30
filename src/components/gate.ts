import type { AuthDanceComponent, AuthDanceComponentContext, AuthDanceFollowUp } from "../component.ts";
import { InvalidPromptValueError } from "../error.ts";
import type { AuthDanceIdentity, AuthDanceIdentityComponent } from "../identity.ts";
import type { AuthDanceMessage } from "../message.ts";
import type { AuthDancePromptInput } from "../prompt.ts";

// What a wrapper keeps in the state once the owner passes the gate, and what the wrapped component kept for its own
// next round. A gate that wraps a gate nests the data of the inner gate under `inner`.
interface GateFollowUp {
	passed: true;
	inner?: unknown;
}

function isPassed(followUp: unknown): followUp is GateFollowUp {
	return typeof followUp === "object" && followUp !== null && (followUp as GateFollowUp).passed === true;
}

/**
 * The base of a component that slows down a bot: a proof of work or a Cloudflare Turnstile challenge, for example.
 * The component works in two modes.
 *
 * - **A dedicated step.** Without a wrapped component, the gate is a step of its own, for example
 *   `sequence("pow", "email", "password")`. The step is a `challenge` that proves nothing.
 * - **A wrapper.** With a wrapped component, the gate takes the place of that component under its name, for example
 *   `sequence("email", "password")` with `email: new PowAuthDanceComponent({}, new EmailAuthDanceComponent(...))`.
 *   The first prompt of the step is the gate. When the owner passes the gate, `followPrompt` answers with the prompt of
 *   the wrapped component, and the library then judges the next answer with the wrapped component. The step has the
 *   kind, the flags and the verification of the wrapped component, so the choreography sees the wrapped component.
 *
 * In the wrapper mode, the gate keeps its progress in the encrypted state, through `followUp`, and not in the
 * key-value store. The data of the wrapped component goes under the data of the gate, so a gate can wrap a gate:
 * `new PowAuthDanceComponent({}, new CloudflareTurnstileAuthDanceComponent(options, email))` asks for the proof of
 * work, then for the token, then for the address, in one step.
 *
 * A passed gate stays passed in the state it went into. The client can send that state again with another value for
 * the wrapped component, as it can send again the state that follows a gate in a dedicated step. The state expiry and
 * the `verify` rate limit bound these tries. The answer to a validation does not go through the gate.
 */
export abstract class GateAuthDanceComponent implements AuthDanceComponent {
	/** Without a wrapped component, `challenge`. With one, the kind of the wrapped component. */
	readonly kind: AuthDanceIdentityComponent["kind"];
	/** Without a wrapped component, `false`. With one, the flag of the wrapped component. */
	readonly verifiable: boolean;
	/** Without a wrapped component, `false`: anyone can pass the gate. With one, the flag of the wrapped component. */
	readonly proves: boolean | undefined;
	/** The flag of the wrapped component. Without a wrapped component, nothing. */
	readonly skippable: boolean | undefined;
	/** The verification of the wrapped component. The gate declares it only when the wrapped component does. */
	readonly verificationComponent?: (context: AuthDanceComponentContext) => Promise<AuthDanceComponent>;
	/** The skip of the wrapped component. The gate declares it only when the wrapped component does. */
	readonly skipPrompt?: (context: AuthDanceComponentContext) => Promise<boolean>;
	/** The delivery of the wrapped component. The gate declares it only when the wrapped component does. */
	readonly sendPrompt?: (locale: string, context: AuthDanceComponentContext) => Promise<AuthDanceMessage>;
	/** The upgrade of the wrapped component. The gate declares it only when the wrapped component does. */
	readonly upgradeIdentityComponent?: (
		value: unknown,
		context: AuthDanceComponentContext,
	) => Promise<AuthDanceIdentityComponent[] | undefined>;
	#wrapped: AuthDanceComponent | undefined;

	/**
	 * @param wrapped The component that the gate wraps. Without it, the gate is a dedicated step.
	 */
	protected constructor(wrapped: AuthDanceComponent | undefined) {
		this.#wrapped = wrapped;
		this.kind = wrapped ? wrapped.kind : "challenge";
		this.verifiable = wrapped ? wrapped.verifiable : false;
		this.proves = wrapped ? wrapped.proves : false;
		this.skippable = wrapped?.skippable;
		if (wrapped?.verificationComponent) {
			this.verificationComponent = (context) => wrapped.verificationComponent!(this.#inner(context));
		}
		if (wrapped?.skipPrompt) {
			this.skipPrompt = (context) => wrapped.skipPrompt!(this.#inner(context));
		}
		if (wrapped?.sendPrompt) {
			this.sendPrompt = (locale, context) => wrapped.sendPrompt!(locale, this.#inner(context));
		}
		if (wrapped?.upgradeIdentityComponent) {
			this.upgradeIdentityComponent = (value, context) => wrapped.upgradeIdentityComponent!(value, this.#inner(context));
		}
	}

	/** Builds the prompt of the gate. */
	protected abstract gatePrompt(context: AuthDanceComponentContext): Promise<AuthDancePromptInput>;

	/**
	 * Checks the answer to the prompt of the gate.
	 * @returns `true` when the owner passes the gate.
	 */
	protected abstract passGate(value: unknown, context: AuthDanceComponentContext): Promise<boolean>;

	/** The text of the {@link InvalidPromptValueError} that the step raises for a refused answer to the gate. */
	protected abstract readonly refusal: string;

	/** Describes the input that the client renders first: the prompt of the gate, in both modes. */
	async getPrompt(context: AuthDanceComponentContext): Promise<AuthDancePromptInput> {
		return this.gatePrompt(context);
	}

	/**
	 * Without a wrapped component, gives nothing. With one, and before the owner passes the gate, checks the answer to
	 * the gate. A passed gate answers with the prompt of the wrapped component, and keeps the pass in the state. A
	 * refused answer gives nothing, and the library then refuses the value, because the state holds no pass. After the
	 * gate, the method gives the `followPrompt` of the wrapped component, and keeps its data under the pass.
	 */
	async followPrompt(value: unknown, context: AuthDanceComponentContext): Promise<AuthDanceFollowUp | undefined> {
		if (!this.#wrapped) {
			return undefined;
		}
		if (isPassed(context.followUp)) {
			const inner = await this.#wrapped.followPrompt?.(value, this.#inner(context));
			return inner && { prompt: inner.prompt, followUp: { passed: true, inner: inner.followUp } satisfies GateFollowUp };
		}
		if (!(await this.passGate(value, context))) {
			return undefined;
		}
		return { prompt: await this.#wrapped.getPrompt(this.#inner(context)), followUp: { passed: true } satisfies GateFollowUp };
	}

	/**
	 * Without a wrapped component, checks the answer to the gate. With one, gives the value to the wrapped component
	 * once the state holds a pass.
	 * @returns `false` when the owner did not pass the gate. Otherwise the answer of the gate, or of the wrapped
	 * component.
	 */
	async verifyPrompt(value: unknown, context: AuthDanceComponentContext): Promise<boolean | AuthDanceIdentity["id"]> {
		if (!this.#wrapped) {
			return this.passGate(value, context);
		}
		if (!isPassed(context.followUp)) {
			return false;
		}
		return this.#wrapped.verifyPrompt(value, this.#inner(context));
	}

	/**
	 * Without a wrapped component, checks the answer to the gate, because a sign-up calls no `verifyPrompt`, and
	 * returns one challenge record with no data. With one, gives the value to the wrapped component once the state
	 * holds a pass.
	 * @throws {InvalidPromptValueError} When the owner did not pass the gate.
	 */
	async getIdentityComponent(
		component: string,
		value: unknown,
		confirmed: boolean,
		context: AuthDanceComponentContext,
	): Promise<AuthDanceIdentityComponent[]> {
		if (!this.#wrapped) {
			if (!(await this.passGate(value, context))) {
				throw new InvalidPromptValueError(this.refusal);
			}
			return [{ kind: "challenge", component, confirmed }];
		}
		if (!isPassed(context.followUp)) {
			throw new InvalidPromptValueError(this.refusal);
		}
		return this.#wrapped.getIdentityComponent(component, value, confirmed, this.#inner(context));
	}

	// The context of the wrapped component: the same, with the data that the wrapped component kept.
	#inner(context: AuthDanceComponentContext): AuthDanceComponentContext {
		return { ...context, followUp: isPassed(context.followUp) ? context.followUp.inner : undefined };
	}
}
