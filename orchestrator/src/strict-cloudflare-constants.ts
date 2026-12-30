/** Release data of the Cloudflare Workers AI strict route (strict-cloudflare-route.ts).
 * No imports: strict-route.ts reads it at module evaluation. */

export const CLOUDFLARE_ROUTE = Object.freeze({
  family: 'cloudflare-workers-ai' as const,
  /** An opencode model `timon-cloudflare-workers-ai/<@cf/...>` asks for this route and nothing else. */
  modelNamespace: 'timon-cloudflare-workers-ai',
  /** The only egress of the broker: https://developers.cloudflare.com/workers-ai/configuration/open-ai-compatibility/ */
  endpointTemplate: 'https://api.cloudflare.com/client/v4/accounts/{account_id}/ai/v1/chat/completions',
  /** EXPLICIT opt-in: the daemon environment names the operator's binding file. Absent = no route. */
  bindingEnv: 'TIMON_CLOUDFLARE_WORKERS_AI_ROUTE',
  bindingVersion: 'timon.cloudflare-workers-ai-route.v1',
  /** opencode's provider package for an OpenAI-compatible base URL (PROPOSED: that 1.19.5
   * bundles it without an npm download is UNKNOWN until observed on the qualified binary). */
  opencodeProviderNpm: '@ai-sdk/openai-compatible',
  dataUse: 'provider-may-retain' as const,
  platforms: Object.freeze(['linux'] as const),
});

/** One model the route may bind, with the official evidence for each claim. */
export type CloudflareModelQualification = {
  readonly model: string;
  /** Official page that lists the model as available on the Workers Free plan. */
  readonly freePlanSource: string;
  /** Official page that lists function calling for the model. */
  readonly toolCallingSource: string;
  /** Tool calls observed through the REST `/ai/v1/chat/completions` endpoint by the owner. */
  readonly restToolCalls: 'verified';
};

/** Release-vouched models: EMPTY. No model is chosen by Timon. Candidate in the official docs
 * (owner decision, see B29 report): `@cf/google/gemma-4-26b-a4b-it` is listed as still on the
 * Free plan (changelog 2026-07-28) and as supporting function calling (features/function-calling),
 * but tool calls over the REST chat/completions endpoint are not documented: UNKNOWN. */
export const CLOUDFLARE_QUALIFIED_MODELS: readonly CloudflareModelQualification[] = Object.freeze([]);

/** Authoritative, machine-readable, account-bound sources of free hard-cap evidence: EMPTY.
 * The Workers AI pricing page documents no API that reads the plan or the usage; a Workers Paid
 * account is billed past 10,000 neurons/day instead of refused. Without a source the route is HOLD
 * before any inference. An entry needs owner review of the source's semantics. */
export const CLOUDFLARE_FREE_EVIDENCE_SOURCES: readonly string[] = Object.freeze([]);
