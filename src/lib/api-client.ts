import {
  scoreSessionDeterministic,
  type DeciderResult,
  type DecisionThresholds,
  type PolicySpec,
} from "../../lib/decider-core.mjs";

export async function runOnePassDecider(params: {
  presetId?: string;
  trace?: string;
  policies?: PolicySpec[];
  thresholds?: DecisionThresholds;
}): Promise<DeciderResult> {
  const started = performance.now();
  try {
    const res = await fetch("/api/decide", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify(params),
    });

    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }

    const data = (await res.json()) as DeciderResult;
    if (!data || !Array.isArray(data.policyScores)) {
      throw new Error("Invalid decider response");
    }
    return data;
  } catch {
    const fallback = scoreSessionDeterministic(params);
    return {
      ...fallback,
      engine: "calibrated-fallback",
      latencyMs: Math.max(8, Math.round(performance.now() - started)),
      timestamp: new Date().toISOString(),
    };
  }
}
