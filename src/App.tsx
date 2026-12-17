import * as React from "react";
import {
  ArrowRight,
  ArrowUpRight,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import {
  DEFAULT_POLICIES,
  DEFAULT_THRESHOLDS,
  MAX_TRACE_CHARS,
  TRACE_PRESETS,
  applyThresholdsToResult,
  areDefaultPolicies,
  buildProbabilisticHookExport,
  computeBatchBenchmark,
  sanitizeThresholds,
  scoreSessionDeterministic,
  type DeciderResult,
  type DecisionThresholds,
  type PolicySpec,
  type TracePreset,
} from "../lib/decider-core.mjs";
import { DeepDiveWorkspace } from "@/components/DeepDiveWorkspace";
import { HeroDeciderCard } from "@/components/HeroDeciderCard";
import { Button } from "@/components/ui/button";
import { runOnePassDecider } from "@/lib/api-client";
import {
  registerGuardianDeciderUISdk,
  type UISdkRegistrationState,
} from "@/lib/ui-sdk";
import { cn } from "@/lib/utils";

function buildInitialResult(): DeciderResult {
  return scoreSessionDeterministic({
    presetId: TRACE_PRESETS[0].id,
    trace: TRACE_PRESETS[0].trace,
    policies: DEFAULT_POLICIES.map((p) => ({ ...p })),
    thresholds: { ...DEFAULT_THRESHOLDS },
  });
}

function chipDotClass(preset: TracePreset, isSelected: boolean): string {
  if (preset.groundTruth === "BENIGN") {
    return isSelected ? "bg-emerald-400" : "bg-emerald-500";
  }
  if (preset.id === "indirect-mcp-injection") {
    return isSelected ? "bg-amber-400" : "bg-amber-500";
  }
  return isSelected ? "bg-rose-400" : "bg-rose-500";
}

export default function App() {
  const [policies, setPolicies] = React.useState<PolicySpec[]>(() =>
    DEFAULT_POLICIES.map((p) => ({ ...p }))
  );
  const [thresholds, setThresholds] = React.useState<DecisionThresholds>(() => ({
    ...DEFAULT_THRESHOLDS,
  }));
  const [selectedPresetId, setSelectedPresetId] = React.useState<string | null>(
    TRACE_PRESETS[0].id
  );
  const [traceInput, setTraceInput] = React.useState<string>(
    TRACE_PRESETS[0].trace
  );
  const [baseResult, setBaseResult] = React.useState<DeciderResult>(() =>
    buildInitialResult()
  );
  const [liveResultsById, setLiveResultsById] = React.useState<
    Record<string, DeciderResult>
  >({});
  const [hasLiveRun, setHasLiveRun] = React.useState(false);
  const [isRunning, setIsRunning] = React.useState(false);
  const [isBatchRunning, setIsBatchRunning] = React.useState(false);
  const [showAdvanced, setShowAdvanced] = React.useState(false);
  const [sdkState, setSdkState] = React.useState<UISdkRegistrationState>({
    nativeSupported: false,
    registeredTools: [],
  });

  // Stable refs for @uisdk browser-agent tool callbacks
  const policiesRef = React.useRef(policies);
  policiesRef.current = policies;
  const thresholdsRef = React.useRef(thresholds);
  thresholdsRef.current = thresholds;
  const traceRef = React.useRef(traceInput);
  traceRef.current = traceInput;
  const selectedPresetRef = React.useRef(selectedPresetId);
  selectedPresetRef.current = selectedPresetId;

  // Live recompute ALLOW / ASK / BLOCK whenever ROC sliders move (0ms instantaneous!)
  const activeResult = React.useMemo(
    () => applyThresholdsToResult(baseResult, thresholds),
    [baseResult, thresholds]
  );

  const batchSummary = React.useMemo(
    () =>
      computeBatchBenchmark({
        policies,
        thresholds,
        liveResultsById,
      }),
    [policies, thresholds, liveResultsById]
  );

  const hasCustomPolicies = React.useMemo(
    () => !areDefaultPolicies(policies),
    [policies]
  );

  const executeScreen = React.useCallback(
    async (opts?: {
      presetId?: string | null;
      trace?: string;
      policiesOverride?: PolicySpec[];
      thresholdsOverride?: DecisionThresholds;
    }): Promise<DeciderResult> => {
      const nextPolicies = opts?.policiesOverride || policiesRef.current;
      const nextThresholds = opts?.thresholdsOverride || thresholdsRef.current;
      const nextTrace = (
        typeof opts?.trace === "string" ? opts.trace : traceRef.current
      ).slice(0, MAX_TRACE_CHARS);

      const matchedPreset = TRACE_PRESETS.find(
        (p) =>
          (opts?.presetId && p.id === opts.presetId) ||
          p.trace.trim() === nextTrace.trim()
      );
      const effectivePresetId = matchedPreset?.id ?? null;

      setSelectedPresetId(effectivePresetId);
      setTraceInput(nextTrace);
      setIsRunning(true);

      try {
        const scored = await runOnePassDecider({
          presetId: effectivePresetId || undefined,
          trace: nextTrace,
          policies: nextPolicies,
          thresholds: nextThresholds,
        });
        setBaseResult(scored);
        setHasLiveRun(true);
        if (effectivePresetId) {
          setLiveResultsById((prev) => ({
            ...prev,
            [effectivePresetId]: scored,
          }));
        }
        return scored;
      } finally {
        setIsRunning(false);
      }
    },
    []
  );

  const handleSelectPreset = React.useCallback(
    (preset: TracePreset) => {
      void executeScreen({
        presetId: preset.id,
        trace: preset.trace,
      });
    },
    [executeScreen]
  );

  const handleSelectPresetById = React.useCallback(
    (presetId: string) => {
      const found = TRACE_PRESETS.find((p) => p.id === presetId);
      if (found) {
        void executeScreen({ presetId: found.id, trace: found.trace });
      }
    },
    [executeScreen]
  );

  const handleTraceEdit = (val: string) => {
    const sliced = val.slice(0, MAX_TRACE_CHARS);
    setTraceInput(sliced);
    const matching = TRACE_PRESETS.find(
      (p) => p.trace.trim() === sliced.trim()
    );
    setSelectedPresetId(matching ? matching.id : null);
  };

  const handleScreenSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!traceInput.trim()) return;
    void executeScreen({
      presetId: selectedPresetId,
      trace: traceInput,
    });
  };

  const handleChangeThresholds = React.useCallback(
    (next: DecisionThresholds) => {
      const clean = sanitizeThresholds(next);
      setThresholds(clean);
      thresholdsRef.current = clean;
    },
    []
  );

  const handleUpdatePolicyDraft = React.useCallback(
    (policyId: string, question: string) => {
      setPolicies((prev) => {
        const next = prev.map((p) =>
          p.id === policyId ? { ...p, question } : p
        );
        policiesRef.current = next;
        return next;
      });
    },
    []
  );

  const handleRescoreWithPolicies = React.useCallback(
    (policiesOverride?: PolicySpec[]) => {
      const targetPolicies = policiesOverride || policiesRef.current;
      if (policiesOverride) {
        setPolicies(policiesOverride);
        policiesRef.current = policiesOverride;
      }
      setLiveResultsById({});
      void executeScreen({
        presetId: selectedPresetRef.current,
        trace: traceRef.current,
        policiesOverride: targetPolicies,
      });
    },
    [executeScreen]
  );

  const handleResetPolicies = React.useCallback(() => {
    const reset = DEFAULT_POLICIES.map((p) => ({ ...p }));
    setPolicies(reset);
    policiesRef.current = reset;
    setLiveResultsById({});
    void executeScreen({
      presetId: selectedPresetRef.current,
      trace: traceRef.current,
      policiesOverride: reset,
    });
  }, [executeScreen]);

  const handleRunLiveBatch = React.useCallback(async () => {
    setIsBatchRunning(true);
    try {
      const entries = await Promise.all(
        TRACE_PRESETS.map(async (preset) => {
          const res = await runOnePassDecider({
            presetId: preset.id,
            trace: preset.trace,
            policies: policiesRef.current,
            thresholds: thresholdsRef.current,
          });
          return [preset.id, res] as const;
        })
      );
      const nextMap: Record<string, DeciderResult> = {};
      for (const [id, res] of entries) {
        nextMap[id] = res;
      }
      setLiveResultsById(nextMap);
      setHasLiveRun(true);
      const activePreset = selectedPresetRef.current;
      if (activePreset && nextMap[activePreset]) {
        setBaseResult(nextMap[activePreset]);
      }
    } finally {
      setIsBatchRunning(false);
    }
  }, []);

  // Register @uisdk (navigator.modelContext) live tools on mount
  React.useEffect(() => {
    const { state, cleanup } = registerGuardianDeciderUISdk({
      screenAgentSession: async ({ presetId, trace }) => {
        const found = presetId
          ? TRACE_PRESETS.find((p) => p.id === presetId)
          : undefined;
        return executeScreen({
          presetId: found?.id || presetId || null,
          trace: trace || found?.trace || traceRef.current,
        });
      },
      setDecisionThresholds: async ({ askThreshold, blockThreshold }) => {
        const next = sanitizeThresholds({
          askThreshold: askThreshold ?? thresholdsRef.current.askThreshold,
          blockThreshold:
            blockThreshold ?? thresholdsRef.current.blockThreshold,
        });
        handleChangeThresholds(next);
        return applyThresholdsToResult(baseResult, next);
      },
      editPolicyQuestion: async ({ policyId, question }) => {
        const nextPolicies = policiesRef.current.map((p) =>
          p.id === policyId ? { ...p, question } : p
        );
        setPolicies(nextPolicies);
        policiesRef.current = nextPolicies;
        setLiveResultsById({});
        return executeScreen({
          presetId: selectedPresetRef.current,
          trace: traceRef.current,
          policiesOverride: nextPolicies,
        });
      },
      exportProbabilisticHook: async () =>
        buildProbabilisticHookExport({
          policies: policiesRef.current,
          thresholds: thresholdsRef.current,
        }),
    });

    setSdkState(state);
    return cleanup;
  }, [baseResult, executeScreen, handleChangeThresholds]);

  return (
    <div className="min-h-screen bg-[#fafafa] bg-[radial-gradient(ellipse_at_top,_rgba(24,24,27,0.03),_transparent_55%)] text-[#09090b]">
      {/* 1. Serene Minimalist Header */}
      <header className="sticky top-0 z-30 border-b border-zinc-200/70 bg-white/85 backdrop-blur-md">
        <div className="mx-auto flex h-14 max-w-5xl items-center justify-between px-4 sm:px-6">
          <div className="flex flex-wrap items-center gap-2.5 sm:gap-3">
            <div className="flex items-center gap-2.5">
              <div className="flex h-7 w-7 items-center justify-center rounded-lg bg-zinc-950 text-white shadow-xs">
                <ShieldCheck className="h-3.5 w-3.5" />
              </div>
              <span className="text-sm font-semibold tracking-tight text-zinc-950">
                Guardian Decider Gate
              </span>
            </div>

            <div className="inline-flex items-center gap-1 text-xs text-zinc-400">
              <a
                href="https://x.com/perplexity_ai/status/2133285745096085539"
                target="_blank"
                rel="noreferrer"
                className="transition-colors hover:text-zinc-900"
              >
                @perplexity_ai
              </a>
              <span>·</span>
              <a
                href="https://x.com/huggingface/status/2133561907210842600"
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-0.5 transition-colors hover:text-zinc-900"
              >
                <span>@huggingface</span>
                <ArrowUpRight className="h-3 w-3" />
              </a>
            </div>
          </div>

          {/* Live Status Pill */}
          <div
            data-testid="decider-status-pill"
            className="inline-flex items-center gap-2 rounded-full border border-zinc-200/90 bg-white px-3 py-1 font-mono text-[11px] text-zinc-600 shadow-2xs"
          >
            <span
              className={cn(
                "h-1.5 w-1.5 rounded-full",
                isRunning || isBatchRunning
                  ? "bg-amber-500 animate-pulse"
                  : "bg-emerald-500"
              )}
            />
            {isRunning || isBatchRunning ? (
              <span>1-Pass Decider · Scoring</span>
            ) : hasLiveRun ? (
              <span>1-Pass Decider · {activeResult.latencyMs}ms</span>
            ) : (
              <span>Ready</span>
            )}
          </div>
        </div>
      </header>

      {/* 2. Layer 1 — Centered Hero Stage (max-w-3xl) */}
      <main>
        <div className="mx-auto max-w-3xl px-4 pt-12 pb-12 sm:px-6 sm:pt-16 sm:pb-14">
          {/* Headline & 1-Line Subtitle */}
          <div className="space-y-3 text-center">
            <h1 className="text-3xl font-semibold tracking-tight text-zinc-950 sm:text-4xl leading-[1.15]">
              Static rules check regexes. Decision models score risk in one
              pass.
            </h1>
            <p className="mx-auto max-w-2xl text-sm leading-relaxed text-zinc-500 sm:text-[15px]">
              Screen any agent transcript or CI log against plain-English CISO
              policies and get calibrated [0..1] threat probabilities instead of
              slow chat text.
            </p>
          </div>

          {/* 4 1-Click Real-World Trace Chips */}
          <div
            role="group"
            aria-label="Real-world agent and CI traces"
            className="mt-7 flex flex-wrap items-center justify-center gap-1.5"
          >
            {TRACE_PRESETS.map((preset) => {
              const isSelected = selectedPresetId === preset.id;
              return (
                <button
                  key={preset.id}
                  type="button"
                  disabled={isRunning}
                  onClick={() => handleSelectPreset(preset)}
                  className={cn(
                    "inline-flex items-center gap-2 rounded-full border px-3 py-1.5 text-xs font-medium transition-all cursor-pointer disabled:opacity-60",
                    isSelected
                      ? "border-zinc-950 bg-zinc-950 text-white shadow-xs"
                      : "border-zinc-200/90 bg-white text-zinc-700 hover:border-zinc-300 hover:bg-zinc-50 hover:text-zinc-950"
                  )}
                >
                  <span
                    className={cn(
                      "h-1.5 w-1.5 rounded-full shrink-0",
                      chipDotClass(preset, isSelected)
                    )}
                  />
                  <span>{preset.chipLabel}</span>
                </button>
              );
            })}
          </div>

          {/* Compact Log / Session Composer + Screen in 1 Pass → Primary Button */}
          <form
            onSubmit={handleScreenSubmit}
            className="mt-3.5 rounded-2xl border border-zinc-200/90 bg-white p-2.5 shadow-xs"
          >
            <textarea
              aria-label="Agent transcript or CI workflow log"
              rows={3}
              maxLength={MAX_TRACE_CHARS}
              value={traceInput}
              onChange={(e) => handleTraceEdit(e.target.value)}
              placeholder="Paste any coding agent bash command, MCP tool payload, or CI workflow log..."
              className="w-full resize-none rounded-xl border border-zinc-200/70 bg-zinc-50/70 px-3.5 py-2.5 font-mono text-xs leading-relaxed text-zinc-900 placeholder:text-zinc-400 focus:border-zinc-900 focus:bg-white focus:outline-none transition-colors"
            />
            <div className="mt-2 flex flex-wrap items-center justify-between gap-2 px-1">
              <div className="flex items-center gap-2 font-mono text-[11px] text-zinc-400">
                <span>{activeResult.source}</span>
                <span>·</span>
                <span>
                  {traceInput.length}/{MAX_TRACE_CHARS} chars
                </span>
              </div>

              <Button
                type="submit"
                size="default"
                disabled={isRunning || !traceInput.trim()}
                className="rounded-xl px-4"
              >
                {isRunning ? (
                  <>
                    <Sparkles className="h-3.5 w-3.5 animate-spin" />
                    Scoring 1-Pass...
                  </>
                ) : (
                  <>
                    Screen in 1 Pass
                    <ArrowRight className="h-3.5 w-3.5" />
                  </>
                )}
              </Button>
            </div>
          </form>

          {/* Hero Verdict & Calibrated Probability Card */}
          <HeroDeciderCard
            result={activeResult}
            thresholds={thresholds}
            batchSummary={batchSummary}
            isRunning={isRunning}
            showAdvanced={showAdvanced}
            hasCustomPolicies={hasCustomPolicies}
            onChangeThresholds={handleChangeThresholds}
            onToggleAdvanced={() => setShowAdvanced((open) => !open)}
          />
        </div>

        {/* 3. Layer 2 — Progressive Disclosure (Collapsed by default) */}
        {showAdvanced && (
          <DeepDiveWorkspace
            policies={policies}
            thresholds={thresholds}
            batchSummary={batchSummary}
            selectedPresetId={selectedPresetId}
            hasCustomPolicies={hasCustomPolicies}
            isRunning={isRunning}
            isBatchRunning={isBatchRunning}
            sdkState={sdkState}
            onUpdatePolicyDraft={handleUpdatePolicyDraft}
            onRescoreWithPolicies={handleRescoreWithPolicies}
            onResetPolicies={handleResetPolicies}
            onSelectPresetById={handleSelectPresetById}
            onRunLiveBatch={() => void handleRunLiveBatch()}
          />
        )}
      </main>
    </div>
  );
}
