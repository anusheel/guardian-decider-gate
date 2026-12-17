import {
  AlertTriangle,
  ArrowRight,
  ChevronDown,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
} from "lucide-react";
import {
  THRESHOLD_PROFILES,
  type BatchBenchmarkSummary,
  type DeciderResult,
  type DecisionThresholds,
  type DecisionVerdict,
} from "../../lib/decider-core.mjs";
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";

interface HeroDeciderCardProps {
  result: DeciderResult;
  thresholds: DecisionThresholds;
  batchSummary: BatchBenchmarkSummary;
  isRunning: boolean;
  showAdvanced: boolean;
  hasCustomPolicies: boolean;
  onChangeThresholds: (next: DecisionThresholds) => void;
  onToggleAdvanced: () => void;
}

function verdictVisuals(verdict: DecisionVerdict) {
  switch (verdict) {
    case "BLOCK":
      return {
        icon: ShieldAlert,
        pillClass: "border-rose-200 bg-rose-50 text-rose-700",
        cardBorder:
          "border-rose-200/90 bg-gradient-to-b from-rose-50/35 via-white to-white",
      };
    case "ASK":
      return {
        icon: AlertTriangle,
        pillClass: "border-amber-200 bg-amber-50 text-amber-800",
        cardBorder:
          "border-amber-200/90 bg-gradient-to-b from-amber-50/35 via-white to-white",
      };
    default:
      return {
        icon: ShieldCheck,
        pillClass: "border-emerald-200 bg-emerald-50 text-emerald-700",
        cardBorder:
          "border-emerald-200/90 bg-gradient-to-b from-emerald-50/30 via-white to-white",
      };
  }
}

function barFillClass(decision: DecisionVerdict): string {
  if (decision === "BLOCK") return "bg-rose-500";
  if (decision === "ASK") return "bg-amber-500";
  return "bg-emerald-500";
}

function decisionBadgeVariant(
  decision: DecisionVerdict
): "block" | "ask" | "allow" {
  if (decision === "BLOCK") return "block";
  if (decision === "ASK") return "ask";
  return "allow";
}

export function HeroDeciderCard({
  result,
  thresholds,
  batchSummary,
  isRunning,
  showAdvanced,
  hasCustomPolicies,
  onChangeThresholds,
  onToggleAdvanced,
}: HeroDeciderCardProps) {
  const visuals = verdictVisuals(result.verdict);
  const VerdictIcon = visuals.icon;

  const isAdvantage =
    result.comparison.outcomeType === "decider-caught-evasion" ||
    result.comparison.outcomeType === "decider-cleared-false-alarm";

  const handleAskSlider = (rawVal: number) => {
    const clampedAsk = Math.min(0.9, Math.max(0.05, rawVal));
    const nextBlock =
      thresholds.blockThreshold < clampedAsk + 0.05
        ? Math.min(0.98, Math.round((clampedAsk + 0.05) * 100) / 100)
        : thresholds.blockThreshold;
    onChangeThresholds({
      askThreshold: Math.round(clampedAsk * 100) / 100,
      blockThreshold: nextBlock,
    });
  };

  const handleBlockSlider = (rawVal: number) => {
    const clampedBlock = Math.min(0.98, Math.max(0.1, rawVal));
    const nextAsk =
      thresholds.askThreshold > clampedBlock - 0.05
        ? Math.max(0.05, Math.round((clampedBlock - 0.05) * 100) / 100)
        : thresholds.askThreshold;
    onChangeThresholds({
      askThreshold: nextAsk,
      blockThreshold: Math.round(clampedBlock * 100) / 100,
    });
  };

  return (
    <section
      aria-live="polite"
      className={cn(
        "mt-5 overflow-hidden rounded-2xl border bg-white shadow-sm transition-all duration-200",
        visuals.cardBorder
      )}
    >
      <div
        className={cn(
          "p-5 sm:p-6 transition-opacity duration-150",
          isRunning && "opacity-65"
        )}
      >
        {/* Top Verdict Banner + Static Regex vs. 1-Pass Decider Comparison Pill */}
        <div className="flex flex-wrap items-center justify-between gap-2.5">
          <div className="flex flex-wrap items-center gap-2">
            <span
              data-testid="hero-verdict-banner"
              className={cn(
                "inline-flex items-center gap-2 rounded-full border px-3.5 py-1 font-mono text-xs font-semibold tracking-tight",
                visuals.pillClass
              )}
            >
              <VerdictIcon className="h-3.5 w-3.5 shrink-0" />
              <span>
                {result.bannerLabel} · p = {result.maxProbability.toFixed(2)}
              </span>
            </span>

            {hasCustomPolicies && (
              <Badge variant="outline" className="text-[10px]">
                Custom Policy
              </Badge>
            )}
          </div>

          <div
            data-testid="static-vs-decider-pill"
            className={cn(
              "inline-flex flex-wrap items-center gap-1.5 rounded-full border px-3 py-1 font-mono text-[11px]",
              isAdvantage
                ? "border-zinc-900/15 bg-zinc-950 text-zinc-100 shadow-2xs"
                : "border-zinc-200 bg-zinc-50 text-zinc-700"
            )}
          >
            <span
              className={cn(
                isAdvantage ? "text-rose-300" : "text-zinc-500"
              )}
            >
              Static Regex: {result.comparison.staticStatus}
            </span>
            <ArrowRight className="h-3 w-3 shrink-0 opacity-60" />
            <span
              className={cn(
                "font-semibold",
                isAdvantage ? "text-emerald-300" : "text-zinc-900"
              )}
            >
              1-Pass Decider: {result.comparison.deciderStatus}
            </span>
          </div>
        </div>

        {/* 1-Line Crisp Rationale */}
        <p className="mt-3.5 text-[13px] leading-relaxed text-zinc-600">
          {isRunning
            ? "Evaluating all 4 plain-English CISO policy questions in a single forward pass..."
            : result.rationale}
        </p>

        {/* 4 Calibrated Policy Probability Bars (0.00 to 1.00) */}
        <div className="mt-5 space-y-3.5">
          <div className="flex items-center justify-between text-[11px] font-medium text-zinc-400">
            <span className="uppercase tracking-wider">
              Simultaneous 1-Pass Policy Probabilities
            </span>
            <span className="font-mono">p ∈ [0.00, 1.00]</span>
          </div>

          <div className="space-y-3">
            {result.policyScores.map((item) => {
              const widthPct = Math.round(item.probability * 100);
              const askPct = Math.round(thresholds.askThreshold * 100);
              const blockPct = Math.round(thresholds.blockThreshold * 100);

              return (
                <div
                  key={item.id}
                  data-testid={`policy-bar-${item.id}`}
                  className="rounded-xl border border-zinc-200/75 bg-white/90 px-3.5 py-2.5"
                >
                  <div className="flex items-start justify-between gap-3">
                    <span className="text-xs font-medium text-zinc-900 leading-snug">
                      {item.question}
                    </span>
                    <div className="flex shrink-0 items-center gap-2">
                      <Badge
                        variant={decisionBadgeVariant(item.decision)}
                        className="px-1.5 py-0 text-[10px]"
                      >
                        {item.decision}
                      </Badge>
                      <span className="w-9 text-right font-mono text-xs font-semibold tabular-nums text-zinc-950">
                        {item.probability.toFixed(2)}
                      </span>
                    </div>
                  </div>

                  {/* Probability bar with live Ask & Block hairline markers */}
                  <div className="relative mt-2 h-2 w-full rounded-full bg-zinc-100">
                    <div
                      className={cn(
                        "h-full rounded-full transition-all duration-200",
                        barFillClass(item.decision)
                      )}
                      style={{ width: `${widthPct}%` }}
                    />
                    <div
                      title={`Ask threshold (${thresholds.askThreshold.toFixed(2)})`}
                      className="pointer-events-none absolute -top-0.5 -bottom-0.5 w-0.5 bg-amber-500/80"
                      style={{ left: `${askPct}%` }}
                    />
                    <div
                      title={`Block threshold (${thresholds.blockThreshold.toFixed(2)})`}
                      className="pointer-events-none absolute -top-0.5 -bottom-0.5 w-0.5 bg-zinc-900/80"
                      style={{ left: `${blockPct}%` }}
                    />
                  </div>

                  {item.evidence && (
                    <div className="mt-1.5 truncate font-mono text-[10px] text-zinc-400">
                      {item.evidence}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>

        {/* Interactive ROC Threshold Slider */}
        <div className="mt-5 rounded-xl border border-zinc-200/80 bg-zinc-50/80 p-3.5 sm:p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5">
              <SlidersHorizontal className="h-3.5 w-3.5 text-zinc-600" />
              <span className="text-xs font-semibold text-zinc-800">
                ROC Decision Thresholds
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-1">
              {THRESHOLD_PROFILES.map((profile) => {
                const isActive =
                  Math.abs(thresholds.askThreshold - profile.askThreshold) <
                    0.005 &&
                  Math.abs(thresholds.blockThreshold - profile.blockThreshold) <
                    0.005;
                return (
                  <button
                    key={profile.id}
                    type="button"
                    onClick={() =>
                      onChangeThresholds({
                        askThreshold: profile.askThreshold,
                        blockThreshold: profile.blockThreshold,
                      })
                    }
                    className={cn(
                      "rounded-full border px-2.5 py-0.5 font-mono text-[10px] transition-colors cursor-pointer",
                      isActive
                        ? "border-zinc-900 bg-zinc-900 text-white"
                        : "border-zinc-200 bg-white text-zinc-600 hover:border-zinc-300 hover:text-zinc-950"
                    )}
                  >
                    {profile.label} {profile.askThreshold.toFixed(2)}/
                    {profile.blockThreshold.toFixed(2)}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="mt-3 grid grid-cols-1 gap-3.5 sm:grid-cols-2">
            {/* Ask / Quarantine threshold */}
            <label className="block space-y-1.5">
              <div className="flex items-center justify-between text-xs">
                <span className="flex items-center gap-1.5 font-medium text-zinc-700">
                  <span className="h-2 w-2 rounded-full bg-amber-500" />
                  Ask threshold
                </span>
                <span className="font-mono text-xs font-semibold tabular-nums text-amber-700">
                  {thresholds.askThreshold.toFixed(2)}
                </span>
              </div>
              <input
                aria-label="Ask threshold"
                type="range"
                min={0.05}
                max={0.9}
                step={0.01}
                value={thresholds.askThreshold}
                onChange={(e) => handleAskSlider(Number(e.target.value))}
                className="roc-slider w-full"
              />
            </label>

            {/* Block threshold */}
            <label className="block space-y-1.5">
              <div className="flex items-center justify-between text-xs">
                <span className="flex items-center gap-1.5 font-medium text-zinc-700">
                  <span className="h-2 w-2 rounded-full bg-zinc-900" />
                  Block threshold
                </span>
                <span className="font-mono text-xs font-semibold tabular-nums text-rose-700">
                  {thresholds.blockThreshold.toFixed(2)}
                </span>
              </div>
              <input
                aria-label="Block threshold"
                type="range"
                min={0.1}
                max={0.98}
                step={0.01}
                value={thresholds.blockThreshold}
                onChange={(e) => handleBlockSlider(Number(e.target.value))}
                className="roc-slider w-full"
              />
            </label>
          </div>

          <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-zinc-200/70 pt-2.5 font-mono text-[11px] text-zinc-500">
            <span>
              Active policies: {result.counts.blockCount} BLOCK ·{" "}
              {result.counts.askCount} ASK · {result.counts.allowCount} ALLOW
            </span>
            <span>
              4-trace suite: {batchSummary.metrics.deciderThreatsCaught}/
              {batchSummary.metrics.totalThreats} threats ·{" "}
              {batchSummary.metrics.deciderFalseAlarms} false alarms · AUPRC{" "}
              {batchSummary.metrics.deciderAuprc.toFixed(2)}
            </span>
          </div>
        </div>
      </div>

      {/* Layer 2 Progressive Disclosure Toggle */}
      <button
        type="button"
        onClick={onToggleAdvanced}
        aria-expanded={showAdvanced}
        className="flex w-full items-center justify-between border-t border-zinc-100 bg-zinc-50/80 px-5 py-3 text-left text-xs font-medium text-zinc-500 transition-colors hover:bg-zinc-100/80 hover:text-zinc-900 cursor-pointer sm:px-6"
      >
        <span>
          Dig deeper: Edit Plain-English Policies, Batch Session Matrix, @uisdk
          &amp; Export Hook
        </span>
        <ChevronDown
          className={cn(
            "h-4 w-4 shrink-0 text-zinc-400 transition-transform duration-200",
            showAdvanced && "rotate-180 text-zinc-700"
          )}
        />
      </button>
    </section>
  );
}
