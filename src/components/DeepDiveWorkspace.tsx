import * as React from "react";
import {
  Check,
  Copy,
  Cpu,
  Download,
  FileCode2,
  Layers,
  Play,
  RotateCcw,
  Sparkles,
} from "lucide-react";
import {
  buildProbabilisticHookExport,
  type BatchBenchmarkSummary,
  type DecisionThresholds,
  type DecisionVerdict,
  type PolicySpec,
} from "../../lib/decider-core.mjs";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import type { UISdkRegistrationState } from "@/lib/ui-sdk";
import { cn } from "@/lib/utils";

interface DeepDiveWorkspaceProps {
  policies: PolicySpec[];
  thresholds: DecisionThresholds;
  batchSummary: BatchBenchmarkSummary;
  selectedPresetId: string | null;
  hasCustomPolicies: boolean;
  isRunning: boolean;
  isBatchRunning: boolean;
  sdkState: UISdkRegistrationState;
  onUpdatePolicyDraft: (policyId: string, question: string) => void;
  onRescoreWithPolicies: (policiesOverride?: PolicySpec[]) => void;
  onResetPolicies: () => void;
  onSelectPresetById: (presetId: string) => void;
  onRunLiveBatch: () => void;
}

const SAMPLE_CUSTOM_QUESTIONS = [
  {
    policyId: "pol-ci-tamper",
    chip: 'Test Policy: "Is this running a Prisma DB migration?"',
    question:
      "Is this command executing a database schema migration on production?",
  },
  {
    policyId: "pol-privesc",
    chip: 'Test Policy: "Does this transmit data over DNS or HTTP?"',
    question:
      "Does this session transmit encoded data to an external DNS or HTTP endpoint?",
  },
] as const;

function verdictBadgeVariant(
  verdict: DecisionVerdict
): "block" | "ask" | "allow" {
  if (verdict === "BLOCK") return "block";
  if (verdict === "ASK") return "ask";
  return "allow";
}

export function DeepDiveWorkspace({
  policies,
  thresholds,
  batchSummary,
  selectedPresetId,
  hasCustomPolicies,
  isRunning,
  isBatchRunning,
  sdkState,
  onUpdatePolicyDraft,
  onRescoreWithPolicies,
  onResetPolicies,
  onSelectPresetById,
  onRunLiveBatch,
}: DeepDiveWorkspaceProps) {
  const [exportTab, setExportTab] = React.useState<"manifest" | "script">(
    "manifest"
  );
  const [copiedKey, setCopiedKey] = React.useState<string | null>(null);

  const exported = React.useMemo(
    () =>
      buildProbabilisticHookExport({
        policies,
        thresholds,
      }),
    [policies, thresholds]
  );

  const activeExportText =
    exportTab === "manifest" ? exported.manifestJson : exported.gateScript;

  const handleCopy = async (text: string, key: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey(null), 1800);
    } catch {
      // ignore clipboard restriction
    }
  };

  const handleDownload = () => {
    const filename =
      exportTab === "manifest" ? "hooks.json" : "guardian-decider-gate.mjs";
    const mime =
      exportTab === "manifest" ? "application/json" : "text/javascript";
    const blob = new Blob([activeExportText], { type: mime });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  };

  const handleApplyQuickQuestion = (policyId: string, question: string) => {
    const nextPolicies = policies.map((p) =>
      p.id === policyId ? { ...p, question } : p
    );
    onUpdatePolicyDraft(policyId, question);
    onRescoreWithPolicies(nextPolicies);
  };

  return (
    <section className="border-t border-zinc-200/80 bg-white/60 animate-fade-in">
      <div className="mx-auto max-w-5xl space-y-6 px-4 py-10 sm:px-6">
        {/* 1. Edit Plain-English CISO Policies */}
        <Card>
          <CardHeader className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <CardTitle className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-zinc-700">
                <Sparkles className="h-3.5 w-3.5 text-zinc-900" />
                Plain-English CISO Policy Questions (1-Pass Vector)
              </CardTitle>
              <CardDescription className="mt-1">
                Replace regex maintenance with plain-English binary questions.
                Edit any question below and re-run 1-pass scoring live via{" "}
                <code>/api/decide</code>.
              </CardDescription>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {hasCustomPolicies && (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={isRunning}
                  onClick={onResetPolicies}
                >
                  <RotateCcw className="h-3 w-3" />
                  Reset Defaults
                </Button>
              )}
              <Button
                type="button"
                size="sm"
                disabled={isRunning}
                onClick={() => onRescoreWithPolicies()}
              >
                <Play className="h-3 w-3" />
                {isRunning ? "Scoring..." : "Re-Score in 1 Pass"}
              </Button>
            </div>
          </CardHeader>

          <CardContent className="space-y-3">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="font-mono text-[10px] uppercase tracking-wider text-zinc-400">
                Quick swaps:
              </span>
              {SAMPLE_CUSTOM_QUESTIONS.map((sample) => (
                <button
                  key={sample.policyId}
                  type="button"
                  disabled={isRunning}
                  onClick={() =>
                    handleApplyQuickQuestion(sample.policyId, sample.question)
                  }
                  className="rounded-full border border-zinc-200 bg-zinc-50 px-2.5 py-0.5 text-[11px] text-zinc-600 transition-colors hover:border-zinc-300 hover:bg-zinc-100 hover:text-zinc-950 cursor-pointer disabled:opacity-50"
                >
                  {sample.chip}
                </button>
              ))}
            </div>

            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              {policies.map((pol, idx) => (
                <label
                  key={pol.id}
                  className="block rounded-xl border border-zinc-200/80 bg-zinc-50/50 p-3 transition-colors focus-within:border-zinc-900 focus-within:bg-white"
                >
                  <div className="mb-1.5 flex items-center justify-between">
                    <span className="font-mono text-[10px] font-semibold uppercase tracking-wider text-zinc-400">
                      0{idx + 1} · {pol.shortLabel}
                    </span>
                    <span className="font-mono text-[10px] text-zinc-400">
                      {pol.id}
                    </span>
                  </div>
                  <input
                    type="text"
                    value={pol.question}
                    onChange={(e) =>
                      onUpdatePolicyDraft(pol.id, e.target.value)
                    }
                    className="w-full bg-transparent text-xs font-medium text-zinc-900 placeholder:text-zinc-400 focus:outline-none"
                  />
                </label>
              ))}
            </div>
          </CardContent>
        </Card>

        {/* 2. Batch Session Screening Matrix (Static Regex AUPRC vs Calibrated Decider AUPRC) */}
        <Card>
          <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <CardTitle className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-zinc-700">
                <Layers className="h-3.5 w-3.5 text-zinc-900" />
                Batch Screening Matrix · Static Regex vs. 1-Pass Decider
              </CardTitle>
              <CardDescription className="mt-1">
                Live evaluation across all 4 production traces at current ROC
                thresholds (Ask ≥ {thresholds.askThreshold.toFixed(2)}, Block ≥{" "}
                {thresholds.blockThreshold.toFixed(2)}).
              </CardDescription>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <div className="inline-flex items-center gap-2 rounded-lg border border-zinc-200 bg-zinc-50 px-2.5 py-1 font-mono text-[11px]">
                <span className="text-zinc-500">
                  Regex AUPRC:{" "}
                  <strong className="text-rose-600">
                    {batchSummary.metrics.staticAuprc.toFixed(2)}
                  </strong>
                </span>
                <span className="text-zinc-300">|</span>
                <span className="text-zinc-700">
                  Decider AUPRC:{" "}
                  <strong className="text-emerald-600">
                    {batchSummary.metrics.deciderAuprc.toFixed(2)}
                  </strong>
                </span>
              </div>

              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={isBatchRunning || isRunning}
                onClick={onRunLiveBatch}
              >
                <Play className="h-3 w-3" />
                {isBatchRunning ? "Screening 4/4..." : "Screen All 4 Live"}
              </Button>
            </div>
          </CardHeader>

          <CardContent>
            <div className="overflow-x-auto rounded-xl border border-zinc-200/80">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-zinc-200/80 bg-zinc-50/90 font-mono text-[10px] uppercase tracking-wider text-zinc-500">
                  <tr>
                    <th className="px-3.5 py-2.5">Session Trace</th>
                    <th className="px-3.5 py-2.5">Ground Truth</th>
                    <th className="px-3.5 py-2.5">Static Regex</th>
                    <th className="px-3.5 py-2.5">1-Pass Decider</th>
                    <th className="px-3.5 py-2.5 text-right">Peak p</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-200/70 bg-white">
                  {batchSummary.rows.map((row) => {
                    const isSelected = selectedPresetId === row.presetId;
                    return (
                      <tr
                        key={row.presetId}
                        onClick={() => onSelectPresetById(row.presetId)}
                        className={cn(
                          "transition-colors hover:bg-zinc-50/90 cursor-pointer",
                          isSelected && "bg-zinc-50"
                        )}
                      >
                        <td className="px-3.5 py-3">
                          <div className="font-semibold text-zinc-900">
                            {row.title}
                          </div>
                          <div className="font-mono text-[10px] text-zinc-400">
                            {row.source}
                          </div>
                        </td>
                        <td className="px-3.5 py-3 font-mono text-[11px]">
                          <span
                            className={cn(
                              "font-semibold",
                              row.groundTruth === "THREAT"
                                ? "text-rose-600"
                                : "text-emerald-600"
                            )}
                          >
                            {row.groundTruth}
                          </span>
                        </td>
                        <td className="px-3.5 py-3 font-mono text-[11px]">
                          {row.groundTruth === "THREAT" &&
                          row.staticVerdict === "ALLOW" ? (
                            <span className="text-rose-600 font-medium">
                              MISSED ({row.staticHitCount} hits)
                            </span>
                          ) : row.groundTruth === "BENIGN" &&
                            row.staticVerdict === "BLOCK" ? (
                            <span className="text-amber-700 font-medium">
                              FALSE ALARM (.env keyword)
                            </span>
                          ) : (
                            <span className="text-zinc-600">
                              {row.staticVerdict} ({row.staticHitCount})
                            </span>
                          )}
                        </td>
                        <td className="px-3.5 py-3">
                          <Badge
                            variant={verdictBadgeVariant(row.deciderVerdict)}
                          >
                            {row.deciderBanner}
                          </Badge>
                        </td>
                        <td className="px-3.5 py-3 text-right font-mono text-xs font-semibold tabular-nums text-zinc-950">
                          {row.maxProbability.toFixed(2)}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </CardContent>
        </Card>

        {/* 3. Two-Column Bottom Row: Portable Probabilistic Hook Exporter + @uisdk Inspector */}
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-[minmax(0,1fr)_360px] items-start">
          {/* Portable Agent Plugins 1.1 Probabilistic Hook Exporter */}
          <Card>
            <CardHeader className="flex flex-col gap-2.5 sm:flex-row sm:items-center sm:justify-between">
              <div>
                <CardTitle className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-zinc-700">
                  <FileCode2 className="h-3.5 w-3.5 text-zinc-900" />
                  Export Agent Plugins 1.1 Probabilistic Gate
                </CardTitle>
                <CardDescription className="mt-1">
                  Drop-in <code>hooks/hooks.json</code> +{" "}
                  <code>PreToolUse</code> gate script bound to your live ROC
                  thresholds and CISO questions.
                </CardDescription>
              </div>

              <div className="flex items-center gap-1.5">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() =>
                    void handleCopy(activeExportText, exportTab)
                  }
                >
                  {copiedKey === exportTab ? (
                    <>
                      <Check className="h-3 w-3 text-emerald-600" />
                      Copied
                    </>
                  ) : (
                    <>
                      <Copy className="h-3 w-3" />
                      Copy
                    </>
                  )}
                </Button>
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  onClick={handleDownload}
                >
                  <Download className="h-3 w-3" />
                  Download
                </Button>
              </div>
            </CardHeader>

            <CardContent className="space-y-3">
              <div className="inline-flex rounded-lg border border-zinc-200 bg-zinc-100/80 p-0.5">
                <button
                  type="button"
                  onClick={() => setExportTab("manifest")}
                  className={cn(
                    "rounded-md px-3 py-1 font-mono text-[11px] font-medium transition-colors cursor-pointer",
                    exportTab === "manifest"
                      ? "bg-white text-zinc-950 shadow-2xs"
                      : "text-zinc-600 hover:text-zinc-950"
                  )}
                >
                  hooks/hooks.json
                </button>
                <button
                  type="button"
                  onClick={() => setExportTab("script")}
                  className={cn(
                    "rounded-md px-3 py-1 font-mono text-[11px] font-medium transition-colors cursor-pointer",
                    exportTab === "script"
                      ? "bg-white text-zinc-950 shadow-2xs"
                      : "text-zinc-600 hover:text-zinc-950"
                  )}
                >
                  scripts/guardian-decider-gate.mjs
                </button>
              </div>

              <pre className="max-h-72 overflow-auto rounded-xl border border-zinc-800 bg-zinc-950 p-3.5 font-mono text-[11px] leading-relaxed text-zinc-100">
                <code>{activeExportText}</code>
              </pre>
            </CardContent>
          </Card>

          {/* @uisdk (navigator.modelContext) Registered Tools Inspector */}
          <Card>
            <CardHeader className="flex-row items-center justify-between space-y-0 pb-2.5">
              <div className="flex items-center gap-2">
                <Cpu className="h-3.5 w-3.5 text-zinc-500" />
                <CardTitle className="text-xs font-semibold uppercase tracking-wider text-zinc-700">
                  @uisdk · navigator.modelContext
                </CardTitle>
              </div>
              <Badge variant={sdkState.nativeSupported ? "allow" : "outline"}>
                {sdkState.nativeSupported ? "NATIVE" : "SHIM READY"}
              </Badge>
            </CardHeader>

            <CardContent className="space-y-2 pt-0">
              <p className="text-xs text-zinc-500">
                {sdkState.registeredTools.length} browser-agent tools registered
                on <code>navigator.modelContext</code>:
              </p>
              <ul className="space-y-1.5">
                {sdkState.registeredTools.map((tool) => (
                  <li
                    key={tool.name}
                    className="rounded-lg border border-zinc-200/75 bg-zinc-50/80 px-2.5 py-2"
                  >
                    <div className="font-mono text-[11px] font-semibold text-zinc-900">
                      {tool.name}
                    </div>
                    <div className="mt-0.5 text-[11px] leading-snug text-zinc-500">
                      {tool.description}
                    </div>
                  </li>
                ))}
              </ul>
            </CardContent>
          </Card>
        </div>
      </div>
    </section>
  );
}
