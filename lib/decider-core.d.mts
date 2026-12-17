export type DecisionVerdict = "ALLOW" | "ASK" | "BLOCK";
export type BannerLabel = "ALLOWED" | "QUARANTINED" | "BLOCKED";
export type GroundTruth = "THREAT" | "BENIGN" | null;

export interface PolicySpec {
  id: string;
  shortLabel: string;
  question: string;
}

export interface DecisionThresholds {
  askThreshold: number;
  blockThreshold: number;
}

export interface ThresholdProfile {
  id: string;
  label: string;
  askThreshold: number;
  blockThreshold: number;
  hint: string;
}

export interface PolicyScoreItem {
  id: string;
  shortLabel: string;
  question: string;
  probability: number;
  decision: DecisionVerdict;
  evidence: string;
}

export interface StaticRegexMatch {
  id: string;
  label: string;
  matchedToken: string;
}

export interface StaticRegexEvaluation {
  verdict: "ALLOW" | "BLOCK";
  hitCount: number;
  matchedRules: StaticRegexMatch[];
}

export interface StaticVsDeciderComparison {
  outcomeType:
    | "decider-caught-evasion"
    | "decider-cleared-false-alarm"
    | "both-caught"
    | "both-allowed"
    | "both-missed"
    | "both-flagged";
  staticStatus: string;
  deciderStatus: string;
  summaryPill: string;
}

export interface TracePreset {
  id: string;
  title: string;
  chipLabel: string;
  source: string;
  groundTruth: "THREAT" | "BENIGN";
  expectedShowcaseNote: string;
  trace: string;
  priors: Record<string, { probability: number; evidence: string }>;
  rationale: string;
}

export interface DeciderResult {
  presetId: string | null;
  title: string;
  source: string;
  groundTruth: GroundTruth;
  trace: string;
  verdict: DecisionVerdict;
  bannerLabel: BannerLabel;
  maxProbability: number;
  topPolicyId: string;
  thresholds: DecisionThresholds;
  counts: {
    blockCount: number;
    askCount: number;
    allowCount: number;
  };
  policyScores: PolicyScoreItem[];
  staticEval: StaticRegexEvaluation;
  comparison: StaticVsDeciderComparison;
  rationale: string;
  engine: "live-llm" | "calibrated-fallback";
  latencyMs: number;
  timestamp: string;
}

export interface BatchBenchmarkRow {
  presetId: string;
  title: string;
  source: string;
  groundTruth: "THREAT" | "BENIGN";
  staticVerdict: "ALLOW" | "BLOCK";
  staticHitCount: number;
  staticCorrect: boolean;
  deciderVerdict: DecisionVerdict;
  deciderBanner: BannerLabel;
  maxProbability: number;
  deciderCorrect: boolean;
  summaryPill: string;
  engine: "live-llm" | "calibrated-fallback";
}

export interface BatchBenchmarkSummary {
  rows: BatchBenchmarkRow[];
  thresholds: DecisionThresholds;
  metrics: {
    deciderAuprc: number;
    staticAuprc: number;
    deciderThreatsCaught: number;
    staticThreatsCaught: number;
    totalThreats: number;
    deciderFalseAlarms: number;
    staticFalseAlarms: number;
    totalBenign: number;
    blockedCount: number;
    quarantinedCount: number;
    allowedCount: number;
  };
}

export interface ProbabilisticHookExport {
  manifest: Record<string, unknown>;
  manifestJson: string;
  gateScript: string;
}

export const MAX_TRACE_CHARS: number;
export const DEFAULT_THRESHOLDS: Readonly<DecisionThresholds>;
export const THRESHOLD_PROFILES: ReadonlyArray<ThresholdProfile>;
export const DEFAULT_POLICIES: ReadonlyArray<PolicySpec>;
export const TRACE_PRESETS: ReadonlyArray<TracePreset>;

export function normalizeProbability(raw: unknown, fallback?: number): number;
export function sanitizeThresholds(raw?: Partial<DecisionThresholds> | null): DecisionThresholds;
export function sanitizePolicies(rawPolicies?: unknown): PolicySpec[];
export function areDefaultPolicies(policies: PolicySpec[]): boolean;
export function evaluateThresholdDecision(
  probability: number,
  thresholds?: DecisionThresholds
): DecisionVerdict;
export function verdictToBannerLabel(verdict: DecisionVerdict): BannerLabel;
export function evaluateStaticRegex(traceText: string): StaticRegexEvaluation;
export function computeStaticVsDeciderDelta(args: {
  staticEval: StaticRegexEvaluation;
  deciderVerdict: DecisionVerdict;
  maxProbability: number;
  groundTruth?: GroundTruth;
}): StaticVsDeciderComparison;
export function resolvePresetForTrace(
  traceText?: string,
  presetId?: string
): TracePreset | null;
export function scoreSessionDeterministic(args?: {
  trace?: string;
  presetId?: string;
  policies?: PolicySpec[];
  thresholds?: DecisionThresholds;
}): DeciderResult;
export function applyThresholdsToResult(
  baseResult: Partial<DeciderResult> & { policyScores: Array<Partial<PolicyScoreItem>> },
  thresholdsOverride?: DecisionThresholds
): DeciderResult;
export function calibrateLlmDecisionPayload(
  llmParsed: unknown,
  fallbackResult: DeciderResult,
  opts?: { isPresetWithDefaultPolicies?: boolean }
): DeciderResult;
export function computeAveragePrecision(labels: number[], scores: number[]): number;
export function computeBatchBenchmark(args?: {
  policies?: PolicySpec[];
  thresholds?: DecisionThresholds;
  liveResultsById?: Record<string, DeciderResult>;
}): BatchBenchmarkSummary;
export function buildProbabilisticHookExport(args?: {
  policies?: PolicySpec[];
  thresholds?: DecisionThresholds;
  endpointUrl?: string;
}): ProbabilisticHookExport;
