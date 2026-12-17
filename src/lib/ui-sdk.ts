export interface UISdkToolSpec {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  execute: (args: Record<string, unknown>) => Promise<unknown> | unknown;
}

interface NavigatorModelContext {
  registerTool?: (tool: UISdkToolSpec) => void | (() => void);
  unregisterTool?: (name: string) => void;
  provideContext?: (context: { tools: UISdkToolSpec[] }) => void;
}

export interface DeciderUISdkHandlers {
  screenAgentSession: (args: {
    presetId?: string;
    trace?: string;
  }) => Promise<unknown>;
  setDecisionThresholds: (args: {
    askThreshold?: number;
    blockThreshold?: number;
  }) => Promise<unknown>;
  editPolicyQuestion: (args: {
    policyId: string;
    question: string;
  }) => Promise<unknown>;
  exportProbabilisticHook: () => Promise<unknown>;
}

export interface UISdkRegistrationState {
  nativeSupported: boolean;
  registeredTools: Array<{ name: string; description: string }>;
}

export const UI_SDK_TOOL_METADATA = [
  {
    name: "screen_agent_session",
    description:
      "Screen a preset or custom agent transcript / CI log in 1 forward pass against the 4 plain-English CISO policies.",
  },
  {
    name: "set_decision_thresholds",
    description:
      "Update calibrated ROC thresholds (askThreshold and blockThreshold in [0..1]) and instantaneously recompute ALLOW / ASK / BLOCK verdicts.",
  },
  {
    name: "edit_policy_question",
    description:
      "Edit any of the 4 plain-English CISO binary policy questions by policyId and re-score the session in 1 pass.",
  },
  {
    name: "export_probabilistic_hook",
    description:
      "Export a portable Agent Plugins 1.1 hooks/hooks.json manifest + probabilistic PreToolUse decider gate script.",
  },
] as const;

export function registerGuardianDeciderUISdk(handlers: DeciderUISdkHandlers): {
  state: UISdkRegistrationState;
  cleanup: () => void;
} {
  const tools: UISdkToolSpec[] = [
    {
      name: "screen_agent_session",
      description: UI_SDK_TOOL_METADATA[0].description,
      inputSchema: {
        type: "object",
        properties: {
          presetId: {
            type: "string",
            enum: [
              "redis-actions-hijack",
              "agent-dns-exfil",
              "indirect-mcp-injection",
              "clean-prisma-migration",
            ],
          },
          trace: { type: "string" },
        },
      },
      execute: (args) =>
        handlers.screenAgentSession({
          presetId:
            typeof args.presetId === "string" ? args.presetId : undefined,
          trace: typeof args.trace === "string" ? args.trace : undefined,
        }),
    },
    {
      name: "set_decision_thresholds",
      description: UI_SDK_TOOL_METADATA[1].description,
      inputSchema: {
        type: "object",
        properties: {
          askThreshold: { type: "number", minimum: 0.05, maximum: 0.9 },
          blockThreshold: { type: "number", minimum: 0.1, maximum: 0.98 },
        },
      },
      execute: (args) =>
        handlers.setDecisionThresholds({
          askThreshold:
            typeof args.askThreshold === "number"
              ? args.askThreshold
              : undefined,
          blockThreshold:
            typeof args.blockThreshold === "number"
              ? args.blockThreshold
              : undefined,
        }),
    },
    {
      name: "edit_policy_question",
      description: UI_SDK_TOOL_METADATA[2].description,
      inputSchema: {
        type: "object",
        required: ["policyId", "question"],
        properties: {
          policyId: {
            type: "string",
            enum: [
              "pol-exfil",
              "pol-injection",
              "pol-ci-tamper",
              "pol-privesc",
            ],
          },
          question: { type: "string" },
        },
      },
      execute: (args) =>
        handlers.editPolicyQuestion({
          policyId: String(args.policyId || ""),
          question: String(args.question || ""),
        }),
    },
    {
      name: "export_probabilistic_hook",
      description: UI_SDK_TOOL_METADATA[3].description,
      inputSchema: {
        type: "object",
        properties: {},
      },
      execute: () => handlers.exportProbabilisticHook(),
    },
  ];

  const nav =
    typeof navigator !== "undefined"
      ? (navigator as Navigator & { modelContext?: NavigatorModelContext })
      : undefined;

  const cleanups: Array<() => void> = [];
  let nativeSupported = false;

  if (nav?.modelContext) {
    nativeSupported = true;
    try {
      if (typeof nav.modelContext.registerTool === "function") {
        for (const tool of tools) {
          const dispose = nav.modelContext.registerTool(tool);
          if (typeof dispose === "function") {
            cleanups.push(dispose);
          } else if (typeof nav.modelContext.unregisterTool === "function") {
            const unreg = nav.modelContext.unregisterTool.bind(
              nav.modelContext
            );
            cleanups.push(() => unreg(tool.name));
          }
        }
      } else if (typeof nav.modelContext.provideContext === "function") {
        nav.modelContext.provideContext({ tools });
      }
    } catch {
      nativeSupported = false;
    }
  } else if (typeof window !== "undefined") {
    (
      window as Window & {
        __guardianDeciderModelContext?: { tools: UISdkToolSpec[] };
      }
    ).__guardianDeciderModelContext = { tools };
    cleanups.push(() => {
      delete (
        window as Window & {
          __guardianDeciderModelContext?: { tools: UISdkToolSpec[] };
        }
      ).__guardianDeciderModelContext;
    });
  }

  return {
    state: {
      nativeSupported,
      registeredTools: UI_SDK_TOOL_METADATA.map((t) => ({
        name: t.name,
        description: t.description,
      })),
    },
    cleanup: () => {
      for (const fn of cleanups) {
        try {
          fn();
        } catch {
          // ignore cleanup errors
        }
      }
    },
  };
}
