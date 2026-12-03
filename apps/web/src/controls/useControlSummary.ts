import { useEffect, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { bounded } from "../program-scope/useScopeRecords";
import { listEvidence, type EvidenceLink } from "./evidenceTransport";
import { listFrameworkReferences, type FrameworkReference } from "./frameworkReferenceTransport";
import { listManualEvidence, type ManualEvidence } from "./manualEvidenceTransport";
import type { Control } from "./transport";

export type SummaryPart<T> =
  | { kind: "loading" | "error" }
  | { kind: "ready"; items: T[]; hasMore: boolean };

export type ControlSummary = {
  links: SummaryPart<EvidenceLink>;
  manual: SummaryPart<ManualEvidence>;
  references: SummaryPart<FrameworkReference>;
};

const loading = { kind: "loading" } as const;

export function useControlSummary(
  access: WorkspaceAccess,
  control: Control,
  onAccessError: (failure: unknown) => boolean,
): ControlSummary {
  const { id, revision } = control;
  const [summary, setSummary] = useState<ControlSummary>({ links: loading, manual: loading, references: loading });

  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    setSummary({ links: loading, manual: loading, references: loading });

    function track<T, K extends keyof ControlSummary>(
      key: K,
      request: Promise<{ items: T[]; nextBefore: string | null }>,
    ) {
      void request.then(
        ({ items, nextBefore }) => {
          if (!signal.aborted) setSummary((current) => ({ ...current, [key]: { kind: "ready", items, hasMore: nextBefore !== null } }));
        },
        (failure: unknown) => {
          if (signal.aborted || onAccessError(failure)) return;
          setSummary((current) => ({ ...current, [key]: { kind: "error" } }));
        },
      );
    }

    track("links", listEvidence(access, id, null, bounded(signal)).then(({ links, nextBefore }) => ({ items: links, nextBefore })));
    track("manual", listManualEvidence(access, id, null, bounded(signal)).then(({ evidence, nextBefore }) => ({ items: evidence, nextBefore })));
    track("references", listFrameworkReferences(access, id, null, bounded(signal)).then(({ references, nextBefore }) => ({ items: references, nextBefore })));
    return () => controller.abort();
  }, [access, id, revision, onAccessError]);

  return summary;
}
