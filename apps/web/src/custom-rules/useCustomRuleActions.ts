import { useTranslation } from "react-i18next";
import { useLayoutEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { apiErrorCode, isAuthError, type ApiError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { refuseUnlessDeferred } from "../ui/overlay/formAuthGuard";
import { MANAGE_CONTROL_REQUIRES, meets } from "../workspace-session/capabilities";
import { useCustomRuleSaved, useCustomRuleStale } from "./queries";
import {
  isRetired, retireCustomRule, reviseCustomRule, reviseCustomTest, type CustomRuleDefinition, type CustomRuleRevision,
  type CustomTestRevision,
} from "./transport";

const REFUSALS: Record<string, string> = {
  revision_changed: "rules.changed",
  custom_rule_retired: "rules.alreadyRetired",
  custom_rule_unchanged: "rules.noChanges",
  request_id_reused: "rules.conflict",
  invalid_custom_rule: "rules.invalid",
  not_found: "customTests.unavailable",
};

/** Refusals that mean the record shown is out of date. */
const STALE = new Set(["revision_changed", "custom_rule_retired"]);

/**
 * The Edit and Retire actions of a custom rule's record: who may use them, the edit drawer and the retire confirm,
 * their submissions and their refusals. The edit drawer keeps the definition it opened with, so a save is always
 * made from that version and a change made meanwhile is refused rather than overwritten. A saved definition goes
 * straight into the record.
 */
export function useCustomRuleActions({ access, rule, onAccessChange, onWithdrawn }: {
  access: WorkspaceAccess;
  rule: CustomRuleDefinition | undefined;
  onAccessChange: (error?: ApiError) => void;
  /** The reply did not name this session: the record is withdrawn until access is checked again. */
  onWithdrawn: () => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const canManage = access.role === "operator" && meets(access, MANAGE_CONTROL_REQUIRES)
    && rule !== undefined && !isRetired(rule);
  const [overlay, setOverlay] = useState<{ kind: "edit" | "retire"; rule: CustomRuleDefinition } | null>(null);
  const [busy, setBusy] = useState(false);
  const busyRef = useRef(false);
  // A fresh object each time, so a second refusal like the first still shows and moves focus.
  const [refusal, setRefusal] = useState<{ key: string }>();
  const error = useMemo(() => refusal && { message: t(refusal.key) }, [refusal, t]);
  const [requestId, setRequestId] = useState(() => createRequestId());
  const lifetime = useRef<AbortController | null>(null);
  const toast = useActionToast();
  const saved = useCustomRuleSaved(access);
  const stale = useCustomRuleStale(access);

  useLayoutEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    return () => controller.abort();
  }, []);

  function open(kind: "edit" | "retire") {
    if (!rule) return;
    setRefusal(undefined);
    setRequestId(createRequestId());
    setOverlay({ kind, rule });
  }

  function close() {
    if (!busyRef.current) setOverlay(null);
  }

  async function run(ruleId: string, save: (signal: AbortSignal) => Promise<CustomRuleDefinition>,
    done: (saved: CustomRuleDefinition) => string, fallback: string) {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || busyRef.current) return;
    busyRef.current = true;
    setBusy(true);
    setRefusal(undefined);
    try {
      const result = await save(withRequestTimeout(signal));
      if (signal.aborted) return;
      setOverlay(null);
      saved(result);
      toast.done(done(result));
    } catch (failure) {
      if (signal.aborted) return;
      if (isAuthError(failure)) {
        // The open Edit drawer holds the refusal with what was typed; anything else closes as the session takes it.
        refuseUnlessDeferred(onAccessChange, failure, () => setOverlay(null));
        return;
      }
      if (failure instanceof ControlScopeError) {
        setOverlay(null);
        onWithdrawn();
        return;
      }
      const code = apiErrorCode(failure);
      if (code === "request_id_reused") setRequestId(createRequestId());
      if (code && STALE.has(code)) stale(ruleId);
      setRefusal({ key: (code && REFUSALS[code]) || fallback });
    } finally {
      busyRef.current = false;
      if (!signal.aborted) setBusy(false);
    }
  }

  return {
    canManage,
    /** The rule as the open drawer or confirm found it. */
    editing: overlay?.kind === "edit" ? overlay.rule : null,
    retiring: overlay?.kind === "retire" ? overlay.rule : null,
    busy,
    error,
    openEdit: () => open("edit"),
    openRetire: () => open("retire"),
    close,
    edit: (current: CustomRuleDefinition, input: CustomRuleRevision) => run(
      current.id,
      (signal) => reviseCustomRule(access, current.id, current.version, input, requestId, signal),
      (result) => t("rules.savedRule", { title: result.title }),
      "rules.saveFailed",
    ),
    editTest: (current: CustomRuleDefinition, input: CustomTestRevision) => run(
      current.id,
      (signal) => reviseCustomTest(access, current.id, current.version, input, requestId, signal),
      (result) => t("rules.savedRule", { title: result.title }),
      "rules.saveFailed",
    ),
    retire: (current: CustomRuleDefinition) => run(
      current.id,
      (signal) => retireCustomRule(access, current.id, requestId, signal),
      (result) => t("rules.retiredRule", { title: result.title }),
      "rules.retireFailed",
    ),
  };
}
