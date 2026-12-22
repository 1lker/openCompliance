import { useTranslation } from "react-i18next";
import { useLayoutEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { workspaceHref } from "../routes/paths";
import { apiErrorCode, isAuthError, type ApiError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { useRecentlySavedRow } from "../ui/motion/useRecentlySavedRow";
import { refuseUnlessDeferred } from "../ui/overlay/formAuthGuard";
import { MANAGE_CONTROL_REQUIRES, meets } from "../workspace-session/capabilities";
import { useCustomRulesChanged, type useCustomCatalog } from "./queries";
import {
  createCustomRule, createCustomTest, type CustomRuleDefinition, type NewCustomRule, type NewCustomTest,
} from "./transport";

const REFUSALS: Record<string, { key: string; field?: "id" }> = {
  rule_id_taken: { field: "id", key: "rules.taken" },
  request_id_reused: { key: "rules.conflict" },
  invalid_custom_rule: { key: "rules.invalid" },
  not_found: { key: "customTests.unavailable" },
};

export function customRuleHref(ruleId: string) {
  return workspaceHref("tests", { custom: ruleId });
}

const UNFILTERED_SAVED_ROW_SCOPE_KEY = JSON.stringify(["", false, true, 1]);

/**
 * Owns the state of the Define custom rule and New custom test drawers, submission lifecycle, error mapping, and recently-saved row
 * highlight so the Tests page header can open the drawer from any tab while CustomRules renders the table.
 */
export function useDefineCustomRule({
  access,
  catalog,
  onAccessChange,
  onDefined,
  onWithdrawn,
}: {
  access: WorkspaceAccess;
  catalog: ReturnType<typeof useCustomCatalog>;
  onAccessChange: (error?: ApiError) => void;
  onDefined?: () => void;
  onWithdrawn?: () => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const canDefine = access.role === "operator" && meets(access, MANAGE_CONTROL_REQUIRES);
  // The drawer shown: a rule a script reports, or a test on connected data.
  const [form, setForm] = useState<"rule" | "test" | null>(null);
  const [busy, setBusy] = useState(false);
  const busyRef = useRef(false);
  const [refusal, setRefusal] = useState<{ key: string; field?: "id" }>();
  const error = useMemo(() => refusal && { field: refusal.field, message: t(refusal.key) }, [refusal, t]);
  const [requestId, setRequestId] = useState(() => createRequestId());
  const lifetime = useRef<AbortController | null>(null);
  const toast = useActionToast();
  const changed = useCustomRulesChanged(access);
  const savedRowScopeKey = JSON.stringify([
    catalog.data?.search ?? "",
    catalog.searching,
    catalog.searchable,
    catalog.page,
  ]);
  const { recentlySavedRowId, markSaved, clearSaved } = useRecentlySavedRow(savedRowScopeKey);

  useLayoutEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    return () => controller.abort();
  }, []);

  function open(next: "rule" | "test") {
    setRefusal(undefined);
    setForm(next);
  }

  function close() {
    setForm(null);
  }

  async function save(create: (signal: AbortSignal) => Promise<CustomRuleDefinition>, done: string, failed: string) {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || busyRef.current) return;
    busyRef.current = true;
    setBusy(true);
    setRefusal(undefined);
    try {
      const rule = await create(withRequestTimeout(signal));
      if (signal.aborted) return;
      setRequestId(createRequestId());
      setForm(null);
      markSaved(
        rule.id,
        catalog.searching || !catalog.searchable ? UNFILTERED_SAVED_ROW_SCOPE_KEY : undefined,
      );
      toast.done(t(done, { title: rule.title }), { href: customRuleHref(rule.id) });
      changed();
      onDefined?.();
    } catch (failure) {
      if (signal.aborted) return;
      if (isAuthError(failure)) {
        // The open drawer holds the refusal with what was typed; it closes and the catalog withdraws only when the
        // session takes the refusal at once.
        refuseUnlessDeferred(onAccessChange, failure, () => {
          setForm(null);
          catalog.withdraw();
        });
        return;
      }
      if (failure instanceof ControlScopeError) {
        setForm(null);
        catalog.withdraw();
        onWithdrawn?.();
        return;
      }
      const code = apiErrorCode(failure);
      if (code === "request_id_reused") setRequestId(createRequestId());
      // A fresh object each time, so a second refusal like the first still shows and moves focus.
      setRefusal({ ...((code && REFUSALS[code]) || { key: failed }) });
    } finally {
      busyRef.current = false;
      if (!signal.aborted) setBusy(false);
    }
  }

  return {
    canDefine,
    form,
    isOpen: form !== null,
    busy,
    error,
    openRule: () => open("rule"),
    openTest: () => open("test"),
    close,
    submitRule: (input: NewCustomRule) => save(
      (signal) => createCustomRule(access, input, requestId, signal), "rules.definedRule", "rules.defineFailed"),
    submitTest: (input: NewCustomTest) => save(
      (signal) => createCustomTest(access, input, requestId, signal), "customTests.turnedOn", "customTests.turnOnFailed"),
    recentlySavedRowId,
    clearSaved,
  };
}
