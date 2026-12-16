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
import { createCustomRule, type NewCustomRule } from "./transport";

const REFUSALS: Record<string, { key: string; field?: "id" }> = {
  rule_id_taken: { field: "id", key: "rules.taken" },
  request_id_reused: { key: "rules.conflict" },
  invalid_custom_rule: { key: "rules.invalid" },
};

export function customRuleHref(ruleId: string) {
  return workspaceHref("tests", { custom: ruleId });
}

const UNFILTERED_SAVED_ROW_SCOPE_KEY = JSON.stringify(["", false, true, 1]);

/**
 * Owns the Define custom rule drawer state, submission lifecycle, error mapping, and recently-saved row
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
  const [isOpen, setIsOpen] = useState(false);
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

  function open() {
    setRefusal(undefined);
    setIsOpen(true);
  }

  function close() {
    setIsOpen(false);
  }

  async function submit(input: NewCustomRule) {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || busyRef.current) return;
    busyRef.current = true;
    setBusy(true);
    setRefusal(undefined);
    try {
      const rule = await createCustomRule(access, input, requestId, withRequestTimeout(signal));
      if (signal.aborted) return;
      setRequestId(createRequestId());
      setIsOpen(false);
      markSaved(
        rule.id,
        catalog.searching || !catalog.searchable ? UNFILTERED_SAVED_ROW_SCOPE_KEY : undefined,
      );
      toast.done(t("rules.definedRule", { title: rule.title }), { href: customRuleHref(rule.id) });
      changed();
      onDefined?.();
    } catch (failure) {
      if (signal.aborted) return;
      if (isAuthError(failure)) {
        // The open drawer holds the refusal with what was typed; it closes and the catalog withdraws only when the
        // session takes the refusal at once.
        refuseUnlessDeferred(onAccessChange, failure, () => {
          setIsOpen(false);
          catalog.withdraw();
        });
        return;
      }
      if (failure instanceof ControlScopeError) {
        setIsOpen(false);
        catalog.withdraw();
        onWithdrawn?.();
        return;
      }
      const code = apiErrorCode(failure);
      if (code === "request_id_reused") setRequestId(createRequestId());
      // A fresh object each time, so a second refusal like the first still shows and moves focus.
      setRefusal({ ...((code && REFUSALS[code]) || { key: "rules.defineFailed" }) });
    } finally {
      busyRef.current = false;
      if (!signal.aborted) setBusy(false);
    }
  }

  return {
    canDefine,
    isOpen,
    busy,
    error,
    open,
    close,
    submit,
    recentlySavedRowId,
    clearSaved,
  };
}
