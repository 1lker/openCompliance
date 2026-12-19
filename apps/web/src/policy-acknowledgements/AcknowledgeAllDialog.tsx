import { useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/policiesRisksChecks";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useId, useRef, useState, type RefObject } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { isTransientFailure } from "../data/queryClient";
import { policyCount } from "../policies/batchNotice";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { Rows } from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { WrittenText } from "../ui/WrittenText";
import { acknowledgeAllPolicies, type AcknowledgeAllOutcome, type Assignment } from "./transport";

/**
 * Confirms, then records, the member's acknowledgement of every assigned revision still to acknowledge. The dialog
 * lists each revision first; each acknowledgement keeps the digest of the revision listed, as one at a time does.
 */
export default function AcknowledgeAllDialog({
  access,
  items,
  total,
  onClose,
  onDone,
  onAccessChange,
  returnFocusFallbackRef,
}: {
  access: WorkspaceAccess;
  /** The assignments still to acknowledge, as read when the dialog opened, up to what one request takes. */
  items: readonly Assignment[];
  /** How many assignments the member still has to acknowledge in all, `items` among them. */
  total: number;
  onClose: () => void;
  onDone: (outcome: AcknowledgeAllOutcome) => void;
  onAccessChange: (error?: ApiError) => void;
  returnFocusFallbackRef?: RefObject<HTMLElement | null>;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const [busy, setBusy] = useState(false);
  const [errorKey, setErrorKey] = useState("");
  const error = errorKey && t(errorKey);
  const requestId = useRef(createRequestId("policy-ack-all"));
  const inflight = useRef<AbortController | null>(null);
  const listLabel = useId();
  useEffect(() => () => inflight.current?.abort(), []);

  function refused(failure: unknown): boolean {
    const denied = failure instanceof ApiError && (failure.status === 401 || failure.status === 403);
    if (!denied && !(failure instanceof ControlScopeError)) return false;
    onAccessChange(denied ? failure : undefined);
    return true;
  }

  async function acknowledge() {
    if (inflight.current || items.length === 0) return;
    const controller = new AbortController();
    inflight.current = controller;
    setBusy(true);
    setErrorKey("");
    try {
      const outcome = await acknowledgeAllPolicies(access, items, requestId.current, withRequestTimeout(controller.signal));
      if (!controller.signal.aborted) onDone(outcome);
    } catch (failure: unknown) {
      if (controller.signal.aborted || refused(failure)) return;
      // Without the server's own answer the acknowledgements may have been recorded; a retry sends the same request ID.
      setErrorKey(failure instanceof ApiError && !isTransientFailure(failure)
        ? "ack.acknowledgeAllFailed"
        : "ack.notConfirmed");
    } finally {
      if (inflight.current === controller) {
        inflight.current = null;
        setBusy(false);
      }
    }
  }

  const count = items.length;
  return (
    <FormDialog
      title={t("ack.confirmAll")}
      onClose={onClose}
      onSubmit={() => void acknowledge()}
      submitLabel={t("ack.acknowledgeCount", { count, value: formatInlineCount(count) })}
      isSubmitting={busy}
      isSubmitDisabled={count === 0}
      error={error || undefined}
      autoFocusCancel
      isDirty={false}
      returnFocusFallbackRef={returnFocusFallbackRef}
    >
      {count === 0 && <Text color="secondary">{t("ack.noOutstanding")}</Text>}
      {count > 0 && (
        <>
          <Text color="secondary">
            {total > count
              ? t("ack.acknowledgeBatch", {
                  count: total - count,
                  selected: formatInlineCount(count),
                  total: formatInlineCount(total),
                  remaining: formatInlineCount(total - count),
                })
              : t("ack.acknowledgeAllSelected", { selected: policyCount(count) })}
          </Text>
          <Text color="secondary" id={listLabel}>{t("ack.confirmRevisions")}</Text>
          <Rows kind="records" aria-labelledby={listLabel}>
            {items.map((item) => (
              <ListItem
                key={item.id}
                label={<WrittenText as="span" type="label" weight="semibold">{item.title}</WrittenText>}
                description={t("ack.revision", { number: formatInlineCount(item.revision) })}
              />
            ))}
          </Rows>
        </>
      )}
    </FormDialog>
  );
}
