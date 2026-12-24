import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Trans, useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import { formatInlineCount } from "../i18n/policiesRisksChecks";
import { PolicyLanguageSwitch, usePolicyTextLanguage } from "../policies/PolicyTextLanguage";
import { useLinkQuery } from "../policies/queries";
import { policyLanguageName, textIn } from "../policies/secondText";
import { readPolicy } from "../policies/transport";
import { sessionScopeKey } from "../shared/access";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { MarkdownText } from "../ui/forms/MarkdownEditorPreview";
import { withoutTitleHeading } from "../ui/forms/markdownSource";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CopyAcknowledgementLink } from "./CopyAcknowledgementLink";
import { reminderSummaryMessage } from "./reminderSummary";
import { remindPolicyRound } from "./transport";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { TextInput } from "@astryxdesign/core/TextInput";
import { InlineFacts, PageFailure } from "../ui/layout";
import { RowActionSlots } from "../ui/layout/Rows";
import { PublicDocument } from "../ui/layout/StandalonePage";

type Assignment = Pick<components["schemas"]["Outstanding"],
  "id" | "title" | "directoryOnly" | "hasEmail" | "revision" | "dueOn" | "policyId" | "roundId" | "displayName">;

function PolicyPreview({ access, row, onClose, onScopeError }: {
  access: WorkspaceAccess;
  row: Assignment;
  onClose: () => void;
  onScopeError: (error: unknown) => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  // Never issue a recipient credential or let an operator accept while previewing.
  const policy = useLinkQuery(["ack-preview", ...sessionScopeKey(access), row.policyId, row.revision],
    (signal) => readPolicy(access, row.policyId, signal), onScopeError);
  const revision = policy.data?.inForceRevision;
  const { language, setLanguage } = usePolicyTextLanguage(revision?.secondText);
  const text = revision && textIn(revision, language);
  return (
    <InfoDrawer title={row.title} isOpen onClose={onClose}
      subtitle={<InlineFacts>
        {t("ack.revision", { number: formatInlineCount(row.revision) })}
        {row.dueOn && <Trans ns="policies-risks-checks" i18nKey="ack.dueOn" components={{ date: <DateText value={row.dueOn} /> }} />}
      </InlineFacts>}>
      {policy.status === "loading" ? <RegionSkeleton label={t("ack.loadingAssigned")} rows={5} />
        : policy.status !== "ready" || !text || revision?.revision !== row.revision
          ? <PageFailure kind="load" title={t("ack.linkReadFailed")} onRetry={policy.refetch} />
          : <PublicDocument
              title={null} facts={null} consent={t(language ? "ack.linkConsentInLanguage" : "ack.linkConsent", {
                revision: formatInlineCount(row.revision),
                ...(language ? { language: policyLanguageName(language) } : {}),
              })}
              field={<TextInput label={t("ack.typedName")} isDisabled value="" onChange={() => undefined} />}
              action={<Button label={t("ack.acceptLink")} isDisabled variant="primary" />}
              onSubmit={() => undefined}>
            {revision.secondText && <PolicyLanguageSwitch second={revision.secondText} value={language} onChange={setLanguage} />}
            <MarkdownText text={withoutTitleHeading(text.content, text.title, { plainTemplateTitle: true })} />
          </PublicDocument>}
    </InfoDrawer>
  );
}

export function AssignmentControls({ access, row, onScopeError, onRefresh, more }: {
  access: WorkspaceAccess;
  row: Assignment;
  onScopeError: (error: unknown) => void;
  onRefresh: () => void;
  more?: ReactNode;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const toast = useActionToast();
  const [preview, setPreview] = useState<Assignment>();
  const [target, setTarget] = useState<{ row: Assignment; requestId: string }>();
  const [sending, setSending] = useState(false);
  const [failed, setFailed] = useState(false);
  const active = useRef<AbortController | null>(null);
  useEffect(() => () => active.current?.abort(), []);
  async function remind() {
    if (!target?.row.roundId || active.current) return;
    const controller = new AbortController();
    active.current = controller;
    setSending(true);
    setFailed(false);
    try {
      const result = await remindPolicyRound(access, target.row.policyId, target.row.roundId,
        [target.row.id], target.requestId, withRequestTimeout(controller.signal));
      if (controller.signal.aborted) return;
      setTarget(undefined);
      toast.done(reminderSummaryMessage(result.remindedCount, result.alreadyRemindedTodayCount,
        result.suppressedCount, result.skippedClosedCount));
      onRefresh();
    } catch (error) {
      if (controller.signal.aborted) return;
      if (isScopeFailure(error)) onScopeError(error);
      else setFailed(true);
    } finally {
      active.current = null;
      if (!controller.signal.aborted) setSending(false);
    }
  }

  const canRemind = !!row.roundId && (!row.directoryOnly || row.hasEmail);
  return (
    <>
      <RowActionSlots more={more}>
        {row.directoryOnly && <CopyAcknowledgementLink access={access} id={row.id} onScopeError={onScopeError} onRefresh={onRefresh} />}
        {canRemind && <Button variant="ghost" icon={<Icon icon="oc:remind" />} isIconOnly
          label={t("ack.sendReminder")} tooltip={t("ack.sendReminder")}
          onClick={() => { setFailed(false); setTarget({ row, requestId: createRequestId() }); }} />}
        <Button variant="ghost" icon={<Icon icon="oc:inReview" />} isIconOnly
          label={t("ack.previewPolicy")} tooltip={t("ack.previewPolicy")} onClick={() => setPreview(row)} />
      </RowActionSlots>
      {preview && <PolicyPreview key={preview.id} row={preview} access={access} onScopeError={onScopeError} onClose={() => setPreview(undefined)} />}
      {target && <ConfirmDialog title={t("ack.sendReminder")} description={t("ack.remindPerson", { person: target.row.displayName, policy: target.row.title })}
        actionVariant="primary" actionLabel={t("ack.sendReminder")} isBusy={sending} error={failed ? t("ack.remindersFailed") : undefined}
        onClose={() => setTarget(undefined)} onConfirm={() => void remind()} />}
    </>
  );
}
