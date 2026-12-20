import { Trans, useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/workspaceAdmin";
import { Button } from "@astryxdesign/core/Button";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { Heading } from "@astryxdesign/core/Heading";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useState } from "react";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { DescriptionTip } from "../ui/DescriptionTip";
import { DateField } from "../ui/DateField";
import { formatNumber } from "../i18n";
import { formatDate } from "../ui/format";
import { ContentStack, PageFailure, Rows, TightStack } from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { ScopeDay } from "./ScopeStatus";
import { isScopeDay, type ScopeOpenWork, type ScopeRegisterEntry } from "./transport";

/**
 * Confirmation for retiring an entry. Names the entry, the effective day, what stops and what is kept,
 * lists open evidence requests read-only, and records the one required reason. It stays mounted while closed so
 * the dialog, not its header, places initial focus on Cancel when it opens.
 */
export default function RetireScopeDialog({ isOpen, entry, openWork, busy, error, onRetryOpenWork, confirm, close }: {
  isOpen: boolean;
  entry: ScopeRegisterEntry;
  openWork: ScopeOpenWork | "loading" | "error";
  busy: boolean;
  error: string;
  onRetryOpenWork: () => void;
  confirm: (input: { retiredOn: string; reason: string }) => void;
  close: () => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const [retiredOn, setRetiredOn] = useState("");
  const [reason, setReason] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const [wasOpen, setWasOpen] = useState(isOpen);
  if (isOpen !== wasOpen) {
    setWasOpen(isOpen);
    if (isOpen) {
      setRetiredOn("");
      setReason("");
      setSubmitted(false);
    }
  }
  const trimmed = trimProgramText(reason);
  const dayError = !isScopeDay(retiredOn) ? t("scope.chooseExit")
    : retiredOn < entry.inScopeFrom ? t("scope.afterEntry") : "";
  const reasonError = trimmed === "" ? t("scope.enterRetireReason")
    : codePointLength(trimmed) > TEXT_MAX ? t("translation:scopeReturn.length", { limit: formatNumber(TEXT_MAX) }) : "";

  function submit() {
    setSubmitted(true);
    if (!busy && !dayError && !reasonError) confirm({ retiredOn, reason: trimmed });
  }

  return (
    <FormDialog
      cancelLabel={t("cancel")}
      isOpen={isOpen}
      onClose={close}
      title={t("scope.confirmRetire", { name: entry.name })}
      onSubmit={submit}
      submitLabel={t("scope.retire")}
      submitVariant="destructive"
      autoFocusCancel
      isSubmitting={busy}
      error={error || undefined}
      useFormLayout={false}
    >
      <FormLayout defaultOptionality="required">
        <TightStack>
          <DateField label={t("scope.firstExcluded")} presentation="native" isRequired isDisabled={busy}
            value={(retiredOn || undefined) as DateInputProps["value"]} onChange={(value) => setRetiredOn(value ?? "")}
            labelTooltip={t("scope.dateHint", { date: formatDate(entry.inScopeFrom) })}
            status={submitted && dayError ? { type: "error", message: dayError } : undefined} />
          <Text as="p">
            {t("scope.retireHint")}
            <DescriptionTip inline title={t("scope.retire")} description={t("scope.retireHelp")} />
          </Text>
        </TightStack>
        <TextArea label={t("scope.reason")} value={reason} onChange={setReason} isRequired isDisabled={busy}
          status={submitted && reasonError ? { type: "error", message: reasonError } : undefined} />
      </FormLayout>
      <ContentStack as="section" aria-labelledby="retire-scope-open-work-heading">
        <Heading level={3} id="retire-scope-open-work-heading">{t("scope.openAssigned")}</Heading>
        {openWork === "loading" && <RegionSkeleton label={t("scope.loadingRequests")} rows={2} />}
        {openWork === "error" && (
          <PageFailure
            kind="load"
            title={t("scope.loadRequestsFailed")}
            action={(
              <Button
                type="button"
                label={t("scope.retry")}
                variant="secondary"
                isDisabled={busy}
                onClick={onRetryOpenWork}
              />
            )}
          />
        )}
        {typeof openWork === "object" && (openWork.total === 0
          ? <Text color="secondary">{t("scope.nothingOpen")}</Text>
          : (
            <>
              <Text color="secondary">
                {t("scope.staysOpen", { count: openWork.total, value: formatInlineCount(openWork.total) })}
              </Text>
              <Rows aria-label={t("scope.openRequests")}>
                {openWork.requests.map((request) => (
                  <ListItem key={request.id} label={request.controlTitle}
                    description={<Trans ns="workspace-admin" i18nKey="scope.due" components={{ date: <ScopeDay value={request.dueOn} />, prompt: <>{request.prompt}</> }} />} />
                ))}
              </Rows>
            </>
          ))}
      </ContentStack>
    </FormDialog>
  );
}
