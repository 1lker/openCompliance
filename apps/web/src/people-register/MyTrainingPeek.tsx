import { useTranslation } from "react-i18next";
import { inlineCount, translate } from "../i18n/people";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { formatBytes } from "../evidence-documents/transport";
import { isAuthError, isNotFoundError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { ContentStack, Facts, PageFailure } from "../ui/layout";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { PeopleStatus } from "./PeopleStatus";
import { WrittenText } from "../ui/WrittenText";
import { myTrainingsQuery, peopleKeys } from "./queries";
import { completeMyTraining, myTrainingMaterialHref, type MyTraining, type TrainingMaterialFile } from "./transport";
import { TextLink } from "../ui/layout/TextLink";

export function renewalText(months: number | null): string {
  if (months === null) return translate("myTrainingPeek.once");
  if (months === 12) return translate("myTrainingPeek.everyYear");
  return months === 1 ? translate("myTrainingPeek.monthly") : translate("myTrainingPeek.months", { value: inlineCount(months) });
}

export const materialLabels: Record<MyTraining["materialKind"], string> = { get text() { return translate("catalogue.text"); }, get link() { return translate("myTrainingPeek.link"); }, get video() { return translate("myTrainingPeek.video"); }, get file() { return translate("myTrainingPeek.file"); } };

/** The material as a link: an uploaded file downloads from `fileHref`, any other material opens its site in a new tab. */
export function MaterialLink({ materialUrl, materialFile, fileHref }: {
  materialUrl: string | null;
  materialFile: TrainingMaterialFile | null;
  fileHref: string;
}) {
  if (materialFile) {
    return (
      <Text>
        <TextLink href={fileHref} download><bdi>{materialFile.fileName}</bdi></TextLink>
        {" "}
        <Text color="secondary">{formatBytes(materialFile.sizeBytes)}</Text>
      </Text>
    );
  }
  const url = materialUrl ?? "";
  return <TextLink href={url} isExternalLink>{materialHost(url)}</TextLink>;
}

/**
 * DESIGN.md pattern 4 (work queue): a training assigned to the signed-in member, opened over My work. It names the
 * material and its due date, opens the material in a new tab, and records the member's own completion for today.
 */
export default function MyTrainingPeek({
  access,
  trainingId,
  fallbackTitle,
  focusKey,
  onPrevious,
  onNext,
  hasNavigation,
  onClose,
  onCompleted,
  onAccessError,
}: {
  access: WorkspaceAccess;
  trainingId: string;
  fallbackTitle: string;
  focusKey?: string | null;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation?: boolean;
  onClose: () => void;
  onCompleted: (message: string) => void;
  onAccessError: (failure: unknown) => void;
}) {
  const { t } = useTranslation("people");
  const queryClient = useQueryClient();
  const query = useQuery(myTrainingsQuery(access));
  const [error, setError] = useState<string | null>(null);
  const training = query.data?.find((item) => item.id === trainingId);
  const complete = useMutation({
    mutationFn: (signal: AbortSignal) => completeMyTraining(access, trainingId, withRequestTimeout(signal)),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: peopleKeys.mine(access), exact: true });
      onCompleted(t("myTrainingPeek.trainingMarkedComplete"));
    },
    onError: (failure) => {
      if (failure instanceof ControlScopeError || isAuthError(failure)) {
        onAccessError(failure);
        return;
      }
      setError(isNotFoundError(failure)
        ? t("myTrainingPeek.assignmentRemoved")
        : t("myTrainingPeek.couldNotRecordTheCompletionTryAgain"));
    },
  });

  const unavailable = query.isError && (query.error instanceof ControlScopeError || isAuthError(query.error));
  const missing = query.isSuccess && !training;
  const open = training && training.state !== "complete" && training.state !== "excluded";

  return (
    <PeekPanel
      title={training?.title ?? fallbackTitle}
      subtitle={training ? t("myTrainingPeek.trainingMaterial", { material: materialLabels[training.materialKind] }) : t("myTrainingPeek.training")}
      isOpen
      wholeTimes
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      focusKey={focusKey}
      footer={training && (open || training.materialKind !== "text") ? (
        <>
          {training.materialKind === "text" ? null : training.materialFile ? (
            <Button
              label={t("myTrainingPeek.downloadMaterial")}
              variant={open ? "secondary" : "primary"}
              href={myTrainingMaterialHref(training.id)}
            />
          ) : (
            <Button
              label={training.materialKind === "video" ? t("myTrainingPeek.watchTraining") : t("myTrainingPeek.openTraining")}
              variant={open ? "secondary" : "primary"}
              href={training.materialUrl ?? ""}
              target="_blank"
              rel="noopener noreferrer"
            />
          )}
          {open && (
            <Button
              label={t("myTrainingPeek.markAsCompleted")}
              variant="primary"
              isLoading={complete.isPending}
              onClick={() => {
                setError(null);
                complete.mutate(new AbortController().signal);
              }}
            />
          )}
        </>
      ) : undefined}
    >
      {query.isPending ? (
        <PeekSkeleton label={t("myTrainingPeek.loadingTraining")} />
      ) : unavailable || missing ? (
        <PageFailure
          kind="denied"
          title={t("myTrainingPeek.assignmentRemoved")}
          description={t("myTrainingPeek.missingAssignmentHint")}
        />
      ) : query.isError || !training ? (
        <PageFailure
          kind="load"
          title={t("myTrainingPeek.couldNotLoadTheTraining")}
          isRetrying={query.isRefetching}
          onRetry={() => void query.refetch()}
        />
      ) : (
        <>
          <ContentStack>
            {error && <Banner status="error" title={error} />}
            <Facts placement="peek">
              <MetadataListItem label={t("myTrainingPeek.status")}>
                {training.state === "complete" && training.completedOn
                  ? <PeopleStatus kind="training" state="complete" detail={<>{t("myTrainingPeek.on")} <DateText value={training.completedOn} /></>} />
                  : <PeopleStatus kind="training" state={training.state} />}
              </MetadataListItem>
              {training.dueOn && (
                <MetadataListItem label={training.state === "complete" ? t("myTrainingPeek.dueAgain") : t("myTrainingPeek.due")}>
                  <Text><DateText value={training.dueOn} /></Text>
                </MetadataListItem>
              )}
              <MetadataListItem label={t("myTrainingPeek.repeats")}>
                <Text>{renewalText(training.renewalMonths)}</Text>
              </MetadataListItem>
              {training.materialKind !== "text" && (
                <MetadataListItem label={t("myTrainingPeek.material")}>
                  <MaterialLink materialUrl={training.materialUrl} materialFile={training.materialFile}
                    fileHref={myTrainingMaterialHref(training.id)} />
                </MetadataListItem>
              )}
            </Facts>
          </ContentStack>
          {training.description && (
            <PeekBlock title={training.materialKind === "text" ? t("catalogue.lesson") : t("myTrainingPeek.instructions")}>
              <WrittenText>{training.description}</WrittenText>
            </PeekBlock>
          )}
          <PeekBlock title={t("myTrainingPeek.howToCompleteIt")}>
            <Text color="secondary">
              {training.materialKind === "text" ? t("catalogue.complete")
                : training.materialFile ? t("myTrainingPeek.downloadInstructions") : t("myTrainingPeek.openInstructions")}
            </Text>
          </PeekBlock>
        </>
      )}
    </PeekPanel>
  );
}

/** The site the material lives on, as a short link label: `www.youtube.com`. */
export function materialHost(url: string): string {
  try {
    return new URL(url).host || url;
  } catch {
    return url;
  }
}
