import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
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
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { myTrainingsQuery, peopleKeys } from "./queries";
import { completeMyTraining, myTrainingMaterialHref, type MyTraining, type TrainingMaterialFile } from "./transport";

export function renewalText(months: number | null): string {
  if (months === null) return "Once";
  if (months === 12) return "Every year";
  return months === 1 ? "Every month" : `Every ${months} months`;
}

export const materialLabels: Record<MyTraining["materialKind"], string> = { link: "Link", video: "Video", file: "File" };

/** The material as a link: an uploaded file downloads from `fileHref`, any other material opens its site in a new tab. */
export function MaterialLink({ materialUrl, materialFile, fileHref }: {
  materialUrl: string | null;
  materialFile: TrainingMaterialFile | null;
  fileHref: string;
}) {
  if (materialFile) {
    return (
      <Text>
        <Link href={fileHref} download hasUnderline><bdi>{materialFile.fileName}</bdi></Link>
        {" "}
        <Text color="secondary">{formatBytes(materialFile.sizeBytes)}</Text>
      </Text>
    );
  }
  const url = materialUrl ?? "";
  return <Link href={url} isExternalLink hasUnderline>{materialHost(url)}</Link>;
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
  const queryClient = useQueryClient();
  const query = useQuery(myTrainingsQuery(access));
  const [error, setError] = useState<string | null>(null);
  const training = query.data?.find((item) => item.id === trainingId);
  const complete = useMutation({
    mutationFn: (signal: AbortSignal) => completeMyTraining(access, trainingId, withRequestTimeout(signal)),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: peopleKeys.mine(access), exact: true });
      onCompleted("Training marked complete.");
    },
    onError: (failure) => {
      if (failure instanceof ControlScopeError || isAuthError(failure)) {
        onAccessError(failure);
        return;
      }
      setError(isNotFoundError(failure)
        ? "This training is no longer assigned to you."
        : "Could not record the completion. Try again.");
    },
  });

  const unavailable = query.isError && (query.error instanceof ControlScopeError || isAuthError(query.error));
  const missing = query.isSuccess && !training;
  const open = training && training.state !== "complete" && training.state !== "excluded";

  return (
    <PeekPanel
      title={training?.title ?? fallbackTitle}
      subtitle={training ? `Training · ${materialLabels[training.materialKind]}` : "Training"}
      isOpen
      wholeTimes
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      focusKey={focusKey}
      footer={training ? (
        <>
          {training.materialFile ? (
            <Button
              label="Download material"
              variant={open ? "secondary" : "primary"}
              href={myTrainingMaterialHref(training.id)}
            />
          ) : (
            <Button
              label={training.materialKind === "video" ? "Watch training" : "Open training"}
              variant={open ? "secondary" : "primary"}
              href={training.materialUrl ?? ""}
              target="_blank"
              rel="noopener noreferrer"
            />
          )}
          {open && (
            <Button
              label="Mark as completed"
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
        <PeekSkeleton label="Loading training" />
      ) : unavailable || missing ? (
        <PageFailure
          kind="denied"
          title="This training is no longer assigned to you."
          description="It may have been completed, archived or reassigned."
        />
      ) : query.isError || !training ? (
        <PageFailure
          kind="load"
          title="Could not load the training."
          isRetrying={query.isRefetching}
          onRetry={() => void query.refetch()}
        />
      ) : (
        <>
          <ContentStack>
            {error && <Banner status="error" title={error} />}
            <Facts placement="peek">
              <MetadataListItem label="Status">
                {training.state === "complete" && training.completedOn
                  ? <LifecycleText kind="training" state="complete" detail={<>on <DateText value={training.completedOn} /></>} />
                  : <LifecycleText kind="training" state={training.state} />}
              </MetadataListItem>
              {training.dueOn && (
                <MetadataListItem label={training.state === "complete" ? "Due again" : "Due"}>
                  <Text><DateText value={training.dueOn} /></Text>
                </MetadataListItem>
              )}
              <MetadataListItem label="Repeats">
                <Text>{renewalText(training.renewalMonths)}</Text>
              </MetadataListItem>
              <MetadataListItem label="Material">
                <MaterialLink materialUrl={training.materialUrl} materialFile={training.materialFile}
                  fileHref={myTrainingMaterialHref(training.id)} />
              </MetadataListItem>
            </Facts>
          </ContentStack>
          {training.description && (
            <PeekBlock title="Instructions">
              <WrittenText>{training.description}</WrittenText>
            </PeekBlock>
          )}
          <PeekBlock title="How to complete it">
            <Text color="secondary">
              {training.materialFile ? "Download the material" : "Open the training"}, go through it, then mark it as completed. Your completion is recorded with today&apos;s date.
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
