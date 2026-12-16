import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import type { WorkspaceAccess } from "../api";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { isAuthError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { Actions, ContentStack, InlineFacts, InlineRow, PageFailure, Rows, TightStack } from "../ui/layout";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { StatusMark } from "../ui/status/StatusMark";
import { WrittenText } from "../ui/WrittenText";
import { evidenceItemKeys } from "./queryKeys";
import { ITEM_STATUS_LABELS, listEvidenceItemRevisions, type EvidenceItem, type EvidenceItemRevision } from "./transport";

function Revisions({ access, controlId, item, onAccessError }: {
  access: WorkspaceAccess;
  controlId: string;
  item: EvidenceItem;
  onAccessError: (failure: unknown) => boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  const list = usePagedRecordsQuery<EvidenceItemRevision>(
    evidenceItemKeys.history(access, controlId, item.id),
    (before, signal) => listEvidenceItemRevisions(access, controlId, item.id, before, signal),
    (failure) => { if (!isAuthError(failure)) onAccessError(failure); },
  );
  const revisions = [...(list.page?.items ?? [])].sort((left, right) => right.revision - left.revision);
  return (
    <ContentStack>
      {list.status === "loading" && !list.page && (
        <RegionSkeleton label={t("evidence.loadingItemHistory")} rows={2} />
      )}
      {list.status === "error" && (
        <PageFailure
          kind="load"
          title={t("evidence.couldNotLoadTheHistory")}
          onRetry={() => list.load()}
        />
      )}
      {revisions.length > 0 && (
        <Rows aria-label={t("evidence.historyOf", { name: item.name })}>
          {revisions.map((revision) => (
            <ListItem key={revision.id}
              label={(
                <InlineRow>
                  <Text as="span" dir="auto">{revision.definition.name}</Text>
                  <StatusMark form={revision.status === "active" ? "on" : "plain"} label={ITEM_STATUS_LABELS[revision.status]} />
                </InlineRow>
              )}
              description={(
                <TightStack>
                  <InlineRow>
                    <Person person={revision.revisedBy} />
                    <InlineFacts
                      items={[
                        <DateText value={revision.revisedAt} withTime />,
                        t("evidence.revisionNumber", { revision: revision.revision }),
                      ]}
                    />
                  </InlineRow>
                  {revision.notApplicableReason && <Text dir="auto">{t("evidence.reasonLabel")} {revision.notApplicableReason}</Text>}
                </TightStack>
              )} />
          ))}
        </Rows>
      )}
      {list.page?.nextBefore && (
        <Actions>
          <Button label={t("evidence.loadOlderRevisions")} variant="secondary"
            onClick={() => list.load(list.page?.nextBefore ?? null)} />
        </Actions>
      )}
    </ContentStack>
  );
}

/** What the item asks for, then every revision of it, newest first: what changed it, who and when. */
export function ItemHistoryDrawer({ access, controlId, item, onClose, onAccessError }: {
  access: WorkspaceAccess;
  controlId: string;
  /** The item whose history is open; absent when closed. */
  item?: EvidenceItem;
  onClose: () => void;
  onAccessError: (failure: unknown) => boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  return (
    <InfoDrawer title={t("evidence.itemHistory")} subtitle={item?.name} isOpen={item !== undefined} onClose={onClose}>
      {item && (
        <>
          <PeekBlock title={t("evidence.description")}>
            <TightStack>
              <WrittenText>{item.description}</WrittenText>
              {item.requiredWhen && <Text color="secondary" dir="auto">{t("evidence.requiredWhen")} {item.requiredWhen}</Text>}
            </TightStack>
          </PeekBlock>
          <PeekBlock title={t("evidence.revisions")}>
            <Revisions access={access} controlId={controlId} item={item} onAccessError={onAccessError} />
          </PeekBlock>
        </>
      )}
    </InfoDrawer>
  );
}
