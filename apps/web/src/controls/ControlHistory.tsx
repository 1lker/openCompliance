import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { WorkspaceAccess } from "../api";
import { CheckTimestamp } from "../WorkspaceOverview";
import MemberName from "../identifiers/MemberName";
import { changedFields } from "./controlChanges";
import { ControlFields } from "./ControlFields";
import { useControlHistory } from "./useControlHistory";

export default function ControlHistory({
  access,
  controlId,
  onAccessError,
}: {
  access: WorkspaceAccess;
  controlId: string;
  onAccessError: (failure: unknown) => boolean;
}) {
  const { state, paging, retry, loadOlder } = useControlHistory(access, controlId, onAccessError);
  return (
    <VStack as="section" id="control-history" aria-labelledby="control-history-heading" gap={3}>
      <Heading id="control-history-heading" level={3}>Revision history</Heading>
      {state.kind === "loading" && <Text as="p" role="status">Loading control revisions</Text>}
      {state.kind === "error" && (
        <Banner status="error" role="alert" title="Could not load revision history"
          endContent={<Button label="Retry" onClick={retry} />} />
      )}
      {state.kind === "ready" && (
        <>
          {!state.revisions.length && <Text as="p">No revisions recorded.</Text>}
          {state.revisions.map((control, index) => {
            const previous = state.revisions[index + 1];
            const changes = previous ? changedFields(control, previous) : undefined;
            return (
              <VStack as="article" key={control.revision} aria-label={`Revision ${control.revision}`} gap={2} className="controls-history-entry">
                <HStack as="span" vAlign="center" wrap="wrap" gap={2}>
                  <Text as="span" weight="semibold">Revision {control.revision}</Text>
                  <Text as="span" color="secondary">Recorded by <MemberName memberId={control.revisedByMemberId} /></Text>
                  <Text as="span" color="secondary"><CheckTimestamp value={control.revisedAt} compact /></Text>
                </HStack>
                {control.revision === 1 ? (
                  <Text as="p" color="secondary">Created this control.</Text>
                ) : changes && !changes.length ? (
                  <Text as="p" color="secondary">No definition fields changed.</Text>
                ) : changes ? (
                  <MetadataList label={{ position: "top" }} aria-label={`Changes in revision ${control.revision}`}>
                    {changes.map((change) => (
                      <MetadataListItem key={change.field} label={change.label}>
                        <VStack gap={1}>
                          <Text as="span" color="secondary" style={{ whiteSpace: "pre-wrap" }}>
                            <del>{change.before ?? "None"}</del>
                          </Text>
                          <Text as="span" style={{ whiteSpace: "pre-wrap" }}><ins>{change.after ?? "None"}</ins></Text>
                        </VStack>
                      </MetadataListItem>
                    ))}
                  </MetadataList>
                ) : (
                  <Text as="p" color="secondary">Load older revisions to compare this revision.</Text>
                )}
                <Collapsible defaultIsOpen={false} trigger={<Text as="span">Show full revision {control.revision}</Text>}>
                  <VStack gap={2}>
                    <Text as="p" weight="semibold">{control.title}</Text>
                    <ControlFields control={control} />
                  </VStack>
                </Collapsible>
              </VStack>
            );
          })}
          {paging === "error" && <Text as="p" role="alert">Could not load older revisions.</Text>}
          {state.nextBefore && (
            <VStack hAlign="start">
              <Button
                label={paging === "error" ? "Retry loading older revisions" : "Load older revisions"}
                variant="secondary"
                isLoading={paging === "loading"}
                onClick={() => void loadOlder()}
              />
            </VStack>
          )}
        </>
      )}
    </VStack>
  );
}
