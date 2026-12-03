import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { WorkspaceAccess } from "../api";
import { CheckTimestamp } from "../WorkspaceOverview";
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
            const changeText = control.revision === 1 ? "Created"
              : changes ? (changes.length ? `Changed: ${changes.join(", ")}` : "No definition changes")
              : undefined;
            return (
            <Collapsible
              key={control.revision}
              defaultIsOpen={false}
              trigger={(
                <HStack as="span" vAlign="center" wrap="wrap" gap={2}>
                  <Text as="span" weight="semibold">Revision {control.revision}</Text>
                  <Text as="span" color="secondary"><Code>{control.revisedByMemberId}</Code></Text>
                  <Text as="span" color="secondary"><CheckTimestamp value={control.revisedAt} /></Text>
                  {changeText && <Text as="span" color="secondary" data-testid="revision-changes">{changeText}</Text>}
                </HStack>
              )}
            >
              <VStack gap={2}>
                <Text as="p" weight="semibold">{control.title}</Text>
                <ControlFields control={control} />
              </VStack>
            </Collapsible>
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
