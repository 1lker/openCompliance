import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { WorkspaceAccess } from "../api";
import { personInSentence } from "../program-scope/ScopeRecords";
import { CheckTimestamp } from "../WorkspaceOverview";
import { ControlFields } from "./ControlFields";
import { useControlHistory } from "./useControlHistory";
import { useControlSectionLevel } from "./outline";

export default function ControlHistory({
  access,
  controlId,
  onAccessError,
}: {
  access: WorkspaceAccess;
  controlId: string;
  onAccessError: (failure: unknown) => boolean;
}) {
  const sectionLevel = useControlSectionLevel();
  const { state, paging, retry, loadOlder } = useControlHistory(access, controlId, onAccessError);
  return (
    <VStack as="section" id="control-history" aria-labelledby="control-history-heading" gap={3}>
      <Heading id="control-history-heading" level={sectionLevel}>Revision history</Heading>
      {state.kind === "loading" && <Text as="p" role="status">Loading control revisions</Text>}
      {state.kind === "error" && (
        <Banner status="error" role="alert" title="Could not load revision history"
          endContent={<Button label="Retry" onClick={retry} />} />
      )}
      {state.kind === "ready" && (
        <>
          {!state.revisions.length && <Text as="p">No revisions recorded.</Text>}
          {state.revisions.map((control) => (
            <Collapsible
              key={control.revision}
              defaultIsOpen={false}
              trigger={(
                <HStack as="span" vAlign="center" wrap="wrap" gap={2}>
                  <Text as="span" weight="semibold">Revision {control.revision}</Text>
                  <Text as="span" color="secondary"><bdi>{personInSentence(control.revisedBy ?? control.revisedByMemberId)}</bdi></Text>
                  <Text as="span" color="secondary"><CheckTimestamp value={control.revisedAt} /></Text>
                </HStack>
              )}
            >
              <VStack gap={2}>
                <Text as="p" weight="semibold">{control.title}</Text>
                <ControlFields control={control} />
              </VStack>
            </Collapsible>
          ))}
          {paging === "error" && <Banner status="error" role="alert" title="Could not load older revisions." />}
          {state.nextBefore && (
            <VStack hAlign="start">
              <Button
                label={paging === "error" ? "Retry" : "Load older revisions"}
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
