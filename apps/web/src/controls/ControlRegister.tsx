import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useRef, useState, type Ref } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { WorkspacePending } from "../WorkspaceFeedback";
import CreateControlForm from "./CreateControlForm";
import type { Control } from "./transport";
import { useControlRegister } from "./useControlRegister";

function applicabilityLabel(control: Control) {
  return control.applicability === "applicable" ? "Applicable" : "Excluded";
}

function Owner({ control }: { control: Control }) {
  return <span><Code>{control.ownerMemberId}</Code>{!control.ownerActive && " (inactive)"}</span>;
}

function ControlDetails({ control, headingRef }: { control: Control; headingRef: Ref<HTMLHeadingElement> }) {
  return (
    <VStack as="section" aria-labelledby="control-detail-heading" gap={3}>
      <Heading level={2} id="control-detail-heading" tabIndex={-1} ref={headingRef}>{control.title}</Heading>
      <MetadataList label={{ position: "top" }}>
        <MetadataListItem label="Objective"><Text as="span" style={{ whiteSpace: "pre-wrap" }}>{control.objective}</Text></MetadataListItem>
        <MetadataListItem label="Scope"><Text as="span" style={{ whiteSpace: "pre-wrap" }}>{control.scope}</Text></MetadataListItem>
        <MetadataListItem label="Owner"><Owner control={control} /></MetadataListItem>
        <MetadataListItem label="Applicability">{applicabilityLabel(control)}</MetadataListItem>
        {control.applicabilityRationale && (
          <MetadataListItem label="Applicability rationale">
            <Text as="span" style={{ whiteSpace: "pre-wrap" }}>{control.applicabilityRationale}</Text>
          </MetadataListItem>
        )}
        <MetadataListItem label="Next review"><time dateTime={control.nextReviewOn}>{control.nextReviewOn}</time></MetadataListItem>
      </MetadataList>
    </VStack>
  );
}

export default function ControlRegister({
  access,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { state, paging, loadOlder, save, retry } = useControlRegister(access, onAccessChange);
  const [creating, setCreating] = useState(false);
  const [selectedId, setSelectedId] = useState<string>();
  const [announcement, setAnnouncement] = useState("");
  const newControl = useRef<HTMLButtonElement>(null);
  const detailHeading = useRef<HTMLHeadingElement>(null);

  function openDetail(control: Control) {
    setSelectedId(control.id);
    window.requestAnimationFrame(() => detailHeading.current?.focus());
  }

  if (state.kind === "loading") return <WorkspacePending view="controls" />;
  if (state.kind === "unavailable") {
    return <EmptyState title="Controls unavailable" headingLevel={2} description="Controls are unavailable in this workspace scope." />;
  }
  if (state.kind === "error") {
    return <Banner status="error" role="alert" title="Could not load controls" endContent={<Button label="Retry" onClick={retry} />} />;
  }
  if (state.kind !== "ready") return null;

  const selected = state.controls.find(({ id }) => id === selectedId);
  return (
    <VStack gap={5} style={{ overflowWrap: "anywhere" }}>
      {creating ? (
        <CreateControlForm
          access={access}
          onAccessChange={onAccessChange}
          save={save}
          onSaved={(control) => {
            setCreating(false);
            setAnnouncement("Control saved.");
            openDetail(control);
          }}
          onCancel={() => {
            setCreating(false);
            window.requestAnimationFrame(() => newControl.current?.focus());
          }}
        />
      ) : (
        <VStack hAlign="start">
          <Button ref={newControl} label="New control" onClick={() => { setAnnouncement(""); setCreating(true); }} />
        </VStack>
      )}
      {announcement && <Text as="p" role="status">{announcement}</Text>}
      {state.controls.length ? (
        <VStack as="section" aria-label="Control definitions" gap={3}>
          <Table
            aria-label="Control definitions"
            data={state.controls}
            idKey="id"
            density="compact"
            columns={[
              {
                key: "title",
                header: "Control",
                width: proportional(1, { minWidth: 148 }),
                renderCell: (control) => (
                  <Button
                    label={control.title}
                    aria-current={control.id === selectedId ? "true" : undefined}
                    variant={control.id === selectedId ? "secondary" : "ghost"}
                    onClick={() => openDetail(control)}
                  />
                ),
              },
              { key: "owner", header: "Owner", width: proportional(1, { minWidth: 132 }), renderCell: (control) => <Owner control={control} /> },
              { key: "applicability", header: "Applicability", width: pixel(112), renderCell: applicabilityLabel },
              {
                key: "nextReview",
                header: "Next review",
                width: pixel(132),
                renderCell: (control) => <time dateTime={control.nextReviewOn}>{control.nextReviewOn}</time>,
              },
            ]}
          />
          {paging === "error" && <Text as="p" role="alert">Could not load older controls.</Text>}
          {state.nextBefore && (
            <VStack hAlign="start">
              <Button
                label={paging === "error" ? "Retry loading older controls" : "Load older controls"}
                variant="secondary"
                isLoading={paging === "loading"}
                onClick={() => void loadOlder()}
              />
            </VStack>
          )}
        </VStack>
      ) : !creating && (
        <EmptyState title="No controls yet" headingLevel={2} description="Create a control definition to record its owner, scope, and next review date." />
      )}
      {selected && (
        <>
          <Divider />
          <ControlDetails control={selected} headingRef={detailHeading} />
        </>
      )}
    </VStack>
  );
}
