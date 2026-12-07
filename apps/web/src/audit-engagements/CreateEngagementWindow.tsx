import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { VStack } from "@astryxdesign/core/VStack";
import { useLayoutEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { Mark } from "../ui/marks/Mark";
import GitHubWindowFacts from "./GitHubWindowFacts";
import GitHubWindowPicker from "./GitHubWindowPicker";
import { windowFits, type SampleCheck, type WindowSample } from "./githubWindowTransport";

export default function CreateEngagementWindow({
  access, pinned, disabled, atLimit, periodFrom, periodUntil, canPin, onPin, onRemove, onResolveCheckTitle, onAuthFailure,
}: {
  access: WorkspaceAccess; pinned?: WindowSample; disabled: boolean; atLimit: boolean;
  /** Absent for a point-in-time engagement: a window may start any time before its as-of date. */
  periodFrom: string | undefined; periodUntil: string; canPin: (samples: WindowSample["samples"]) => boolean;
  onPin: (sample: WindowSample) => void; onRemove: () => void;
  onResolveCheckTitle?: (selection: SampleCheck, title: string) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const narrow = useIsNarrow();
  const [open, setOpen] = useState(false);
  const chooseButton = useRef<HTMLButtonElement>(null);
  const removeButton = useRef<HTMLButtonElement>(null);
  const wasPinned = useRef(false);
  useLayoutEffect(() => {
    if (pinned && !wasPinned.current) removeButton.current?.focus();
    if (!pinned && wasPinned.current) chooseButton.current?.focus();
    wasPinned.current = Boolean(pinned);
  }, [pinned]);
  const heading = (
    <Mark kind="connector" id="github" size="lg">
      <Heading level={3} accessibilityLevel={2} id="create-engagement-window-heading">GitHub collection window</Heading>
    </Mark>
  );
  const action = pinned ? (
    <Button ref={removeButton} type="button" label="Remove window sample" variant="ghost"
      width={narrow ? "100%" : undefined} isDisabled={disabled} onClick={onRemove} />
  ) : (
    <Button ref={chooseButton} type="button" label={open ? "Hide collection windows" : "Choose collection window"}
      variant="secondary" width={narrow ? "100%" : undefined} isDisabled={disabled || (!open && atLimit)}
      aria-expanded={open} aria-controls={open ? "create-engagement-window-picker" : undefined}
      onClick={() => setOpen((current) => !current)} />
  );
  return (
    <VStack as="section" aria-labelledby="create-engagement-window-heading" gap={3}>
      {!narrow ? (
        <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
          {heading}
          {action}
        </HStack>
      ) : heading}
      {narrow && action}
      {pinned ? (
        <>
          <GitHubWindowFacts window={pinned.window} sampled={pinned.samples.length} />
          {!windowFits(pinned.window, periodFrom, periodUntil) && (
            <Banner status="warning" title="The pinned window must fit within the engagement’s UTC dates." />
          )}
          {pinned.window.populationCount > 0 && pinned.samples.length === 0 && (
            <Banner status="warning" title="Remove this window sample and choose at least one check before pinning it again." />
          )}
        </>
      ) : open && (
        <VStack id="create-engagement-window-picker">
          <GitHubWindowPicker access={access} periodFrom={periodFrom} periodUntil={periodUntil} disabled={disabled || atLimit}
            pinLabel="Pin window sample" canPin={canPin} onResolveCheckTitle={onResolveCheckTitle} onAuthFailure={onAuthFailure}
            onPin={(sample) => { onPin(sample); setOpen(false); }} />
        </VStack>
      )}
    </VStack>
  );
}
