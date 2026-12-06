import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { VStack } from "@astryxdesign/core/VStack";
import { useLayoutEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { Mark } from "../ui/marks/Mark";
import GitHubWindowFacts from "./GitHubWindowFacts";
import GitHubWindowPicker from "./GitHubWindowPicker";
import { windowFits, type WindowSample } from "./githubWindowTransport";

export default function CreateEngagementWindow({
  access, pinned, disabled, atLimit, periodFrom, periodUntil, canPin, onPin, onRemove, onAuthFailure,
}: {
  access: WorkspaceAccess; pinned?: WindowSample; disabled: boolean; atLimit: boolean;
  /** Absent for a point-in-time engagement: a window may start any time before its as-of date. */
  periodFrom: string | undefined; periodUntil: string; canPin: (samples: WindowSample["samples"]) => boolean;
  onPin: (sample: WindowSample) => void; onRemove: () => void; onAuthFailure: (error?: ApiError) => void;
}) {
  const [open, setOpen] = useState(false);
  const chooseButton = useRef<HTMLButtonElement>(null);
  const removeButton = useRef<HTMLButtonElement>(null);
  const wasPinned = useRef(false);
  useLayoutEffect(() => {
    if (pinned && !wasPinned.current) removeButton.current?.focus();
    if (!pinned && wasPinned.current) chooseButton.current?.focus();
    wasPinned.current = Boolean(pinned);
  }, [pinned]);
  return (
    <VStack as="section" aria-labelledby="create-engagement-window-heading" gap={2}>
      <Mark kind="connector" id="github" size="lg">
        <Heading level={3} id="create-engagement-window-heading">GitHub collection window</Heading>
      </Mark>
      {pinned ? (
        <>
          <GitHubWindowFacts window={pinned.window} sampled={pinned.samples.length} />
          {!windowFits(pinned.window, periodFrom, periodUntil) && (
            <Banner status="warning" title="The pinned window must fit within the engagement’s UTC dates." />
          )}
          {pinned.window.populationCount > 0 && pinned.samples.length === 0 && (
            <Banner status="warning" title="Remove this window sample and choose at least one check before pinning it again." />
          )}
          <VStack hAlign="start">
            <Button ref={removeButton} type="button" label="Remove window sample" variant="ghost"
              className="engagements-touch-action" isDisabled={disabled} onClick={onRemove} />
          </VStack>
        </>
      ) : (
        <>
          <VStack hAlign="start">
            <Button ref={chooseButton} type="button" label={open ? "Hide collection windows" : "Choose collection window"}
              variant="secondary" className="engagements-touch-action" isDisabled={disabled || (!open && atLimit)}
              aria-expanded={open} aria-controls={open ? "create-engagement-window-picker" : undefined}
              onClick={() => setOpen((current) => !current)} />
          </VStack>
          {open && (
            <VStack id="create-engagement-window-picker">
              <GitHubWindowPicker access={access} periodFrom={periodFrom} periodUntil={periodUntil} disabled={disabled || atLimit}
                pinLabel="Pin window sample" canPin={canPin} onAuthFailure={onAuthFailure}
                onPin={(sample) => { onPin(sample); setOpen(false); }} />
            </VStack>
          )}
        </>
      )}
    </VStack>
  );
}
