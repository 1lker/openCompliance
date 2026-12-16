import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { useLayoutEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { Actions, ContentStack, InlineRow } from "../ui/layout";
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
  const { t: auditT } = useTranslation("audit-engagements");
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
      <Heading level={3} accessibilityLevel={2} id="create-engagement-window-heading">{auditT("githubCollectionWindow")}</Heading>
    </Mark>
  );
  const action = (
    <Actions stretchBelow="narrow">
      {pinned ? (
        <Button ref={removeButton} type="button" label={auditT("removeWindowSample")} variant="ghost"
          isDisabled={disabled} onClick={onRemove} />
      ) : (
        <Button ref={chooseButton} type="button" label={open ? auditT("hideCollectionWindows") : auditT("chooseCollectionWindow")}
          variant="secondary" isDisabled={disabled || (!open && atLimit)}
          aria-expanded={open} aria-controls={open ? "create-engagement-window-picker" : undefined}
          onClick={() => setOpen((current) => !current)} />
      )}
    </Actions>
  );
  return (
    <ContentStack as="section" aria-labelledby="create-engagement-window-heading">
      <InlineRow justify="between">
        {heading}
        {action}
      </InlineRow>
      {pinned ? (
        <>
          <GitHubWindowFacts window={pinned.window} sampled={pinned.samples.length} />
          {!windowFits(pinned.window, periodFrom, periodUntil) && (
            <Banner status="warning" title={auditT("thePinnedWindowMustFitWithinTheEngagementS")} />
          )}
          {pinned.window.populationCount > 0 && pinned.samples.length === 0 && (
            <Banner status="warning" title={auditT("removeThisWindowSampleAndChooseAtLeastOne")} />
          )}
        </>
      ) : open && (
        <ContentStack id="create-engagement-window-picker">
          <GitHubWindowPicker access={access} periodFrom={periodFrom} periodUntil={periodUntil} disabled={disabled || atLimit}
            pinLabel={auditT("pinWindowSample")} canPin={canPin} onResolveCheckTitle={onResolveCheckTitle} onAuthFailure={onAuthFailure}
            onPin={(sample) => { onPin(sample); setOpen(false); }} />
        </ContentStack>
      )}
    </ContentStack>
  );
}
