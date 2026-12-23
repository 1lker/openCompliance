import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Icon } from "@astryxdesign/core/Icon";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { useTranslation } from "react-i18next";
import { concealDocumentTitle } from "../documentTitle";
import { clearToasts } from "../feedback";
import { getOverlayPortalContainer } from "./OverlayPresence";

/** On the document while the lock is up: `panel.css` hides everything but the lock. */
const LOCKED_ATTR = "data-oc-session-locked";

/**
 * Covers the whole page when the session ended while a form held typed input. What was typed stays in the open page's
 * memory only, and nobody can read it or the page behind it until the same member signs in again, which takes the
 * lock away (`useRefusedSave`). `Sign in` opens another tab: every sign-in method works there, also one that leaves
 * the site, and nothing typed here is lost on the way. Discarding asks once more in place.
 */
export function SessionLock({ onDiscard }: { onDiscard: () => void }) {
  const { t } = useTranslation("shell-home");
  const [confirming, setConfirming] = useState(false);
  const dialogRef = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    const showTitle = concealDocumentTitle();
    clearToasts();
    document.documentElement.setAttribute(LOCKED_ATTR, "");
    const lock = () => {
      if (!dialog.open && dialog.isConnected) dialog.showModal();
    };
    lock();
    // The browser closes a modal by itself on a repeated Escape, whatever the page answers.
    dialog.addEventListener("close", lock);
    return () => {
      dialog.removeEventListener("close", lock);
      document.documentElement.removeAttribute(LOCKED_ATTR);
      dialog.close();
      showTitle();
    };
  }, []);

  const lock = (
    <dialog
      ref={dialogRef}
      className="oc-session-lock"
      aria-label={t("refusedSave.expired")}
      onCancel={(event) => event.preventDefault()}
      onKeyDown={(event) => {
        event.stopPropagation();
        if (event.key === "Escape") event.preventDefault();
      }}
    >
      <div className="oc-full-page-state">
        <VStack gap={3} hAlign="center">
          <EmptyState
            headingLevel={1}
            icon={<span className="oc-full-page-state-glyph"><Icon icon="oc:locked" size="md" /></span>}
            title={confirming ? t("dialog.discardTitle") : t("refusedSave.expired")}
            description={confirming ? t("refusedSave.discardBody") : t("refusedSave.kept")}
            actions={confirming ? (
              <>
                <Button label={t("dialog.cancel")} variant="secondary" onClick={() => setConfirming(false)} />
                <Button label={t("dialog.discard")} variant="destructive" onClick={onDiscard} />
              </>
            ) : (
              <>
                <Button label={t("dialog.discard")} variant="secondary" onClick={() => setConfirming(true)} />
                <Button label={t("refusedSave.signIn")} variant="primary" href="/" target="_blank" rel="noopener" />
              </>
            )}
          />
        </VStack>
      </div>
    </dialog>
  );
  const portalTarget = getOverlayPortalContainer();
  return portalTarget ? createPortal(lock, portalTarget) : lock;
}
