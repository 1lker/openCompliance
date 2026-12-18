import { useEffect, useRef } from "react";
import type { ShellCommand } from "../CommandMenu";
import { hasOpenMenuOrListbox } from "../overlay/OverlayPresence";
import { goPrefix, pageTabKeys } from "../shortcuts";
import { pageTabSelector } from "./HeaderShortcuts";

export function useNavigationShortcuts(enabled: boolean, commands: readonly ShellCommand[]) {
  // Resolve G sequences before the list sees a single key such as C or X.
  const pending = useRef(0);
  useEffect(() => {
    if (!enabled) return;
    const reset = () => { pending.current = 0; };
    const navigate = (event: KeyboardEvent) => {
      const prefixed = performance.now() < pending.current;
      reset();
      if (event.defaultPrevented || event.isComposing || event.repeat || event.altKey || event.ctrlKey
        || event.metaKey || event.shiftKey || event.key.length !== 1) return;
      const key = event.key.toUpperCase();
      const index = pageTabKeys.indexOf(key);
      if (!prefixed && key !== goPrefix && index < 0) return;
      const target = event.target;
      if (!(target instanceof HTMLElement) || target.isContentEditable || target.closest(
        'input, textarea, select, [role="textbox"], [role="searchbox"], [role="combobox"], [role="spinbutton"]',
      )) return;
      if (document.documentElement.hasAttribute("data-oc-peek-open") || hasOpenMenuOrListbox()
        || Array.from(document.querySelectorAll('dialog[open], [role="dialog"], [role="alertdialog"]'))
          .some((dialog) => dialog.checkVisibility({ visibilityProperty: true }))) return;
      if (prefixed) {
        const command = commands.find(({ sequence }) => sequence === `${goPrefix} ${key}`);
        if (command) {
          event.preventDefault();
          command.run();
        }
      } else if (key === goPrefix) {
        event.preventDefault();
        pending.current = performance.now() + 1200;
      } else {
        const tab = document.querySelector<HTMLElement>(".oc-layout-header")?.querySelectorAll<HTMLElement>(pageTabSelector)[index];
        if (!tab || !tab.checkVisibility() || tab.matches(':disabled, [aria-disabled="true"]')) return;
        event.preventDefault();
        tab.focus();
        tab.click();
      }
    };
    window.addEventListener("keydown", navigate, true);
    window.addEventListener("blur", reset);
    window.addEventListener("pointerdown", reset);
    return () => {
      window.removeEventListener("keydown", navigate, true);
      window.removeEventListener("blur", reset);
      window.removeEventListener("pointerdown", reset);
    };
  }, [enabled, commands]);
}
