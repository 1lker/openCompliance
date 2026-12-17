import { DropdownMenu, DropdownMenuRadioGroup, DropdownMenuRadioItem } from "@astryxdesign/core/DropdownMenu";
import { Globe } from "lucide-react";
import { useEffect } from "react";
import { useTranslation } from "react-i18next";
import { applyVisitorLanguage, visitorLanguage, visitorLanguageNames, visitorLanguages } from "../../i18n";

/**
 * Opens a public page in the visitor's language: the one its address asks for, else their earlier choice, else their
 * browser's. The language of a signed-in member's workspace is not changed.
 */
export function useVisitorLanguage() {
  useEffect(() => {
    applyVisitorLanguage(visitorLanguage());
  }, []);
}

/**
 * The visitor's language choice in the public top bar: a globe and the current language's code, as Probo's portal
 * shows it, opening the languages by their own names.
 */
export function VisitorLanguageMenu() {
  const { t, i18n } = useTranslation("trust-visitor");
  const current = i18n.language;
  return (
    <DropdownMenu
      button={{
        label: current.split("-")[0]!.toUpperCase(),
        "aria-label": t("language.label", { language: visitorLanguageNames[current] ?? current }),
        variant: "ghost",
        size: "sm",
        icon: <Globe size={16} aria-hidden />,
      }}
      alignment="end"
      menuWidth={208}
      menuMaxHeight={560}
    >
      <DropdownMenuRadioGroup
        label={t("language.title")}
        value={current}
        onChange={(language) => applyVisitorLanguage(language, true)}
      >
        {visitorLanguages.map((code) => (
          <DropdownMenuRadioItem key={code} value={code} label={visitorLanguageNames[code] ?? code} />
        ))}
      </DropdownMenuRadioGroup>
    </DropdownMenu>
  );
}
