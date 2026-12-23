import { useCallback, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { missingCharacters } from "./missingCharacters";

type Offer = { characters: string; download: () => void };

/**
 * Asks before a PDF is taken that cannot show some characters of its text. `offer` opens the question when `failure`
 * is that refusal and says whether it did; `download` runs when the person takes the file as it is.
 */
export function useIncompletePdf(): { dialog: ReactNode; offer: (failure: unknown, download: () => void) => boolean } {
  const { t } = useTranslation("common");
  const [shown, setShown] = useState<Offer | null>(null);
  const offer = useCallback((failure: unknown, download: () => void) => {
    const characters = missingCharacters(failure);
    if (!characters) return false;
    setShown({ characters, download });
    return true;
  }, []);
  const dialog = (
    <ConfirmDialog
      isOpen={shown !== null}
      onClose={() => setShown(null)}
      title={t("pdfCharacters.title")}
      description={t("pdfCharacters.description", { characters: shown?.characters ?? "" })}
      actionLabel={t("pdfCharacters.download")}
      actionVariant="primary"
      onConfirm={() => {
        setShown(null);
        shown?.download();
      }}
    />
  );
  return { dialog, offer };
}
