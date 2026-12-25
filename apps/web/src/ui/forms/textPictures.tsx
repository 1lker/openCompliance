import { createContext, use, useEffect, useMemo, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import type { components } from "../../generated/schema";
import { pictureNamed, readPicture } from "./pictureAddress";

/** The pictures the server sent with a text, by the digest the text names them by. */
type SentPictures = ReadonlyMap<string, string>;
/** `undefined` where pictures are read from the policy library, `null` until the ones sent can be shown. */
const SentPicturesContext = createContext<SentPictures | null | undefined>(undefined);

/**
 * Shows the pictures of the texts inside it from the files the server sent with those texts, for someone who may read
 * only that text. Without it a picture is read from the policy library.
 */
export function TextPictures({ pictures, children }: { pictures: components["schemas"]["PolicyPicture"][]; children: ReactNode }) {
  const [addresses, setAddresses] = useState<SentPictures | null>(null);
  useEffect(() => {
    const made = new Map(pictures.map(({ digest, mediaType, fileContent }) => {
      const bytes = Uint8Array.from(atob(fileContent), (character) => character.charCodeAt(0));
      return [digest, URL.createObjectURL(new Blob([bytes], { type: mediaType }))];
    }));
    setAddresses(made);
    return () => made.forEach((address) => URL.revokeObjectURL(address));
  }, [pictures]);
  return <SentPicturesContext value={addresses}>{children}</SentPicturesContext>;
}

/**
 * An image in a text. A picture kept with the policy is shown; any other image shows as its description in brackets,
 * because a text never loads a picture from anywhere else.
 */
export function TextImage({ src, alt }: { src: string; alt: string }) {
  const { t } = useTranslation("policies-risks-checks");
  const sent = use(SentPicturesContext);
  const [failed, setFailed] = useState(false);
  const [read, setRead] = useState<string>();
  const picture = useMemo(() => pictureNamed(src), [src]);
  const wanted = sent === undefined ? picture?.digest : undefined;
  useEffect(() => {
    if (!wanted) return;
    const reading = new AbortController();
    let made: string | undefined;
    setFailed(false);
    setRead(undefined);
    readPicture(wanted, reading.signal).then((address) => {
      if (reading.signal.aborted) return URL.revokeObjectURL(address);
      made = address;
      setRead(address);
    }).catch(() => { if (!reading.signal.aborted) setFailed(true); });
    return () => {
      reading.abort();
      if (made) URL.revokeObjectURL(made);
    };
  }, [wanted]);
  if (!picture) return <span>[{alt}]</span>;
  const description = alt || t("policies.pictureWithoutDescription");
  const address = sent === undefined ? read : sent?.get(picture.digest);
  if (failed || (sent && !address)) return <span>[{t("policies.pictureNotShown", { description })}]</span>;
  return (
    <img className="oc-text-picture" src={address} alt={description} width={picture.width} height={picture.height}
      onError={() => setFailed(true)} />
  );
}
