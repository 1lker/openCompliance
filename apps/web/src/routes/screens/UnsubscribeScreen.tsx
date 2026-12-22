import { useSearch } from "@tanstack/react-router";
import { UnsubscribePage } from "../../unsubscribe/UnsubscribePage";
import { useProductAccent, usePublicAppearanceMenu } from "../publicAppearance";

export default function UnsubscribeScreen() {
  const search = useSearch({ strict: false }) as { token?: unknown };
  const appearanceMenu = usePublicAppearanceMenu();
  useProductAccent();
  return <UnsubscribePage token={typeof search.token === "string" ? search.token : ""} appearanceMenu={appearanceMenu} />;
}
