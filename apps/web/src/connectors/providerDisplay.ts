import { workspaceHref } from "../routes/paths";
import type { ConnectorProvider } from "./transport";

type ProviderDisplay = {
  /** The provider's name, as operators say it. */
  label: string;
  /** What the provider's selected resources are. */
  resources: string;
  /** Where an operator connects it. */
  setup: { href: string; label: string };
};

/**
 * Everything a screen shows about a provider. Typed over the contract's provider list, so a provider
 * added to the API without an entry here fails the type check in this one place.
 */
export const providerDisplay: Record<ConnectorProvider, ProviderDisplay> = {
  github: {
    label: "GitHub",
    resources: "Repositories",
    setup: { href: workspaceHref("github"), label: "Open GitHub connection" },
  },
  google_workspace: {
    label: "Google Workspace",
    resources: "Customer and users",
    setup: { href: workspaceHref("google-workspace"), label: "Open Google Workspace" },
  },
};
