import type { Guide } from "../../ui/GuideLinks";

/** One step of what a person does in the provider's console before the Connect form, in the order they do it. */
export type SetupStep = {
  /** What to do, in one or two short sentences. */
  text: string;
  title?: string;
  codeTitle?: string;
  /** What to run or copy, shown with a copy button. */
  code?: string;
  /** Where in the provider's console the step happens, or the setup guide section a step needs. */
  link?: { href: string; label: string } | { guide: Guide; label: string };
};

/** Each provider's steps, built when the page shows them so they follow the current language. */
export type SetupSteps = Partial<Record<import("../transport").ConnectorProvider, () => SetupStep[]>>;
