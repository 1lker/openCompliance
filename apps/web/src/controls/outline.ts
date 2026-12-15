import { createContext, useContext } from "react";

/**
 * The heading level of a control's own sections. Beside the register they sit under the control's level-2 title, so
 * they are level 3; on the control's page they sit under its level-1 title, so they are level 2.
 */
const SectionLevel = createContext<2 | 3>(3);

export const ControlSectionLevel = SectionLevel.Provider;

export function useControlSectionLevel(): 2 | 3 {
  return useContext(SectionLevel);
}

/** The heading level of a part inside one of a control's sections. */
export function useControlSubsectionLevel(): 3 | 4 {
  return useContext(SectionLevel) === 2 ? 3 : 4;
}
