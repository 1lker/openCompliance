/** PROTOTYPE ONLY (not for merge): which option of a design prototype this browser shows, from localStorage. */
export function protoOption(key: string): string {
  try {
    return window.localStorage.getItem(`oc-proto-${key}`) ?? "";
  } catch {
    return "";
  }
}
