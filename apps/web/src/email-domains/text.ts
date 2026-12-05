export function hoursText(hours: number): string {
  return hours === 1 ? "hour" : `${hours} hours`;
}

export function dnssecText(status: string): string {
  switch (status) {
    case "validated": return "DNSSEC validated";
    case "not_signed": return "DNSSEC not signed";
    default: return "DNSSEC not determinable";
  }
}
