/**
 * Whether an answer already says the choice first, as "Yes, every day" does and "Nothing" does not for "No".
 * "1,000 users" and "1.5 hours" do not say "1". The CSV export (`opens_with` in the API) follows the same rule.
 */
export function opensWith(answer: string, choice: string): boolean {
  return answer.startsWith(choice) && /^(?:$|[,.;:!\n。、，](?![0-9]))/.test(answer.slice(choice.length));
}
