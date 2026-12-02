/**
 * Trimming a set of characters off the ends of a string, in time linear in the string. The regex forms
 * (`/[…]+$/`, `/^[…]+|[…]+$/g`) are quadratic on a backtracking engine: on a long run of those characters followed by
 * another one, every position in the run starts a match that fails at the end of the run.
 */

/** `s` without the characters in `chars` at its end. */
export function trimEndChars(s: string, chars: string): string {
  let end = s.length;
  while (end > 0 && chars.includes(s[end - 1]!)) end--;
  return s.slice(0, end);
}

/** `s` without the characters in `chars` at either end. */
export function trimChars(s: string, chars: string): string {
  let start = 0;
  let end = s.length;
  while (start < end && chars.includes(s[start]!)) start++;
  while (end > start && chars.includes(s[end - 1]!)) end--;
  return s.slice(start, end);
}
