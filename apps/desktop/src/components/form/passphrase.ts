export const MIN_CHARACTERS = 12;
export const MAX_BYTES = 1024;

/** Characters as the service counts them: code points, not UTF-16 units. */
export function countCharacters(value: string): number {
  let count = 0;
  for (const _ of value) count += 1;
  return count;
}

function countBytes(value: string): number {
  const bytes = new TextEncoder().encode(value);
  const { length } = bytes;
  bytes.fill(0);
  return length;
}

/** Why a new passphrase cannot be used, or undefined. Existing ones are never checked this way. */
export function newPassphraseProblem(value: string): string | undefined {
  if (value === "") return "Enter a passphrase.";
  if (countCharacters(value) < MIN_CHARACTERS) return `Use at least ${MIN_CHARACTERS} characters.`;
  if (countBytes(value) > MAX_BYTES) return `This is too long. The limit is ${MAX_BYTES} bytes.`;
  return undefined;
}

/** The problem with a repeated passphrase, or undefined. */
export function repeatProblem(value: string, repeated: string): string | undefined {
  if (repeated === "") return "Enter the passphrase a second time.";
  return value === repeated ? undefined : "The two passphrases are different.";
}
