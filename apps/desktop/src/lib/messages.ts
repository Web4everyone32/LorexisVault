import type { AppError, ErrorCode, LockReason, PackageInfo } from "@/lib/contract";

/** What happened, and what to do about it, for every code the service can return. */
const wording: Record<ErrorCode, string> = {
  locked: "The vault is locked. Unlock it and try again.",
  nothingChosen: "No file is selected. Choose one and try again.",
  wrongPassphrase:
    "That passphrase did not open the vault. Either it is wrong, or the start of the vault file was altered; the two cannot be told apart.",
  wrongRecoveryPassphrase:
    "That recovery passphrase did not open the package. Either it is wrong, or the package was altered.",
  weakPassphrase: "Use a passphrase of at least 12 characters and at most 1024 bytes.",
  notFound: "This entry no longer exists.",
  conflict:
    "Another program changed the vault, so your change was not saved. The latest version is loaded; check it and try again.",
  busy: "Another program is using the vault file. Close it there, then try again.",
  dialogOpen: "A LorexisVault file dialog is already open. Finish or close it, then try again.",
  alreadyExists: "A file with that name already exists. Nothing was replaced. Choose another name.",
  unsupportedFile: "This version of LorexisVault cannot open that file. It may be a different kind of file.",
  damaged:
    "The file is damaged or was altered, so it was not used. Try a backup or a recovery package if you have one.",
  invalidInput: "Something you entered is missing, too long or not allowed.",
  io: "The file could not be read or written. Check that the drive is connected, has space, and that you may write there.",
  clipboard: "The system clipboard did not accept the request. Try again.",
  internal:
    "Something went wrong inside LorexisVault. Try again, or close the application and open it again.",
};

/** Wording for the fields that an invalidInput error can name, where the general text is too vague. */
const fields: Partial<Record<string, string>> = {
  destination: "A file cannot be saved with that name or in that place. Choose another.",
  revision: "This entry changed since it was opened. Open it again, then repeat your change.",
  length: "Choose a password length from 8 to 128.",
  classes: "Choose at least one kind of character.",
};

/** Wording for an error. `overrides` replaces a code where a screen can be more specific. */
export function errorMessage(error: AppError, overrides?: Partial<Record<ErrorCode, string>>): string {
  const named = error.code === "invalidInput" && error.field ? fields[error.field] : undefined;
  return named ?? overrides?.[error.code] ?? wording[error.code] ?? wording.internal;
}

/** Why the vault is locked. */
export function lockMessage(reason: LockReason, locksOnMinimize: boolean): string {
  if (reason === "idle") return "Locked after a period without activity.";
  if (reason === "sleep") return "Locked because the computer was asleep.";
  if (reason === "changed")
    return "Locked because another program changed this vault's passphrase or key, or replaced the file.";
  return locksOnMinimize ? "Locked by you, or because the window was minimized." : "You locked the vault.";
}

/** "1 record" or "12 records". */
export function recordCount({ records }: PackageInfo): string {
  return `${records} ${records === 1 ? "record" : "records"}`;
}
