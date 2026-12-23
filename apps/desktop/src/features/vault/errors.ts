import type { AppError, ErrorCode } from "@/lib/contract";

const text: Partial<Record<ErrorCode, string>> = {
  locked: "The vault is locked. Unlock it and try again.",
  notFound: "This entry no longer exists.",
  conflict: "Another program changed the vault, so it was reloaded. Your change was not made. Try again.",
  busy: "Another program is using the vault file. Try again in a moment.",
  dialogOpen: "A file window is already open. Finish with it or close it, then try again.",
  damaged: "Part of the vault file could not be read. Restore a backup if this keeps happening.",
  invalidInput: "LorexisVault did not accept this value.",
  io: "The vault file could not be read or written. Check that its drive is connected and not full.",
  clipboard: "The system clipboard refused the copy. Try again.",
};

/** What happened and what to do, without any vault data. */
export function errorText(error: AppError): string {
  return text[error.code] ?? "Something went wrong inside LorexisVault. Try again.";
}
