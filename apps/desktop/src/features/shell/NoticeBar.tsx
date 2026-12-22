import { CheckIcon, TriangleAlertIcon, XIcon } from "lucide-react";
import { useEffect, useState } from "react";
import { IconButton } from "@/components/common/IconButton";
import { Button } from "@/components/ui/button";
import { type Notice, useVault, useVaultStore } from "@/features/vault/store";
import { events } from "@/lib/contract";

const INFO_MS = 8000;
/** How long after the limit to wait for word from Rust before asking. */
const OVERDUE_MS = 10_000;
const secondsUntil = (time: number) => Math.max(0, Math.ceil((time - Date.now()) / 1000));
const clears = (seconds: number) =>
  seconds > 0 ? ` Clears in ${seconds} ${seconds === 1 ? "second" : "seconds"}` : "";
const CLEARING = "Clearing the clipboard…";

function Visible({ notice }: { notice: Notice }) {
  const { notify, clearClipboard } = useVaultStore().getState();
  const { clearsAt, undo, tone, text } = notice;
  const [left, setLeft] = useState(() => (clearsAt ? secondsUntil(clearsAt) : 0));

  useEffect(() => {
    if (clearsAt) {
      const timer = setInterval(() => {
        const seconds = secondsUntil(clearsAt);
        setLeft(seconds);
        // A notice of its own, so that the live region says it too.
        if (seconds === 0 && text !== CLEARING) notify({ text: CLEARING, tone, clearsAt });
        // Changing the vault's keys also clears the clipboard, without an event.
        if (Date.now() - clearsAt < OVERDUE_MS) return;
        clearInterval(timer);
        void clearClipboard();
      }, 1000);
      return () => clearInterval(timer);
    }
    // Errors stay until they are dismissed or replaced.
    if (tone === "error") return;
    const timer = setTimeout(() => notify(null), INFO_MS);
    return () => clearTimeout(timer);
  }, [clearsAt, tone, text, notify, clearClipboard]);

  const Icon = tone === "error" ? TriangleAlertIcon : CheckIcon;
  return (
    <div className="pointer-events-auto flex max-w-lg animate-in items-center gap-2 rounded-lg border bg-popover py-1.5 pr-1.5 pl-3 text-popover-foreground shadow-lg">
      <Icon
        aria-hidden
        className={tone === "error" ? "size-4 shrink-0 text-warning" : "size-4 shrink-0 text-emerald"}
      />
      {/* The live region already says this. */}
      <p aria-hidden className="py-1 tabular-nums">
        {text}
        {clearsAt && clears(left)}
      </p>
      {clearsAt && left > 0 && (
        <Button size="sm" variant="ghost" onClick={clearClipboard}>
          Clear now
        </Button>
      )}
      {undo && (
        <Button size="sm" variant="ghost" onClick={undo}>
          Undo
        </Button>
      )}
      <IconButton label="Dismiss notification" onClick={() => notify(null)}>
        <XIcon />
      </IconButton>
    </div>
  );
}

/** Stays until the value is gone, so it cannot be dismissed. */
function ClipboardFailure() {
  const { clearClipboard } = useVaultStore().getState();
  return (
    <div className="pointer-events-auto flex max-w-lg animate-in items-center gap-2 rounded-lg border border-warning bg-popover py-1.5 pr-1.5 pl-3 text-popover-foreground shadow-lg">
      <TriangleAlertIcon aria-hidden className="size-4 shrink-0 text-warning" />
      <p role="alert" className="py-1">
        The clipboard could not be cleared. Another program may be using it, and the copied value may still be
        there. LorexisVault keeps trying.
      </p>
      <Button size="sm" variant="ghost" onClick={clearClipboard}>
        Try now
      </Button>
    </div>
  );
}

/** The one place that reports what an action did, on screen and to a screen reader. */
export function NoticeBar() {
  const store = useVaultStore();
  const notice = useVault((state) => state.notice);
  const clipboardFailed = useVault((state) => state.clipboardFailed);

  useEffect(() => {
    const listening = events.onClipboard((result) => store.getState().clipboardCleared(result));
    return () => {
      listening.then((stop) => stop()).catch(() => undefined);
    };
  }, [store]);

  return (
    <>
      <p role="status" aria-label="Notifications" className="sr-only">
        {notice && (
          // A new node each time, so that a repeated message is read again.
          <span key={notice.id}>
            {notice.text}
            {notice.clearsAt && clears(secondsUntil(notice.clearsAt))}
          </span>
        )}
      </p>
      <div className="pointer-events-none fixed inset-x-4 bottom-4 z-40 flex flex-col items-center gap-2 lg:items-end">
        {clipboardFailed && <ClipboardFailure />}
        {notice && <Visible key={notice.id} notice={notice} />}
      </div>
    </>
  );
}
