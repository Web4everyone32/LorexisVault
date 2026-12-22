import { CheckIcon, TriangleAlertIcon, XIcon } from "lucide-react";
import { useEffect, useState } from "react";
import { IconButton } from "@/components/common/IconButton";
import { Button } from "@/components/ui/button";
import { errorText } from "@/features/vault/errors";
import { type Notice, useVault, useVaultStore } from "@/features/vault/store";
import { api, events } from "@/lib/contract";

const INFO_MS = 8000;
const secondsUntil = (time: number) => Math.max(0, Math.ceil((time - Date.now()) / 1000));
const clears = (seconds: number) => `Clears in ${seconds} ${seconds === 1 ? "second" : "seconds"}`;

function Visible({ notice }: { notice: Notice }) {
  const { notify, fail } = useVaultStore().getState();
  const { clearsAt, undo, tone } = notice;
  const [left, setLeft] = useState(() => (clearsAt ? secondsUntil(clearsAt) : 0));

  useEffect(() => {
    if (clearsAt) {
      const timer = setInterval(() => {
        const seconds = secondsUntil(clearsAt);
        setLeft(seconds);
        if (seconds === 0) notify(null);
      }, 1000);
      return () => clearInterval(timer);
    }
    // Errors stay until they are dismissed or replaced.
    if (tone === "error") return;
    const timer = setTimeout(() => notify(null), INFO_MS);
    return () => clearTimeout(timer);
  }, [clearsAt, tone, notify]);

  const Icon = tone === "error" ? TriangleAlertIcon : CheckIcon;
  return (
    <div className="pointer-events-auto flex max-w-lg animate-in items-center gap-2 rounded-lg border bg-popover py-1.5 pr-1.5 pl-3 text-popover-foreground shadow-lg">
      <Icon
        aria-hidden
        className={tone === "error" ? "size-4 shrink-0 text-warning" : "size-4 shrink-0 text-emerald"}
      />
      {/* The live region already says this. */}
      <p aria-hidden className="py-1 tabular-nums">
        {notice.text}
        {clearsAt && ` ${clears(left)}`}
      </p>
      {clearsAt && (
        <Button
          size="sm"
          variant="ghost"
          onClick={async () => {
            try {
              await api.clearClipboard();
              notify({ text: "Clipboard cleared.", tone: "info" });
            } catch (error) {
              notify({ text: errorText(fail(error)), tone: "error" });
            }
          }}
        >
          Clear now
        </Button>
      )}
      {undo && (
        <Button size="sm" variant="ghost" onClick={undo}>
          Undo
        </Button>
      )}
      <IconButton label="Dismiss" onClick={() => notify(null)}>
        <XIcon />
      </IconButton>
    </div>
  );
}

/** The one place that reports what an action did, on screen and to a screen reader. */
export function NoticeBar() {
  const store = useVaultStore();
  const notice = useVault((state) => state.notice);

  useEffect(() => {
    const listening = events.onClipboardCleared(() => {
      if (store.getState().notice?.clearsAt)
        store.getState().notify({ text: "Clipboard cleared.", tone: "info" });
    });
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
            {notice.clearsAt && ` ${clears(secondsUntil(notice.clearsAt))}`}
          </span>
        )}
      </p>
      <div className="pointer-events-none fixed inset-x-4 bottom-4 z-40 flex justify-center lg:justify-end">
        {notice && <Visible key={notice.id} notice={notice} />}
      </div>
    </>
  );
}
