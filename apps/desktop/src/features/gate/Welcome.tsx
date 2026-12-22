import { ArchiveRestore, ChevronRight, FolderOpen, type LucideIcon, Plus } from "lucide-react";
import { type Ref, useEffect, useRef } from "react";
import { FormError } from "@/components/form/ErrorMessage";
import { type Task, useErrors } from "@/components/form/use-form";
import { enter } from "@/features/gate/enter";
import { api, toAppError } from "@/lib/contract";
import { errorMessage } from "@/lib/messages";

function Path({
  icon: Icon,
  title,
  children,
  busy,
  onClick,
  ref,
}: {
  icon: LucideIcon;
  title: string;
  children: string;
  busy: boolean;
  onClick: () => void;
  ref?: Ref<HTMLButtonElement>;
}) {
  return (
    <li>
      <button
        ref={ref}
        type="button"
        aria-disabled={busy || undefined}
        onClick={() => !busy && onClick()}
        className="group flex w-full items-center gap-4 px-5 py-4 text-left [@media(max-height:600px)]:py-3 outline-none transition-colors hover:bg-accent focus-visible:bg-accent focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-inset aria-disabled:opacity-60"
      >
        <Icon aria-hidden className="size-5 shrink-0 text-primary" strokeWidth={1.75} />
        <span className="min-w-0 flex-1">
          <span className="block font-medium text-[0.9375rem]">{title}</span>
          <span className="mt-0.5 block text-muted-foreground leading-snug group-hover:text-accent-foreground group-focus-visible:text-accent-foreground">
            {children}
          </span>
        </span>
        <ChevronRight
          aria-hidden
          className="size-4 shrink-0 text-muted-foreground transition-transform group-hover:translate-x-0.5"
        />
      </button>
    </li>
  );
}

export function Welcome({
  task,
  cameFrom,
  onGo,
}: {
  task: Task;
  /** The step the user just left, to put focus back on its row. */
  cameFrom: "create" | "restore" | null;
  onGo: (screen: "create" | "restore") => void;
}) {
  const { errors, fail } = useErrors<never>();
  const returned = useRef<HTMLButtonElement>(null);
  const opener = useRef<HTMLButtonElement>(null);
  const busy = task.busy !== null;
  useEffect(() => returned.current?.focus(), []);

  const open = () =>
    task.run("dialog", async () => {
      fail({});
      try {
        await enter(api.vaultOpen);
      } catch (error) {
        fail(
          {
            form: errorMessage(toAppError(error), {
              unsupportedFile:
                "That file is not a vault this version can open. To use a recovery package, choose “Restore from a recovery package”.",
            }),
          },
          opener.current,
        );
      }
    });

  return (
    <>
      <h1 className="text-balance font-semibold text-3xl tracking-tight">Your vault is a file you keep</h1>
      <p className="mt-3 text-muted-foreground leading-relaxed">
        Passwords and notes go into one encrypted file. There is no account, and LorexisVault does not sync
        it.
      </p>
      <ul className="mt-7 divide-y [@media(max-height:600px)]:mt-5 overflow-hidden rounded-lg border bg-surface">
        <Path
          ref={cameFrom === "create" ? returned : undefined}
          icon={Plus}
          title="Create a vault"
          busy={busy}
          onClick={() => onGo("create")}
        >
          Start with an empty file, saved where you choose.
        </Path>
        <Path ref={opener} icon={FolderOpen} title="Open a vault or backup" busy={busy} onClick={open}>
          Choose a file you already have. A backup opens with the passphrase it was made with.
        </Path>
        <Path
          ref={cameFrom === "restore" ? returned : undefined}
          icon={ArchiveRestore}
          title="Restore from a recovery package"
          busy={busy}
          onClick={() => onGo("restore")}
        >
          Make a new vault from a package. You need its recovery passphrase and the vault passphrase.
        </Path>
      </ul>
      <FormError className="mt-4">{errors.form}</FormError>
    </>
  );
}
