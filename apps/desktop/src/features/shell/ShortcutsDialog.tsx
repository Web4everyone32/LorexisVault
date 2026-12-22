import { Kbd } from "@/components/common/Kbd";
import { shortcut } from "@/components/common/platform";
import { useReturnFocus } from "@/components/common/return-focus";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";

const groups: [string, [string, string[]][]][] = [
  [
    "Anywhere",
    [
      ["Search", [shortcut("K"), shortcut("F")]],
      ["New login", [shortcut("N")]],
      ["Lock now, without saving changes", [shortcut("L")]],
      ["Show shortcuts", ["?"]],
    ],
  ],
  [
    "Entries",
    [
      ["Move through the list", ["↑", "↓", "Home", "End"]],
      ["Open the selected entry", ["Enter"]],
      ["Copy password", [shortcut("C", true)]],
      ["Edit", [shortcut("E")]],
    ],
  ],
  [
    "Editor",
    [
      ["Save", [shortcut("S")]],
      ["Cancel or close", ["Esc"]],
    ],
  ],
];

export function ShortcutsDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const focus = useReturnFocus();
  return (
    <Dialog open={open} onOpenChange={(next) => !next && onClose()}>
      <DialogContent
        className="max-h-[calc(100%-2rem)] overflow-y-auto [scrollbar-color:var(--input)_transparent] [scrollbar-width:thin] bg-popover sm:max-w-md"
        {...focus}
      >
        <DialogHeader>
          <DialogTitle>Keyboard shortcuts</DialogTitle>
          <DialogDescription className="sr-only">Every shortcut of the unlocked vault.</DialogDescription>
        </DialogHeader>
        {groups.map(([title, items]) => (
          <section key={title}>
            <h3 className="mb-1 text-muted-foreground text-xs">{title}</h3>
            <dl>
              {items.map(([what, keys]) => (
                <div
                  key={what}
                  className="flex items-center justify-between gap-4 border-b py-1.5 last:border-b-0"
                >
                  <dt>{what}</dt>
                  <dd className="flex shrink-0 gap-1">
                    {keys.map((key) => (
                      <Kbd key={key}>{key}</Kbd>
                    ))}
                  </dd>
                </div>
              ))}
            </dl>
          </section>
        ))}
      </DialogContent>
    </Dialog>
  );
}
