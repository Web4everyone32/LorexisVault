import {
  ChevronDownIcon,
  GlobeLockIcon,
  LockIcon,
  NotebookTextIcon,
  PlusIcon,
  SearchIcon,
  XIcon,
} from "lucide-react";
import { useRef } from "react";
import { IconButton } from "@/components/common/IconButton";
import { Kbd } from "@/components/common/Kbd";
import { shortcut } from "@/components/common/platform";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuShortcut,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import { listCovered, useFocusTarget } from "@/features/vault/hooks";
import { useVault, useVaultStore } from "@/features/vault/store";
import type { View } from "@/lib/contract";
import { useSession } from "@/state/session";

const placeholders: Record<View, string> = {
  all: "Search all entries",
  logins: "Search logins",
  notes: "Search secure notes",
  favorites: "Search favorites",
  trash: "Search trash",
};

function Search() {
  const store = useVaultStore();
  const query = useVault((state) => state.query);
  const page = useSession((state) => state.page);
  const setPage = useSession((state) => state.setPage);
  const input = useRef<HTMLInputElement>(null);
  useFocusTarget("search", input);
  // From another page, a search covers the whole vault.
  const view = page === "vault" ? query.view : "all";
  const text = page === "vault" ? query.text : "";

  const search = (next: string) => {
    const { guard, browse, search } = store.getState();
    if (page === "vault") search(next);
    else
      guard(() => {
        browse({ text: next });
        setPage("vault");
      });
  };

  const toList = () => {
    const { guard, back, focusOn } = store.getState();
    if (page === "vault" && listCovered()) guard(back);
    else focusOn("list");
  };

  return (
    <search className="relative min-w-0 max-w-md flex-1">
      <SearchIcon aria-hidden className="absolute top-2 left-2.5 size-4 text-muted-foreground" />
      <Input
        ref={input}
        role="searchbox"
        aria-label={placeholders[view]}
        aria-keyshortcuts="Control+K Meta+K"
        placeholder={placeholders[view]}
        value={text}
        autoComplete="off"
        autoCapitalize="off"
        autoCorrect="off"
        spellCheck={false}
        onChange={(event) => search(event.target.value)}
        onKeyDown={(event) => {
          if (event.nativeEvent.isComposing) return;
          if (event.key === "ArrowDown" || event.key === "Enter") {
            event.preventDefault();
            toList();
          } else if (event.key === "Escape") {
            event.preventDefault();
            if (text) search("");
            else toList();
          }
        }}
        className="h-8 bg-surface pr-8 pl-8.5 text-sm sm:pr-16"
      />
      {text ? (
        <IconButton
          label="Clear search"
          size="icon-xs"
          className="absolute top-1 right-1.5"
          onClick={() => {
            search("");
            input.current?.focus();
          }}
        >
          <XIcon />
        </IconButton>
      ) : (
        <Kbd aria-hidden className="pointer-events-none absolute top-1.5 right-2 hidden sm:inline-flex">
          {shortcut("K")}
        </Kbd>
      )}
    </search>
  );
}

export function TopBar() {
  const store = useVaultStore();
  const { create, lock } = store.getState();
  return (
    <header className="flex h-13 shrink-0 items-center gap-2 border-b bg-sidebar px-3">
      <Search />
      <div className="ml-auto flex items-center gap-1.5">
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button size="sm" aria-label="New entry">
              <PlusIcon />
              <span className="hidden sm:inline">New entry</span>
              <ChevronDownIcon className="size-3.5" />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent
            align="end"
            className="min-w-48"
            onCloseAutoFocus={(event) => {
              const { editor, leaving, focusOn } = store.getState();
              if (!editor) return;
              // The editor or the question about it takes focus, not the menu button.
              event.preventDefault();
              if (!leaving) focusOn("editor");
            }}
          >
            <DropdownMenuItem onSelect={() => create("login")}>
              <GlobeLockIcon />
              Login
              <DropdownMenuShortcut className="tracking-normal">{shortcut("N")}</DropdownMenuShortcut>
            </DropdownMenuItem>
            <DropdownMenuItem onSelect={() => create("note")}>
              <NotebookTextIcon />
              Secure note
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
        <IconButton label="Lock vault" hint={shortcut("L")} onClick={lock}>
          <LockIcon />
        </IconButton>
      </div>
    </header>
  );
}
