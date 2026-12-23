import {
  ArchiveRestoreIcon,
  DicesIcon,
  FolderIcon,
  GaugeIcon,
  GlobeLockIcon,
  type LucideIcon,
  NotebookTextIcon,
  PanelLeftCloseIcon,
  PanelLeftOpenIcon,
  SettingsIcon,
  StarIcon,
  TagIcon,
  Trash2Icon,
  VaultIcon,
} from "lucide-react";
import type * as React from "react";
import { IconButton } from "@/components/common/IconButton";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { useVault, useVaultStore, viewNames } from "@/features/vault/store";
import type { ListQuery, View } from "@/lib/contract";
import { cn } from "@/lib/utils";
import { type Page, useSession } from "@/state/session";

const views: [View, LucideIcon][] = [
  ["all", VaultIcon],
  ["logins", GlobeLockIcon],
  ["notes", NotebookTextIcon],
  ["favorites", StarIcon],
  ["trash", Trash2Icon],
];

function Item({
  icon: Icon,
  label,
  count,
  current,
  collapsed,
  onClick,
}: {
  icon: LucideIcon;
  label: string;
  count?: number;
  current: boolean;
  collapsed: boolean;
  onClick: () => void;
}) {
  const button = (
    <button
      type="button"
      aria-current={current ? "page" : undefined}
      onClick={onClick}
      className={cn(
        "relative flex h-8 w-full items-center gap-2.5 rounded-md px-2.5 text-left outline-none focus-visible:ring-2 focus-visible:ring-ring",
        current
          ? "bg-accent font-medium text-accent-foreground before:absolute before:inset-y-1.5 before:-left-2 before:w-0.5 before:rounded-full before:bg-primary"
          : "hover:bg-muted",
      )}
    >
      <Icon
        aria-hidden
        className={cn("size-4 shrink-0", !current && "text-muted-foreground")}
        strokeWidth={1.75}
      />
      <span className={collapsed ? "sr-only" : "min-w-0 flex-1 truncate"}>{label}</span>
      {count !== undefined && (
        <span
          className={collapsed ? "sr-only" : cn("text-xs tabular-nums", !current && "text-muted-foreground")}
        >
          {count}
        </span>
      )}
    </button>
  );
  return (
    <li>
      {collapsed ? (
        <Tooltip>
          <TooltipTrigger asChild>{button}</TooltipTrigger>
          <TooltipContent side="right" sideOffset={8}>
            {label}
          </TooltipContent>
        </Tooltip>
      ) : (
        button
      )}
    </li>
  );
}

function Group({
  title,
  collapsed,
  children,
}: {
  title: string;
  collapsed: boolean;
  children: React.ReactNode;
}) {
  return (
    <div className="mt-5 first:mt-0">
      <h2 className={collapsed ? "sr-only" : "px-2.5 pb-1.5 text-muted-foreground text-xs"}>{title}</h2>
      <ul className="space-y-0.5">{children}</ul>
    </div>
  );
}

export function Sidebar({ collapsed, onToggle }: { collapsed: boolean; onToggle: () => void }) {
  const store = useVaultStore();
  const query = useVault((state) => state.query);
  const list = useVault((state) => state.list);
  const overview = useVault((state) => state.overview);
  const page = useSession((state) => state.page);
  const vault = useSession((state) => state.session?.vault);
  const info = useSession((state) => state.info);
  const setPage = useSession((state) => state.setPage);

  const go = (next: Page) => store.getState().guard(() => setPage(next));
  const browse = (next: Partial<ListQuery>) =>
    store.getState().guard(() => {
      store.getState().browse(next);
      setPage("vault");
    });
  const counts: Partial<Record<View, number>> = overview
    ? {
        all: overview.logins + overview.notes,
        logins: overview.logins,
        notes: overview.notes,
        favorites: overview.favorites,
        trash: overview.trashed,
      }
    : {};
  const onVault = page === "vault";
  const pageItem = (target: Page, label: string, icon: LucideIcon) => (
    <Item
      icon={icon}
      label={label}
      current={page === target}
      collapsed={collapsed}
      onClick={() => go(target)}
    />
  );

  return (
    <nav
      aria-label="Workspace"
      className={cn(
        "relative flex min-h-0 shrink-0 flex-col border-r bg-sidebar [scrollbar-color:var(--input)_transparent] [scrollbar-width:thin] [@media(max-height:420px)]:overflow-y-auto",
        collapsed ? "w-14" : "w-58",
      )}
    >
      <div
        className={cn("flex h-13 shrink-0 items-center gap-2", collapsed ? "justify-center" : "pr-2 pl-4.5")}
      >
        {!collapsed && (
          <p className="min-w-0 flex-1 truncate font-semibold" title={vault?.location}>
            {vault?.name}
          </p>
        )}
        <IconButton
          label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
          side="right"
          aria-expanded={!collapsed}
          onClick={onToggle}
        >
          {collapsed ? <PanelLeftOpenIcon /> : <PanelLeftCloseIcon />}
        </IconButton>
      </div>
      <div className="relative min-h-0 flex-1 overflow-y-auto [@media(max-height:420px)]:flex-none [@media(max-height:420px)]:overflow-visible [scrollbar-color:var(--input)_transparent] [scrollbar-width:thin] px-2 py-2">
        <Group title="Vault" collapsed={collapsed}>
          {pageItem("overview", "Overview", GaugeIcon)}
          {views.map(([view, icon]) => (
            <Item
              key={view}
              icon={icon}
              label={viewNames[view]}
              count={counts[view]}
              current={onVault && query.view === view && query.category === null && query.tag === null}
              collapsed={collapsed}
              onClick={() => browse({ view })}
            />
          ))}
        </Group>
        {!collapsed && list && list.categories.length > 0 && (
          <Group title="Categories" collapsed={false}>
            {list.categories.map(({ name, count }) => (
              <Item
                key={name}
                icon={FolderIcon}
                label={name}
                count={count}
                current={onVault && query.category === name}
                collapsed={false}
                onClick={() => browse({ category: name })}
              />
            ))}
          </Group>
        )}
        {!collapsed && list && list.tags.length > 0 && (
          <Group title="Tags" collapsed={false}>
            {list.tags.map(({ name, count }) => (
              <Item
                key={name}
                icon={TagIcon}
                label={name}
                count={count}
                current={onVault && query.tag === name}
                collapsed={false}
                onClick={() => browse({ tag: name })}
              />
            ))}
          </Group>
        )}
      </div>
      <div className="shrink-0 border-t px-2 py-2">
        <ul className="space-y-0.5">
          {pageItem("generator", "Generator", DicesIcon)}
          {pageItem("recovery", "Backup and recovery", ArchiveRestoreIcon)}
          {pageItem("settings", "Settings", SettingsIcon)}
        </ul>
        {!collapsed && info?.experimental && (
          <p className="px-2.5 pt-2 pb-0.5 text-muted-foreground text-xs">
            Experimental build {info.version}
          </p>
        )}
      </div>
    </nav>
  );
}
