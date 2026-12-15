import { Link, useRouterState } from "@tanstack/react-router";
import {
  ActivityIcon,
  FolderKanbanIcon,
  LayoutDashboardIcon,
  ScanSearchIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  Trash2Icon,
  type LucideIcon,
} from "lucide-react";
import type { ReactNode } from "react";
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuBadge,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarRail,
  useSidebar,
} from "@/components/ui/sidebar";
import { paths } from "@/config/paths";

type NavPath =
  | typeof paths.dashboard
  | typeof paths.projects
  | typeof paths.scans
  | typeof paths.findings
  | typeof paths.trash
  | typeof paths.system;

interface NavItem {
  route: NavPath;
  icon: LucideIcon;
  /** The backend has no API for this area yet. */
  pending?: boolean;
}

const NAV_GROUPS: { label: string; items: NavItem[] }[] = [
  {
    label: "Không gian làm việc",
    items: [
      { route: paths.dashboard, icon: LayoutDashboardIcon },
      { route: paths.projects, icon: FolderKanbanIcon },
    ],
  },
  {
    label: "Phân tích",
    items: [
      { route: paths.scans, icon: ScanSearchIcon },
      { route: paths.findings, icon: ShieldAlertIcon },
    ],
  },
  {
    label: "Vận hành",
    items: [
      { route: paths.trash, icon: Trash2Icon },
      { route: paths.system, icon: ActivityIcon },
    ],
  },
];

function isActive(pathname: string, to: string) {
  return to === "/"
    ? pathname === "/"
    : pathname === to || pathname.startsWith(`${to}/`);
}

export function AppSidebar({ footer }: { footer?: ReactNode }) {
  const pathname = useRouterState({ select: (s) => s.location.pathname });
  // On phones the sidebar is a sheet: close it once a destination is chosen.
  const { isMobile, setOpenMobile } = useSidebar();
  const closeOnMobile = () => {
    if (isMobile) setOpenMobile(false);
  };

  return (
    <Sidebar collapsible="icon">
      <nav
        aria-label="Điều hướng chính"
        className="flex h-full min-h-0 flex-col"
      >
        <SidebarHeader>
          <SidebarMenu>
            <SidebarMenuItem>
              <SidebarMenuButton size="lg" asChild>
                <Link to={paths.dashboard.path} onClick={closeOnMobile}>
                  <div className="flex aspect-square size-8 items-center justify-center rounded-lg bg-sidebar-primary text-sidebar-primary-foreground shadow-sm">
                    <ShieldCheckIcon className="size-4" />
                  </div>
                  <div className="grid flex-1 text-left text-sm leading-tight">
                    <span className="truncate font-semibold text-sidebar-accent-foreground">
                      Security Triage
                    </span>
                    <span className="truncate text-xs text-sidebar-foreground/70">
                      Sàng lọc cảnh báo SAST
                    </span>
                  </div>
                </Link>
              </SidebarMenuButton>
            </SidebarMenuItem>
          </SidebarMenu>
        </SidebarHeader>
        <SidebarContent>
          {NAV_GROUPS.map((group) => (
            <SidebarGroup key={group.label}>
              <SidebarGroupLabel>{group.label}</SidebarGroupLabel>
              <SidebarGroupContent>
                <SidebarMenu>
                  {group.items.map(({ route, icon: Icon, pending }) => (
                    <SidebarMenuItem key={route.path}>
                      <SidebarMenuButton
                        asChild
                        isActive={isActive(pathname, route.path)}
                        tooltip={route.label}
                      >
                        <Link to={route.path} onClick={closeOnMobile}>
                          <Icon />
                          <span>{route.label}</span>
                        </Link>
                      </SidebarMenuButton>
                      {pending && (
                        <SidebarMenuBadge className="text-[10px] font-normal text-muted-foreground">
                          Sắp có
                        </SidebarMenuBadge>
                      )}
                    </SidebarMenuItem>
                  ))}
                </SidebarMenu>
              </SidebarGroupContent>
            </SidebarGroup>
          ))}
        </SidebarContent>
        {footer && (
          <SidebarFooter>
            <SidebarMenu>
              <SidebarMenuItem>{footer}</SidebarMenuItem>
            </SidebarMenu>
          </SidebarFooter>
        )}
      </nav>
      <SidebarRail />
    </Sidebar>
  );
}
