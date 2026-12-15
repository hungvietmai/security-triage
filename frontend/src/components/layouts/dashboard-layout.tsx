import { BookOpenIcon } from "lucide-react";
import type { ReactNode } from "react";
import { AppBreadcrumbs } from "@/components/layouts/app-breadcrumbs";
import { AppSidebar } from "@/components/layouts/app-sidebar";
import { ThemeToggle } from "@/components/layouts/theme-toggle";
import { Button } from "@/components/ui/button";
import { Separator } from "@/components/ui/separator";
import {
  SidebarInset,
  SidebarProvider,
  SidebarTrigger,
} from "@/components/ui/sidebar";
import { env } from "@/config/env";

/**
 * App shell: sidebar, header and content column. Feature-specific parts
 * (e.g. the system status entry) are passed in by the app layer.
 */
export function DashboardLayout({
  sidebarFooter,
  children,
}: {
  sidebarFooter?: ReactNode;
  children: ReactNode;
}) {
  // Full sidebar from 1280 px; between 1024 and 1280 it starts as icons, so tables keep their width
  // (below 1024 it is a sheet). The user's toggle still wins for the session.
  const stored =
    typeof document === "undefined"
      ? undefined
      : /(?:^|; )sidebar_state=(true|false)/.exec(document.cookie)?.[1];
  const wide =
    stored !== undefined
      ? stored === "true"
      : typeof window === "undefined" ||
        (window.matchMedia?.("(min-width: 1280px)").matches ?? true);
  return (
    <SidebarProvider defaultOpen={wide}>
      <a
        href="#main-content"
        className="sr-only rounded-md bg-primary px-3 py-2 text-sm font-medium text-primary-foreground focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50"
      >
        Bỏ qua tới nội dung
      </a>
      <AppSidebar footer={sidebarFooter} />
      {/* SidebarInset renders the page's <main> landmark. */}
      <SidebarInset>
        <header className="sticky top-0 z-10 flex h-14 shrink-0 items-center gap-2 border-b bg-background/90 px-4 backdrop-blur supports-[backdrop-filter]:bg-background/75 md:px-6">
          <SidebarTrigger className="-ml-1 size-9 sm:size-7" />
          <Separator
            orientation="vertical"
            className="mr-2 data-vertical:h-4 data-vertical:self-center"
          />
          <div className="min-w-0 flex-1">
            <AppBreadcrumbs />
          </div>
          <Button variant="ghost" size="sm" asChild>
            <a
              className="h-9 sm:h-8"
              href={env.API_DOCS_URL}
              target="_blank"
              rel="noreferrer"
              aria-label="API docs"
            >
              <BookOpenIcon data-icon="inline-start" />
              <span className="hidden sm:inline">API docs</span>
            </a>
          </Button>
          <ThemeToggle />
        </header>
        <div
          id="main-content"
          tabIndex={-1}
          className="mx-auto flex w-full max-w-[1440px] flex-1 flex-col gap-6 p-4 outline-none md:p-6 lg:px-8 lg:py-7"
        >
          {children}
        </div>
      </SidebarInset>
    </SidebarProvider>
  );
}
