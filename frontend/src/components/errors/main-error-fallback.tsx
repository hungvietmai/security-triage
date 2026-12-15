import { HomeIcon, RotateCwIcon, TriangleAlertIcon } from "lucide-react";
import { StatusScreen } from "@/components/errors/status-screen";
import { Button } from "@/components/ui/button";

/**
 * Last-resort screen when rendering fails outside any route. It sits above the router and the
 * theme provider, so the way back is a plain link that reloads the app, never a router link.
 */
export function MainErrorFallback() {
  return (
    <div className="flex min-h-svh bg-background text-foreground">
      <StatusScreen
        role="alert"
        icon={TriangleAlertIcon}
        critical
        title="Ứng dụng gặp lỗi"
        description="Đã xảy ra lỗi không mong muốn. Tải lại trang để thử lại."
        actions={
          <>
            <Button onClick={() => window.location.reload()}>
              <RotateCwIcon data-icon="inline-start" />
              Tải lại trang
            </Button>
            <Button variant="outline" asChild>
              <a href="/">
                <HomeIcon data-icon="inline-start" />
                Về trang tổng quan
              </a>
            </Button>
          </>
        }
      />
    </div>
  );
}
