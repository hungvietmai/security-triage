import { useQueryErrorResetBoundary } from "@tanstack/react-query";
import {
  Link,
  useRouter,
  type ErrorComponentProps,
} from "@tanstack/react-router";
import { HomeIcon, RotateCwIcon, TriangleAlertIcon } from "lucide-react";
import { useEffect } from "react";
import { StatusScreen } from "@/components/errors/status-screen";
import { Button } from "@/components/ui/button";
import { paths } from "@/config/paths";

/** Shown in place of a route whose component threw; the layout stays usable. */
export function RouteErrorFallback({ error }: ErrorComponentProps) {
  const router = useRouter();
  const queryErrorResetBoundary = useQueryErrorResetBoundary();

  useEffect(() => {
    queryErrorResetBoundary.reset();
  }, [queryErrorResetBoundary]);

  return (
    <StatusScreen
      role="alert"
      icon={TriangleAlertIcon}
      critical
      title="Không hiển thị được trang này"
      description="Trang gặp lỗi khi hiển thị. Thử lại, hoặc quay về trang tổng quan; thanh bên vẫn dùng được."
      details={error instanceof Error ? error.message : String(error)}
      actions={
        <>
          <Button onClick={() => void router.invalidate()}>
            <RotateCwIcon data-icon="inline-start" />
            Thử lại
          </Button>
          <Button variant="outline" asChild>
            <Link to={paths.dashboard.path}>
              <HomeIcon data-icon="inline-start" />
              Về trang tổng quan
            </Link>
          </Button>
        </>
      }
    />
  );
}
