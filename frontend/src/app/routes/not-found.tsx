import { Link, useRouterState } from "@tanstack/react-router";
import { ArrowLeftIcon, CompassIcon, HomeIcon } from "lucide-react";
import { StatusScreen } from "@/components/errors/status-screen";
import { Button } from "@/components/ui/button";
import { paths } from "@/config/paths";

export function NotFoundRoute() {
  const pathname = useRouterState({ select: (s) => s.location.pathname });
  return (
    <StatusScreen
      icon={CompassIcon}
      code="404"
      title="Không tìm thấy trang"
      description="Đường dẫn này không tồn tại trong ứng dụng."
      details={pathname}
      actions={
        <>
          <Button asChild>
            <Link to={paths.dashboard.path}>
              <HomeIcon data-icon="inline-start" />
              Về trang tổng quan
            </Link>
          </Button>
          <Button variant="ghost" onClick={() => window.history.back()}>
            <ArrowLeftIcon data-icon="inline-start" />
            Quay lại trang trước
          </Button>
        </>
      }
    />
  );
}
