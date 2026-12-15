import { ChevronLeftIcon, ChevronRightIcon } from "lucide-react";
import { Button } from "@/components/ui/button";

/**
 * Offset pagination footer: "1–12 / 40" plus previous/next. `page` is 1-based. It fills the width
 * of its container (a `TableFrame` footer): the range at the start, the pager at the end.
 */
export function PaginationBar({
  page,
  pageSize,
  total,
  disabled = false,
  onPageChange,
}: {
  page: number;
  pageSize: number;
  total: number;
  disabled?: boolean;
  onPageChange: (page: number) => void;
}) {
  const pageCount = Math.max(1, Math.ceil(total / pageSize));
  const first = total === 0 ? 0 : (page - 1) * pageSize + 1;
  const last = Math.min(page * pageSize, total);

  return (
    <nav
      className="flex w-full flex-wrap items-center justify-between gap-x-4 gap-y-2 text-sm text-muted-foreground"
      aria-label="Phân trang"
    >
      <span className="font-medium text-foreground tabular-nums">
        {first.toLocaleString("vi-VN")}–{last.toLocaleString("vi-VN")} /{" "}
        {total.toLocaleString("vi-VN")}
      </span>
      <div className="flex items-center gap-1.5">
        <span className="mr-1.5 text-xs tabular-nums">
          Trang {Math.min(page, pageCount).toLocaleString("vi-VN")} /{" "}
          {pageCount.toLocaleString("vi-VN")}
        </span>
        <Button
          variant="outline"
          size="icon-sm"
          aria-label="Trang trước"
          disabled={disabled || page <= 1}
          onClick={() => onPageChange(page - 1)}
        >
          <ChevronLeftIcon />
        </Button>
        <Button
          variant="outline"
          size="icon-sm"
          aria-label="Trang sau"
          disabled={disabled || page >= pageCount}
          onClick={() => onPageChange(page + 1)}
        >
          <ChevronRightIcon />
        </Button>
      </div>
    </nav>
  );
}
