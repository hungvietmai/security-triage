import { Link } from "@tanstack/react-router";
import {
  FileArchiveIcon,
  FolderKanbanIcon,
  RotateCcwIcon,
  ScanSearchIcon,
  Trash2Icon,
  XCircleIcon,
  type LucideIcon,
} from "lucide-react";
import { useState } from "react";
import { PaginationBar } from "@/components/common/pagination-bar";
import { QueryError } from "@/components/common/query-error";
import { TableFrame } from "@/components/common/table-frame";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Empty,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@/components/ui/empty";
import { Skeleton } from "@/components/ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { paths } from "@/config/paths";
import { useTrash } from "@/features/data-management/api/get-trash";
import { BulkActionsBar } from "@/features/data-management/components/bulk-actions-bar";
import { PurgeButton } from "@/features/data-management/components/purge-button";
import { useImpactDialog } from "@/features/data-management/hooks/use-impact-dialog";
import {
  ACTION_LABELS,
  KIND_LABELS,
  TRASH_PAGE_SIZE,
  type DataAction,
  type DataItem,
  type DataKind,
  type TrashItem,
} from "@/features/data-management/types";
import { cn } from "@/lib/utils";
import { formatDateTime, formatRelative } from "@/utils/format";

const INSIDE_TRASH =
  "Nằm trong một dự án hoặc bản mã nguồn cũng ở Thùng rác: khôi phục mục chứa nó trước.";

const KIND_ICONS: Record<DataKind, LucideIcon> = {
  project: FolderKanbanIcon,
  snapshot: FileArchiveIcon,
  scan: ScanSearchIcon,
};

function itemOf(item: TrashItem): DataItem {
  return { kind: item.kind, id: item.id, label: item.label };
}

function ItemLink({ item }: { item: TrashItem }) {
  const className =
    "font-medium break-all underline-offset-4 hover:text-primary hover:underline";
  if (item.kind === "scan")
    return (
      <Link
        to={paths.scan.path}
        params={{ scanId: item.id }}
        className={className}
      >
        {item.label}
      </Link>
    );
  return (
    <Link
      to={paths.project.path}
      params={{ projectId: item.project_id }}
      search={{ tab: item.kind === "snapshot" ? "sources" : "overview" }}
      className={className}
    >
      {item.label}
    </Link>
  );
}

function holds(item: TrashItem): string {
  if (item.kind === "project")
    return `${item.snapshots} bản mã nguồn, ${item.scans} lượt quét`;
  if (item.kind === "snapshot") return `${item.scans} lượt quét`;
  return "—";
}

/** Projects, snapshots and scans in the trash: restore them or delete them permanently. */
export function TrashList({
  page,
  onPageChange,
}: {
  page: number;
  onPageChange: (page: number) => void;
}) {
  const trash = useTrash({ page });
  const [selected, setSelected] = useState<Map<string, DataItem>>(new Map());
  // The dialogs stay mounted when the last item leaves the trash, to show the results.
  const impact = useImpactDialog((_, result) =>
    setSelected((previous) => {
      const next = new Map(previous);
      for (const item of result.results)
        if (item.outcome === "done") next.delete(item.id);
      return next;
    }),
  );
  const bulk = (
    <BulkActionsBar
      items={[...selected.values()]}
      actions={["restore", "purge"]}
      onClear={() => setSelected(new Map())}
    />
  );
  return (
    <div className="space-y-3">
      {bulk}
      <TrashContent
        trash={trash}
        page={page}
        onPageChange={onPageChange}
        selected={selected}
        setSelected={setSelected}
        onChoose={impact.open}
      />
      {impact.dialog}
    </div>
  );
}

function TrashContent({
  trash,
  page,
  onPageChange,
  selected,
  setSelected,
  onChoose,
}: {
  trash: ReturnType<typeof useTrash>;
  page: number;
  onPageChange: (page: number) => void;
  selected: Map<string, DataItem>;
  setSelected: (
    update: (previous: Map<string, DataItem>) => Map<string, DataItem>,
  ) => void;
  onChoose: (action: DataAction, items: DataItem[]) => void;
}) {
  if (trash.isError)
    return (
      <QueryError
        error={trash.error}
        onRetry={() => void trash.refetch()}
        retrying={trash.isFetching}
      />
    );
  if (trash.isPending)
    return (
      <TableFrame className="contain-inline-size">
        <div className="space-y-3 p-4">
          {Array.from({ length: 4 }, (_, index) => (
            <Skeleton key={index} className="h-10 w-full" />
          ))}
        </div>
      </TableFrame>
    );

  const items = trash.data.items;
  if (trash.data.total === 0)
    return (
      <Empty className="flex-none border border-dashed bg-card/50 py-14">
        <EmptyHeader>
          <EmptyMedia variant="icon" className="size-10 rounded-xl">
            <Trash2Icon />
          </EmptyMedia>
          <EmptyTitle>Thùng rác trống</EmptyTitle>
          <EmptyDescription>
            Dự án, bản mã nguồn và lượt quét được chuyển vào Thùng rác sẽ hiện ở
            đây cho đến khi được khôi phục hoặc xóa vĩnh viễn.
          </EmptyDescription>
        </EmptyHeader>
      </Empty>
    );

  const toggle = (item: TrashItem, checked: boolean) =>
    setSelected((previous) => {
      const next = new Map(previous);
      if (checked) next.set(item.id, itemOf(item));
      else next.delete(item.id);
      return next;
    });
  const allOnPage = items.length > 0 && items.every((i) => selected.has(i.id));
  const openDialog = (action: DataAction, item: TrashItem) =>
    onChoose(action, [itemOf(item)]);

  return (
    <TableFrame
      className="contain-inline-size"
      footer={
        <PaginationBar
          page={page}
          pageSize={TRASH_PAGE_SIZE}
          total={trash.data.total}
          disabled={trash.isFetching}
          onPageChange={onPageChange}
        />
      }
    >
      <div
        aria-busy={trash.isFetching}
        className={cn(
          "transition-opacity",
          trash.isPlaceholderData && "opacity-60",
        )}
      >
        <Table aria-label="Mục trong Thùng rác">
          <TableHeader>
            <TableRow className="hover:bg-transparent">
              <TableHead className="w-10 pl-4">
                <Checkbox
                  aria-label="Chọn mọi mục trên trang"
                  checked={allOnPage}
                  onCheckedChange={(checked) =>
                    items.forEach((item) => toggle(item, checked === true))
                  }
                />
              </TableHead>
              <TableHead>Loại</TableHead>
              <TableHead>Tên</TableHead>
              <TableHead className="hidden md:table-cell">Dự án</TableHead>
              <TableHead className="hidden md:table-cell">Chứa</TableHead>
              <TableHead className="hidden sm:table-cell">
                Vào Thùng rác
              </TableHead>
              <TableHead className="pr-4">
                <span className="sr-only">Thao tác</span>
              </TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {items.map((item) => {
              const KindIcon = KIND_ICONS[item.kind];
              const checked = selected.has(item.id);
              return (
                <TableRow
                  key={`${item.kind}:${item.id}`}
                  data-state={checked ? "selected" : undefined}
                >
                  <TableCell className="pl-4">
                    <Checkbox
                      aria-label={`Chọn ${KIND_LABELS[item.kind].toLowerCase()} ${item.label}`}
                      checked={checked}
                      onCheckedChange={(next) => toggle(item, next === true)}
                    />
                  </TableCell>
                  <TableCell className="whitespace-nowrap">
                    <span className="inline-flex items-center gap-2 text-muted-foreground">
                      <KindIcon aria-hidden className="size-4" />
                      <span className="sr-only text-foreground sm:not-sr-only">
                        {KIND_LABELS[item.kind]}
                      </span>
                    </span>
                  </TableCell>
                  <TableCell className="max-w-72 min-w-36 whitespace-normal sm:min-w-48">
                    <ItemLink item={item} />
                    {item.inside_trash && (
                      <p className="mt-0.5 text-xs leading-relaxed text-muted-foreground">
                        {INSIDE_TRASH}
                      </p>
                    )}
                  </TableCell>
                  <TableCell className="hidden max-w-44 truncate md:table-cell">
                    {item.project_name}
                  </TableCell>
                  <TableCell className="hidden text-sm text-muted-foreground tabular-nums md:table-cell">
                    {holds(item)}
                  </TableCell>
                  <TableCell className="hidden whitespace-nowrap sm:table-cell">
                    <time
                      dateTime={item.trashed_at}
                      className="text-sm tabular-nums"
                    >
                      {formatDateTime(item.trashed_at)}
                    </time>
                    <div className="text-xs text-muted-foreground">
                      {formatRelative(item.trashed_at)}
                    </div>
                  </TableCell>
                  <TableCell className="pr-4">
                    <div className="flex flex-col items-end gap-2 sm:flex-row sm:justify-end">
                      <Button
                        size="sm"
                        variant="outline"
                        aria-label={`${ACTION_LABELS.restore}: ${item.label}`}
                        disabled={item.inside_trash}
                        title={item.inside_trash ? INSIDE_TRASH : undefined}
                        onClick={() => openDialog("restore", item)}
                      >
                        <RotateCcwIcon data-icon="inline-start" />
                        {ACTION_LABELS.restore}
                      </Button>
                      <PurgeButton
                        size="sm"
                        aria-label={`${ACTION_LABELS.purge}: ${item.label}`}
                        onClick={() => openDialog("purge", item)}
                      >
                        <XCircleIcon data-icon="inline-start" />
                        {ACTION_LABELS.purge}
                      </PurgeButton>
                    </div>
                  </TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
      </div>
    </TableFrame>
  );
}
