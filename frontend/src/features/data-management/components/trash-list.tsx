import { Link } from "@tanstack/react-router";
import { Trash2Icon } from "lucide-react";
import { useState } from "react";
import { PaginationBar } from "@/components/common/pagination-bar";
import { QueryError } from "@/components/common/query-error";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardFooter } from "@/components/ui/card";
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
import { useImpactDialog } from "@/features/data-management/hooks/use-impact-dialog";
import {
  ACTION_LABELS,
  KIND_LABELS,
  TRASH_PAGE_SIZE,
  type DataAction,
  type DataItem,
  type TrashItem,
} from "@/features/data-management/types";
import { formatDateTime } from "@/utils/format";

const INSIDE_TRASH =
  "Nằm trong một dự án hoặc bản mã nguồn cũng ở Thùng rác: khôi phục mục chứa nó trước.";

function itemOf(item: TrashItem): DataItem {
  return { kind: item.kind, id: item.id, label: item.label };
}

function ItemLink({ item }: { item: TrashItem }) {
  if (item.kind === "scan")
    return (
      <Link
        to={paths.scan.path}
        params={{ scanId: item.id }}
        className="font-medium break-all hover:underline"
      >
        {item.label}
      </Link>
    );
  return (
    <Link
      to={paths.project.path}
      params={{ projectId: item.project_id }}
      search={{ tab: item.kind === "snapshot" ? "sources" : "overview" }}
      className="font-medium break-all hover:underline"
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
  if (trash.isPending) return <Skeleton className="h-40 w-full" />;

  const items = trash.data.items;
  if (trash.data.total === 0)
    return (
      <Empty className="flex-none border border-dashed py-12">
        <EmptyHeader>
          <EmptyMedia variant="icon">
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
    <Card className="py-0">
      <CardContent className="px-0" aria-busy={trash.isFetching}>
        <Table aria-label="Mục trong Thùng rác">
          <TableHeader>
            <TableRow>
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
              <TableHead>Vào Thùng rác</TableHead>
              <TableHead className="pr-4">
                <span className="sr-only">Thao tác</span>
              </TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {items.map((item) => (
              <TableRow key={`${item.kind}:${item.id}`}>
                <TableCell className="pl-4">
                  <Checkbox
                    aria-label={`Chọn ${KIND_LABELS[item.kind].toLowerCase()} ${item.label}`}
                    checked={selected.has(item.id)}
                    onCheckedChange={(checked) =>
                      toggle(item, checked === true)
                    }
                  />
                </TableCell>
                <TableCell>{KIND_LABELS[item.kind]}</TableCell>
                <TableCell className="max-w-64">
                  <ItemLink item={item} />
                  {item.inside_trash && (
                    <p className="text-xs text-muted-foreground">
                      {INSIDE_TRASH}
                    </p>
                  )}
                </TableCell>
                <TableCell className="hidden max-w-40 truncate md:table-cell">
                  {item.project_name}
                </TableCell>
                <TableCell className="hidden text-sm md:table-cell">
                  {holds(item)}
                </TableCell>
                <TableCell className="whitespace-nowrap">
                  {formatDateTime(item.trashed_at)}
                </TableCell>
                <TableCell className="pr-4">
                  <div className="flex flex-wrap justify-end gap-2">
                    <Button
                      size="sm"
                      variant="secondary"
                      aria-label={`${ACTION_LABELS.restore}: ${item.label}`}
                      disabled={item.inside_trash}
                      title={item.inside_trash ? INSIDE_TRASH : undefined}
                      onClick={() => openDialog("restore", item)}
                    >
                      {ACTION_LABELS.restore}
                    </Button>
                    <Button
                      size="sm"
                      variant="destructive"
                      aria-label={`${ACTION_LABELS.purge}: ${item.label}`}
                      onClick={() => openDialog("purge", item)}
                    >
                      {ACTION_LABELS.purge}
                    </Button>
                  </div>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </CardContent>
      <CardFooter className="border-t py-3">
        <PaginationBar
          page={page}
          pageSize={TRASH_PAGE_SIZE}
          total={trash.data.total}
          disabled={trash.isFetching}
          onPageChange={onPageChange}
        />
      </CardFooter>
    </Card>
  );
}
