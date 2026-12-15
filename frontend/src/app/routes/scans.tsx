import { getRouteApi, Link } from "@tanstack/react-router";
import {
  ArrowDownUpIcon,
  ArrowRightIcon,
  InfoIcon,
  SearchIcon,
  XIcon,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { FilterBar } from "@/components/common/filter-bar";
import { PageHeader } from "@/components/common/page-header";
import { Button } from "@/components/ui/button";
import { Field, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { SCAN_SEARCH_MAX } from "@/app/routes/scans/list-search";
import { paths } from "@/config/paths";
import { ProfileFilter } from "@/features/scans/components/profile-filter";
import { ScansList } from "@/features/scans/components/scans-list";
import { SCAN_SORTS, SCAN_STATUSES } from "@/features/scans/types";
import { ALL_PROFILES, profileParam } from "@/features/scans/utils/profiles";
import { BulkActionsBar } from "@/features/data-management/components/bulk-actions-bar";
import { IncludeArchivedToggle } from "@/features/data-management/components/include-archived-toggle";
import {
  ProtectionBadge,
  StateBadge,
} from "@/features/data-management/components/lifecycle-badges";
import { useItemSelection } from "@/features/data-management/hooks/use-item-selection";

const route = getRouteApi("/scans");
const ALL = "all";
const SEARCH_DEBOUNCE_MS = 300;

export function ScansRoute() {
  const search = route.useSearch();
  const navigate = route.useNavigate();
  const selection = useItemSelection();
  const [text, setText] = useState(search.q ?? "");
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined);

  // The box follows the URL when its term changes from outside (Back, the sidebar link, a shared
  // link), so it never shows a term the list is not filtered by. A change that matches what the
  // box holds is its own debounced write and leaves the text as typed. (Keying the box on `q`, as
  // the path search of the alerts page does, would remount it after every pause in typing here
  // and drop focus mid-word: that box writes on submit, this one while typing.)
  const [seenQ, setSeenQ] = useState(search.q);
  const [outsideChanges, setOutsideChanges] = useState(0);
  if (search.q !== seenQ) {
    setSeenQ(search.q);
    if (search.q !== (text.trim() || undefined)) {
      setText(search.q ?? "");
      setOutsideChanges((count) => count + 1);
    }
  }
  // A term typed just before such a change (Back within the pause) must not be written over it.
  useEffect(() => clearTimeout(timer.current), [outsideChanges]);

  const sort = search.sort ?? "-created_at";
  const updateSearch = (next: Partial<typeof search>) =>
    void navigate({ search: (previous) => ({ ...previous, ...next }) });

  useEffect(() => () => clearTimeout(timer.current), []);

  // The URL follows the typed text after a pause, so typing does not fire a request per key.
  // Page 1 because the result set changed.
  const onTextChange = (value: string) => {
    setText(value);
    clearTimeout(timer.current);
    timer.current = setTimeout(() => {
      void navigate({
        search: (previous) => ({
          ...previous,
          q: value.trim() || undefined,
          page: 1,
        }),
        replace: true,
      });
    }, SEARCH_DEBOUNCE_MS);
  };

  // "all" (a link from the overview or the alerts page) is no filter here, as an absent profile.
  const profile = profileParam(search.profile ?? ALL_PROFILES);
  const filtered = Boolean(search.status || profile || search.q);

  return (
    <>
      <PageHeader
        eyebrow="Phân tích"
        title="Lượt quét"
        description="Mọi lượt chạy công cụ phân tích trên các bản mã nguồn của các dự án."
        meta={
          <p className="inline-flex flex-wrap items-center gap-x-1.5 gap-y-1">
            <InfoIcon aria-hidden className="size-3.5 shrink-0" />
            Lượt quét mới được tạo từ trang của một dự án.{" "}
            <Link
              to={paths.projects.path}
              search={{ page: 1 }}
              className="inline-flex items-center gap-1 font-medium text-primary underline-offset-4 hover:underline"
            >
              Dự án
              <ArrowRightIcon aria-hidden className="size-3.5" />
            </Link>
          </p>
        }
      />
      {/* The configuration is the same card as on the overview and the alerts page; the list's
          own filters sit in the bar below it. */}
      <ProfileFilter
        value={search.profile ?? ALL_PROFILES}
        allLabel="Mọi cấu hình"
        fallback={ALL_PROFILES}
        showResearch={search.research ?? false}
        onChange={(next) =>
          updateSearch({
            ...(next.profile !== undefined && {
              profile: profileParam(next.profile),
            }),
            ...(next.research !== undefined && {
              research: next.research || undefined,
            }),
            page: 1,
          })
        }
      />
      <FilterBar
        // One row only where the search, the status and the toggles all fit.
        className="lg:flex-col lg:items-stretch xl:flex-row xl:items-end"
        end={
          <>
            <IncludeArchivedToggle
              id="scans-include-archived"
              label="Hiện lượt quét đã lưu trữ"
              checked={search.include_archived ?? false}
              onChange={(checked) =>
                updateSearch({
                  include_archived: checked || undefined,
                  page: 1,
                })
              }
            />
            <Button
              variant="outline"
              onClick={() =>
                updateSearch({
                  sort: sort === "-created_at" ? "created_at" : "-created_at",
                  page: 1,
                })
              }
            >
              <ArrowDownUpIcon data-icon="inline-start" />
              {SCAN_SORTS[sort]}
            </Button>
            {filtered && (
              <Button
                variant="ghost"
                onClick={() => {
                  clearTimeout(timer.current);
                  setText("");
                  void navigate({ search: { page: 1, sort: search.sort } });
                }}
              >
                <XIcon data-icon="inline-start" />
                Bỏ bộ lọc
              </Button>
            )}
          </>
        }
      >
        <Field className="w-full sm:w-72">
          <FieldLabel htmlFor="scan-search">Tìm kiếm</FieldLabel>
          <div className="relative">
            <SearchIcon
              aria-hidden
              className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground"
            />
            <Input
              id="scan-search"
              type="search"
              autoComplete="off"
              placeholder="Dự án, nguồn hoặc chế độ"
              maxLength={SCAN_SEARCH_MAX}
              value={text}
              className="pl-8"
              onChange={(event) => onTextChange(event.target.value)}
            />
          </div>
        </Field>
        <Field className="w-full sm:w-48">
          <FieldLabel htmlFor="scan-status-filter">Trạng thái</FieldLabel>
          <Select
            value={search.status ?? ALL}
            onValueChange={(value) =>
              updateSearch({
                status: Object.keys(SCAN_STATUSES).includes(value)
                  ? (value as keyof typeof SCAN_STATUSES)
                  : undefined,
                page: 1,
              })
            }
          >
            <SelectTrigger id="scan-status-filter" className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value={ALL}>Mọi trạng thái</SelectItem>
              {Object.entries(SCAN_STATUSES).map(([value, label]) => (
                <SelectItem key={value} value={value}>
                  {label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </Field>
      </FilterBar>
      <BulkActionsBar
        items={selection.items}
        actions={["archive", "unarchive", "trash"]}
        protectedCount={selection.protectedCount}
        onClear={selection.clear}
      />
      <ScansList
        params={{
          page: search.page,
          status: search.status,
          profile,
          q: search.q,
          sort: search.sort,
          ...(search.include_archived && { includeArchived: true }),
        }}
        filtered={filtered}
        onPageChange={(page) => updateSearch({ page })}
        selection={{
          selected: selection.ids,
          onToggle: (scan, checked) =>
            selection.toggle(
              {
                kind: "scan",
                id: scan.id,
                label: `lượt quét ${scan.id.slice(0, 8)}`,
                protected: scan.lifecycle.protection !== null,
              },
              checked,
            ),
        }}
        renderBadges={(scan) => (
          <>
            <StateBadge lifecycle={scan.lifecycle} />
            <ProtectionBadge lifecycle={scan.lifecycle} />
          </>
        )}
      />
    </>
  );
}
