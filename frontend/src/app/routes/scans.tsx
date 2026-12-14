import { getRouteApi, Link } from "@tanstack/react-router";
import { ArrowDownUpIcon } from "lucide-react";
import { useEffect, useRef, useState } from "react";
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
import { useScanProfiles } from "@/features/scans/api/get-scan-profiles";
import { ScansList } from "@/features/scans/components/scans-list";
import { SCAN_SORTS, SCAN_STATUSES } from "@/features/scans/types";
import { profileLabel } from "@/features/scans/utils/scan-list";

const route = getRouteApi("/scans");
const ALL = "all";
const SEARCH_DEBOUNCE_MS = 300;

export function ScansRoute() {
  const search = route.useSearch();
  const navigate = route.useNavigate();
  const profiles = useScanProfiles();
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

  const profileOptions = Array.from(
    new Set([
      ...(profiles.data ?? []),
      ...(search.profile ? [search.profile] : []),
    ]),
  );
  const filtered = Boolean(search.status || search.profile || search.q);

  return (
    <>
      <PageHeader
        title="Lượt quét"
        description="Mọi lượt chạy công cụ phân tích trên các bản mã nguồn của các dự án."
      />
      <p className="text-sm text-muted-foreground">
        Lượt quét mới được tạo từ trang của một dự án.{" "}
        <Link
          to={paths.projects.path}
          search={{ page: 1 }}
          className="underline"
        >
          Dự án
        </Link>
      </p>
      <div className="flex flex-wrap items-end gap-4">
        <Field className="w-56">
          <FieldLabel htmlFor="scan-search">Tìm kiếm</FieldLabel>
          <Input
            id="scan-search"
            type="search"
            autoComplete="off"
            placeholder="Dự án, nguồn hoặc chế độ"
            maxLength={SCAN_SEARCH_MAX}
            value={text}
            onChange={(event) => onTextChange(event.target.value)}
          />
        </Field>
        <Field className="w-48">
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
            <SelectTrigger id="scan-status-filter">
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
        <Field className="w-64">
          <FieldLabel htmlFor="scan-profile-filter">Chế độ quét</FieldLabel>
          <Select
            value={search.profile ?? ALL}
            onValueChange={(value) =>
              updateSearch({
                profile: value === ALL ? undefined : value,
                page: 1,
              })
            }
          >
            <SelectTrigger id="scan-profile-filter">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value={ALL}>Mọi chế độ</SelectItem>
              {profileOptions.map((profile) => {
                const label = profileLabel(profile);
                return (
                  <SelectItem key={profile} value={profile}>
                    {label ? `${label.short} (${profile})` : profile}
                  </SelectItem>
                );
              })}
            </SelectContent>
          </Select>
        </Field>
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
            Bỏ bộ lọc
          </Button>
        )}
      </div>
      <ScansList
        params={{
          page: search.page,
          status: search.status,
          profile: search.profile,
          q: search.q,
          sort: search.sort,
        }}
        filtered={filtered}
        onPageChange={(page) => updateSearch({ page })}
      />
    </>
  );
}
