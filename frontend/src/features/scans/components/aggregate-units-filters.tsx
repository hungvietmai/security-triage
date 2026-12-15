import { InfoIcon, SearchIcon, XIcon } from "lucide-react";
import { useId, useState } from "react";
import { FilterBar } from "@/components/common/filter-bar";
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
import {
  FAMILIES,
  OVERVIEW_SCOPE_NOTE,
  PATH_SEARCH_MAX,
  TIERS,
  TOOLS,
  VERDICT_COLUMN,
  VERDICT_FILTERS,
  type AggregateUnitsFilters,
  type Family,
  type UnitBucket,
  type VerdictFilter,
} from "@/features/scans/types";
import { TOOL_LABELS, UNIT_BUCKETS } from "@/features/scans/utils/reviews";
import { cn } from "@/lib/utils";

// The "no filter" entry; not a value of any filter (the scope itself has a value named "all").
const ALL = "__any__";
const SCOPES = {
  latest: "Lượt quét mới nhất có kết quả",
  all: "Mọi lượt quét có kết quả",
} as const satisfies Record<AggregateUnitsFilters["scope"], string>;

function FilterSelect({
  label,
  value,
  allLabel,
  options,
  onChange,
  describedBy,
}: {
  label: string;
  value: string | undefined;
  /** The "no filter" entry; omitted for a filter that always has a value (the scope). */
  allLabel?: string;
  options: Record<string, string>;
  onChange: (value: string | undefined) => void;
  /** The id of a note that explains this filter (the scope's). */
  describedBy?: string;
}) {
  const id = useId();
  return (
    <Field className="min-w-0">
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      <Select
        value={value ?? ALL}
        onValueChange={(next) => onChange(next === ALL ? undefined : next)}
      >
        <SelectTrigger
          id={id}
          className="w-full"
          aria-describedby={describedBy}
        >
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          {allLabel && <SelectItem value={ALL}>{allLabel}</SelectItem>}
          {Object.entries(options).map(([option, text]) => (
            <SelectItem key={option} value={option}>
              {text}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    </Field>
  );
}

function PathSearch({
  value,
  onSearch,
  className,
}: {
  value: string | undefined;
  onSearch: (q: string | undefined) => void;
  className?: string;
}) {
  const id = useId();
  const [text, setText] = useState(value ?? "");
  return (
    <form
      role="search"
      className={cn("flex min-w-0 items-end gap-2", className)}
      onSubmit={(event) => {
        event.preventDefault();
        onSearch(text.trim() || undefined);
      }}
    >
      <Field className="min-w-0 flex-1">
        <FieldLabel htmlFor={id}>Đường dẫn tệp chứa</FieldLabel>
        <div className="relative">
          <SearchIcon
            aria-hidden
            className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground"
          />
          <Input
            id={id}
            value={text}
            maxLength={PATH_SEARCH_MAX}
            placeholder="Ví dụ: src/routes"
            className="pl-8 font-mono text-[13px] placeholder:font-sans placeholder:text-sm"
            onChange={(event) => setText(event.target.value)}
          />
        </div>
      </Field>
      <Button type="submit" variant="outline">
        Tìm
      </Button>
    </form>
  );
}

/**
 * Filters of a cross-scan unit list. The caller keeps them (URL or local state) and the page. The
 * scope is offered only with `showScope` (the research view): cumulative counts over repeated
 * scans are history, never statistics, so normal use always counts the newest result. The note
 * that says which results are counted closes the bar.
 */
export function AggregateUnitsFilterBar({
  value,
  onChange,
  showScope = false,
}: {
  value: AggregateUnitsFilters;
  onChange: (next: Partial<AggregateUnitsFilters>) => void;
  showScope?: boolean;
}) {
  const noteId = useId();
  return (
    <FilterBar aria-label="Bộ lọc" className="lg:flex-col lg:items-stretch">
      {/* A grid sized by the bar's own width (a container query), so the six filters share one
          row on a wide page and in a project's tab alike. */}
      <div className="@container w-full">
        <div
          className={cn(
            "grid grid-cols-2 gap-3 @3xl:grid-cols-3",
            showScope
              ? "@5xl:grid-cols-4"
              : "@5xl:grid-cols-[repeat(5,minmax(0,1fr))_minmax(0,1.6fr)]",
          )}
        >
          {showScope && (
            <FilterSelect
              label="Phạm vi"
              value={value.scope}
              options={SCOPES}
              onChange={(scope) =>
                onChange({ scope: scope === "all" ? "all" : "latest" })
              }
              describedBy={noteId}
            />
          )}
          <FilterSelect
            label="Danh sách"
            value={value.list}
            allLabel="Mọi danh sách"
            options={UNIT_BUCKETS}
            onChange={(list) =>
              onChange({ list: list as UnitBucket | undefined })
            }
          />
          <FilterSelect
            label="Nhóm"
            value={value.family}
            allLabel="Mọi nhóm"
            options={FAMILIES}
            onChange={(family) =>
              onChange({ family: family as Family | undefined })
            }
          />
          <FilterSelect
            label="Mức ưu tiên"
            value={value.tier}
            allLabel="Mọi mức"
            options={Object.fromEntries(TIERS.map((tier) => [tier, tier]))}
            onChange={(tier) =>
              onChange({ tier: TIERS.find((option) => option === tier) })
            }
          />
          <FilterSelect
            label="Công cụ"
            value={value.tool}
            allLabel="Mọi công cụ"
            options={TOOL_LABELS}
            onChange={(tool) =>
              onChange({ tool: TOOLS.find((option) => option === tool) })
            }
          />
          <FilterSelect
            label={VERDICT_COLUMN}
            value={value.verdict}
            allLabel="Mọi kết luận"
            options={VERDICT_FILTERS}
            onChange={(verdict) =>
              onChange({ verdict: verdict as VerdictFilter | undefined })
            }
          />
          {/* Keyed by the applied search so the box follows the URL (back, a shared link). */}
          <PathSearch
            key={value.q ?? ""}
            value={value.q}
            onSearch={(q) => onChange({ q })}
            // It fills the cell after the last filter, and takes a row of its own only where a
            // cell is too narrow for the box and its button (or where it would be left alone).
            className={cn(
              "col-span-2",
              showScope ? "@3xl:col-span-1 @5xl:col-span-2" : "@lg:col-span-1",
            )}
          />
        </div>
      </div>
      <div className="flex basis-full flex-wrap items-start justify-between gap-2 border-t pt-3">
        <p
          id={noteId}
          className="flex min-w-0 flex-1 gap-2 text-xs leading-relaxed text-muted-foreground"
        >
          <InfoIcon aria-hidden className="mt-0.5 size-3.5 shrink-0" />
          {OVERVIEW_SCOPE_NOTE[showScope ? value.scope : "latest"]}
        </p>
        {/* One step back to the whole list; the scope is a counting choice, not a filter. */}
        {(value.list ??
          value.family ??
          value.tier ??
          value.tool ??
          value.verdict ??
          value.q) !== undefined && (
          <Button
            type="button"
            variant="ghost"
            size="sm"
            onClick={() =>
              onChange({
                list: undefined,
                family: undefined,
                tier: undefined,
                tool: undefined,
                verdict: undefined,
                q: undefined,
              })
            }
          >
            <XIcon data-icon="inline-start" />
            Bỏ lọc
          </Button>
        )}
      </div>
    </FilterBar>
  );
}
