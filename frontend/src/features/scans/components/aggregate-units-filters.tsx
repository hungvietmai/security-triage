import { SearchIcon } from "lucide-react";
import { useId, useState, type ReactNode } from "react";
import { Button } from "@/components/ui/button";
import { Field, FieldDescription, FieldLabel } from "@/components/ui/field";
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
  type OverviewScope,
  type UnitBucket,
  type VerdictFilter,
} from "@/features/scans/types";
import { TOOL_LABELS, UNIT_BUCKETS } from "@/features/scans/utils/reviews";

// The "no filter" entry; not a value of any filter (the scope itself has a value named "all").
const ALL = "__any__";
const SCOPES = {
  latest: "Lượt quét mới nhất có kết quả",
  all: "Mọi lượt quét có kết quả",
} as const satisfies Record<OverviewScope, string>;

function FilterSelect({
  label,
  value,
  allLabel,
  options,
  onChange,
  description,
}: {
  label: string;
  value: string | undefined;
  /** The "no filter" entry; omitted for a filter that always has a value (the scope). */
  allLabel?: string;
  options: Record<string, string>;
  onChange: (value: string | undefined) => void;
  description?: ReactNode;
}) {
  const id = useId();
  return (
    <Field className="w-56">
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      <Select
        value={value ?? ALL}
        onValueChange={(next) => onChange(next === ALL ? undefined : next)}
      >
        <SelectTrigger id={id}>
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
      {description && <FieldDescription>{description}</FieldDescription>}
    </Field>
  );
}

function PathSearch({
  value,
  onSearch,
}: {
  value: string | undefined;
  onSearch: (q: string | undefined) => void;
}) {
  const id = useId();
  const [text, setText] = useState(value ?? "");
  return (
    <form
      role="search"
      className="flex items-end gap-2"
      onSubmit={(event) => {
        event.preventDefault();
        onSearch(text.trim() || undefined);
      }}
    >
      <Field className="w-64">
        <FieldLabel htmlFor={id}>Đường dẫn tệp chứa</FieldLabel>
        <Input
          id={id}
          value={text}
          maxLength={PATH_SEARCH_MAX}
          placeholder="Ví dụ: src/routes"
          onChange={(event) => setText(event.target.value)}
        />
      </Field>
      <Button type="submit" variant="outline">
        <SearchIcon data-icon="inline-start" />
        Tìm
      </Button>
    </form>
  );
}

/**
 * Filters of a cross-scan unit list. The caller keeps them (URL or local state) and the page. The
 * scope is offered only with `showScope` (the research view): cumulative counts over repeated
 * scans are history, never statistics, so normal use always counts the newest result.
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
  return (
    <div className="flex flex-wrap items-start gap-4" aria-label="Bộ lọc">
      {showScope ? (
        <FilterSelect
          label="Phạm vi"
          value={value.scope}
          options={SCOPES}
          onChange={(scope) =>
            onChange({ scope: scope === "all" ? "all" : "latest" })
          }
          description={OVERVIEW_SCOPE_NOTE[value.scope]}
        />
      ) : (
        <p className="w-56 pt-1 text-sm text-muted-foreground">
          {OVERVIEW_SCOPE_NOTE.latest}
        </p>
      )}
      <FilterSelect
        label="Danh sách"
        value={value.list}
        allLabel="Mọi danh sách"
        options={UNIT_BUCKETS}
        onChange={(list) => onChange({ list: list as UnitBucket | undefined })}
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
      />
    </div>
  );
}
