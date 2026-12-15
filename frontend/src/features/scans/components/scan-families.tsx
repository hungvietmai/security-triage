import { SectionCard } from "@/components/common/section-card";
import { TableFrame } from "@/components/common/table-frame";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { FilterChip } from "@/features/scans/components/filter-controls";
import { FAMILIES, type Family, type ScanFamily } from "@/features/scans/types";
import { cn } from "@/lib/utils";

/** A family with a member per language (CWE-22 under multi-cwe-v0.8) has no single profile. */
function perLanguage(family: ScanFamily) {
  return (
    family.profile_id === null && family.runs.some((run) => run.profile_id)
  );
}

/** "python: completed" for every language a family ran in, or the profile's single run. */
function runStates(family: ScanFamily) {
  if (family.runs.length === 0) return "Theo trạng thái lượt quét";
  return family.runs.map((run) => `${run.language}: ${run.status}`).join(", ");
}

/** "javascript: path-traversal-js-v0.2" for each language of a family with a member per language. */
function memberProfiles(family: ScanFamily) {
  if (family.profile_id) return family.profile_id;
  const members = family.runs
    .filter((run) => run.profile_id)
    .map((run) => `${run.language}: ${run.profile_id}`);
  return members.length > 0 ? members.join(", ") : "Không có";
}

function evidenceSteps(family: ScanFamily) {
  const steps = family.runs.flatMap((run) =>
    Object.entries(run.evidence_steps).map(
      ([step, status]) => `${run.language} · ${step}: ${status}`,
    ),
  );
  return steps.length > 0 ? steps.join(", ") : "Không có bước bằng chứng";
}

/**
 * The family filter of the units list: one toggle per family with its unit count. It sits in
 * the list's filter bar; the family table below describes each family.
 */
export function FamilyFilter({
  families,
  selected,
  onSelect,
}: {
  families: ScanFamily[];
  selected?: Family;
  onSelect: (family: Family | undefined) => void;
}) {
  return (
    <div
      role="group"
      aria-label="Lọc theo nhóm"
      className="flex flex-wrap items-center gap-1.5"
    >
      {families.map((family) => (
        <FilterChip
          key={family.family}
          pressed={selected === family.family}
          onClick={() =>
            onSelect(selected === family.family ? undefined : family.family)
          }
        >
          {FAMILIES[family.family]}: {family.units}
        </FilterChip>
      ))}
    </div>
  );
}

const NUM = "text-right tabular-nums";

/**
 * The analysis families of a scan: who assessed each one, how its run and its evidence steps
 * ended, and how its units are disposed. Three different facts, shown side by side.
 */
export function ScanFamilies({
  families,
  id,
}: {
  families: ScanFamily[];
  id?: string;
}) {
  if (families.length === 0) return null;
  // The reference column appears only for a scan that has a reference list.
  const hasReference = families.some((family) => family.reference > 0);
  const counts = [
    "Đơn vị",
    "Rà chính",
    ...(hasReference ? ["Tham khảo"] : []),
    "Đã lọc",
    "Ngoài phạm vi rà",
    "Giữ lại chưa xếp hạng",
  ];
  return (
    <SectionCard
      id={id}
      className="scroll-mt-28"
      aria-label="Nhóm phân tích"
      title="Nhóm phân tích (CWE)"
      description="Mỗi cảnh báo thuộc đúng một nhóm và được thẩm định bằng profile của nhóm đó. Trạng thái lượt chạy, trạng thái bước bằng chứng và quyết định lọc là ba thông tin riêng: thiếu bằng chứng thì cảnh báo vẫn ở danh sách rà."
      flush
    >
      <TableFrame className="rounded-none shadow-none ring-0">
        <Table aria-label="Nhóm phân tích của lượt quét">
          <TableHeader>
            <TableRow className="hover:bg-transparent">
              {[
                "Nhóm",
                "Profile thẩm định",
                "Lượt chạy",
                "Bước bằng chứng",
              ].map((heading, index) => (
                <TableHead
                  key={heading}
                  className={cn(index === 0 && "pl-4 sm:pl-5")}
                >
                  {heading}
                </TableHead>
              ))}
              {counts.map((heading, index) => (
                <TableHead
                  key={heading}
                  className={cn(
                    "text-right whitespace-normal",
                    index === counts.length - 1 && "pr-4 sm:pr-5",
                  )}
                >
                  {heading}
                </TableHead>
              ))}
            </TableRow>
          </TableHeader>
          <TableBody>
            {families.map((family) => (
              <TableRow key={family.family} className="align-top">
                <TableCell className="min-w-40 pl-4 font-medium whitespace-normal sm:pl-5">
                  {FAMILIES[family.family]}
                </TableCell>
                <TableCell className="max-w-56 min-w-36 font-mono text-xs whitespace-normal">
                  {memberProfiles(family)}
                </TableCell>
                <TableCell className="max-w-64 min-w-36 text-xs whitespace-normal">
                  {perLanguage(family)
                    ? family.runs.map((run) => (
                        <p key={run.language}>
                          {`${run.language}: ${run.status} · ${run.units} đơn vị, ${run.review} rà chính${run.reference ? `, ${run.reference} tham khảo` : ""}, ${run.filtered} đã lọc${run.out_of_scope ? `, ${run.out_of_scope} ngoài phạm vi rà` : ""}`}
                        </p>
                      ))
                    : runStates(family)}
                  {family.runs
                    .filter((run) => run.error)
                    .map((run) => (
                      <p
                        key={run.language}
                        className="mt-1 wrap-break-word text-destructive"
                      >
                        {run.error}
                      </p>
                    ))}
                </TableCell>
                <TableCell className="max-w-72 min-w-40 text-xs whitespace-normal text-muted-foreground">
                  {evidenceSteps(family)}
                </TableCell>
                <TableCell className={cn(NUM, "font-semibold")}>
                  {family.units}
                </TableCell>
                <TableCell className={NUM}>{family.review}</TableCell>
                {hasReference && (
                  <TableCell className={NUM}>{family.reference}</TableCell>
                )}
                <TableCell className={NUM}>{family.filtered}</TableCell>
                <TableCell className={NUM}>
                  {family.out_of_scope ?? 0}
                </TableCell>
                <TableCell className={cn(NUM, "pr-4 sm:pr-5")}>
                  {family.held}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </TableFrame>
    </SectionCard>
  );
}
