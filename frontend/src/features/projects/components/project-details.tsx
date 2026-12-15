import type { ReactNode } from "react";
import { CopyButton } from "@/components/common/copy-button";
import { DescriptionList } from "@/components/common/description-list";
import { SectionCard } from "@/components/common/section-card";
import type { Project } from "@/features/projects/types";
import { formatDateTime, formatRelative } from "@/utils/format";

export function ProjectDetails({
  project,
  scanAction,
}: {
  project: Project;
  /** What the page offers below the details (e.g. why no scan can be created now). */
  scanAction?: ReactNode;
}) {
  return (
    <SectionCard
      title="Thông tin dự án"
      description="Định danh và mô tả của đối tượng đánh giá"
    >
      <DescriptionList
        columns={2}
        items={[
          { label: "Tên", value: project.name, wide: true },
          {
            label: "Mô tả",
            wide: true,
            value: project.description ? (
              <p className="leading-relaxed whitespace-pre-wrap">
                {project.description}
              </p>
            ) : (
              <span className="text-muted-foreground">Chưa có mô tả</span>
            ),
          },
          {
            label: "Mã dự án",
            value: (
              <span className="inline-flex max-w-full items-center gap-1">
                <code className="font-mono text-[13px] break-all">
                  {project.id}
                </code>
                <CopyButton value={project.id} label="Sao chép mã dự án" />
              </span>
            ),
          },
          {
            label: "Ngày tạo",
            value: (
              <>
                <time dateTime={project.created_at} className="tabular-nums">
                  {formatDateTime(project.created_at)}
                </time>{" "}
                <span className="text-muted-foreground">
                  ({formatRelative(project.created_at)})
                </span>
              </>
            ),
          },
        ]}
      />
      {scanAction && (
        <div className="mt-5 border-t pt-4 text-sm text-muted-foreground">
          {scanAction}
        </div>
      )}
    </SectionCard>
  );
}
