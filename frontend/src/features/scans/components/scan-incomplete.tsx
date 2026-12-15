import { FileWarningIcon, TriangleAlertIcon } from "lucide-react";
import { StatusPanel } from "@/features/scans/components/status-panel";
import {
  incompleteEvidenceSteps,
  SCAN_STATUSES,
  type Scan,
} from "@/features/scans/types";

/** A partial scan: which tool runs did not complete, why, and which files they skipped (D6). */
export function PartialRunAlert({ scan }: { scan: Scan }) {
  const runs = scan.tool_runs.filter((run) => run.status !== "completed");
  return (
    <StatusPanel
      role="alert"
      tone="warning"
      icon={TriangleAlertIcon}
      title={`${SCAN_STATUSES.partial}: kết quả chưa đầy đủ`}
    >
      <p>
        Một số bước không hoàn tất; cảnh báo của các bước đã hoàn tất vẫn được
        lưu. Tệp không được phân tích có thể còn lỗi mà không công cụ nào báo,
        và các quy tắc lọc cần lượt chạy hoàn tất sẽ không lọc gì.
      </p>
      {scan.error_message && (
        <p className="text-foreground">{scan.error_message}</p>
      )}
      {runs.length > 0 && (
        <ul className="divide-y overflow-hidden rounded-lg bg-card text-foreground ring-1 ring-border">
          {runs.map((run, index) => (
            <li
              key={`${run.tool}-${run.language}-${index}`}
              className="px-3 py-2 wrap-break-word"
            >
              <span className="font-mono text-[13px]">
                {run.tool} · {run.language} · {run.status}
              </span>
              {run.error_message ? `: ${run.error_message}` : ""}
              {run.unanalysed_files && run.unanalysed_files.length > 0 && (
                <>
                  {" "}
                  · tệp không được phân tích:{" "}
                  <span className="font-mono text-xs break-all text-muted-foreground">
                    {run.unanalysed_files.join(", ")}
                  </span>
                </>
              )}
              {run.status === "partial" && !run.unanalysed_files?.length && (
                <> · công cụ không nêu tên tệp bị bỏ qua</>
              )}
            </li>
          ))}
        </ul>
      )}
    </StatusPanel>
  );
}

/** Evidence steps that did not complete: the rules that read them filtered nothing (D21). */
export function IncompleteEvidenceAlert({ scan }: { scan: Scan }) {
  const steps = incompleteEvidenceSteps(scan);
  if (steps.length === 0) return null;
  return (
    <StatusPanel
      role="alert"
      tone="warning"
      icon={FileWarningIcon}
      title="Một số bước bằng chứng không hoàn tất"
    >
      <p>
        Các quy tắc lọc dựa trên những bước này không lọc gì: mọi cảnh báo liên
        quan vẫn ở danh sách rà. Không bước nào dưới đây đã cung cấp bằng chứng
        cho lượt quét này.
      </p>
      <ul className="divide-y overflow-hidden rounded-lg bg-card text-foreground ring-1 ring-border">
        {steps.map(({ family, language, step, state }) => (
          <li key={`${family}-${language}-${step}`} className="px-3 py-2">
            {family} · {language} · {step}: {state}
          </li>
        ))}
      </ul>
    </StatusPanel>
  );
}
