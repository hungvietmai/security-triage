import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import {
  incompleteEvidenceSteps,
  SCAN_STATUSES,
  type Scan,
} from "@/features/scans/types";

/** A partial scan: which tool runs did not complete, why, and which files they skipped (D6). */
export function PartialRunAlert({ scan }: { scan: Scan }) {
  const runs = scan.tool_runs.filter((run) => run.status !== "completed");
  return (
    <Alert>
      <AlertTitle>{SCAN_STATUSES.partial}: kết quả chưa đầy đủ</AlertTitle>
      <AlertDescription className="space-y-2">
        <p>
          Một số bước không hoàn tất; cảnh báo của các bước đã hoàn tất vẫn được
          lưu. Tệp không được phân tích có thể còn lỗi mà không công cụ nào báo,
          và các quy tắc lọc cần lượt chạy hoàn tất sẽ không lọc gì.
        </p>
        {scan.error_message && <p>{scan.error_message}</p>}
        {runs.length > 0 && (
          <ul className="list-disc space-y-1 pl-5">
            {runs.map((run, index) => (
              <li key={`${run.tool}-${run.language}-${index}`}>
                {run.tool} · {run.language} · {run.status}
                {run.error_message ? `: ${run.error_message}` : ""}
                {run.unanalysed_files && run.unanalysed_files.length > 0 && (
                  <>
                    {" "}
                    · tệp không được phân tích:{" "}
                    <span className="break-all">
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
      </AlertDescription>
    </Alert>
  );
}

/** Evidence steps that did not complete: the rules that read them filtered nothing (D21). */
export function IncompleteEvidenceAlert({ scan }: { scan: Scan }) {
  const steps = incompleteEvidenceSteps(scan);
  if (steps.length === 0) return null;
  return (
    <Alert>
      <AlertTitle>Một số bước bằng chứng không hoàn tất</AlertTitle>
      <AlertDescription className="space-y-2">
        <p>
          Các quy tắc lọc dựa trên những bước này không lọc gì: mọi cảnh báo
          liên quan vẫn ở danh sách rà. Không bước nào dưới đây đã cung cấp bằng
          chứng cho lượt quét này.
        </p>
        <ul className="list-disc space-y-1 pl-5">
          {steps.map(({ family, language, step, state }) => (
            <li key={`${family}-${language}-${step}`}>
              {family} · {language} · {step}: {state}
            </li>
          ))}
        </ul>
      </AlertDescription>
    </Alert>
  );
}
