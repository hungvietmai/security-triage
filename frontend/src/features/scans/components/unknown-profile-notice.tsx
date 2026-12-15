import { CircleSlashIcon } from "lucide-react";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { DEFAULT_PROFILE } from "@/features/scans/api/create-scan";

/**
 * A configuration the URL names and the API does not know (404 `Scan profile not found`): no
 * numbers are shown for it, and no retry is offered, since asking again cannot change the answer.
 * The way out is the default configuration.
 */
export function UnknownProfileNotice({
  profile,
  onReset,
}: {
  profile: string;
  onReset: () => void;
}) {
  return (
    <Alert variant="destructive">
      <CircleSlashIcon />
      <AlertTitle>Không có cấu hình phân tích tên “{profile}”</AlertTitle>
      <AlertDescription>
        <p>
          Cấu hình này không được đăng ký và chưa lượt quét nào dùng, nên không
          có số liệu nào cho nó; đường dẫn có thể bị gõ sai.
        </p>
        <Button variant="outline" size="sm" className="mt-2" onClick={onReset}>
          Chuyển về cấu hình mặc định ({DEFAULT_PROFILE})
        </Button>
      </AlertDescription>
    </Alert>
  );
}
