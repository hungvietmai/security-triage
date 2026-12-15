import { LockIcon, LockOpenIcon } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Field, FieldDescription, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { useSetProtection } from "@/features/data-management/api/set-protection";
import { ProtectionBadge } from "@/features/data-management/components/lifecycle-badges";
import type { LifecycleRead } from "@/features/data-management/types";

/**
 * A project's protection. Research data (set by the data-management migration or by an operator)
 * is fixed and only shown; the user can protect any other project, with an optional reason, and
 * remove it after confirming in a dialog, since the project can then be trashed and deleted.
 */
export function ProtectionControl({
  projectId,
  projectName,
  lifecycle,
}: {
  projectId: string;
  projectName: string;
  lifecycle: LifecycleRead;
}) {
  const [reason, setReason] = useState("");
  const [confirming, setConfirming] = useState(false);
  const protect = useSetProtection({
    mutationConfig: {
      meta: { handlesError: true },
      onSuccess: (project) => {
        setReason("");
        setConfirming(false);
        toast.success(
          project.protection ? "Đã bảo vệ dự án." : "Đã bỏ bảo vệ dự án.",
        );
      },
    },
  });

  if (lifecycle.protection === "research")
    return (
      <div className="space-y-1">
        <ProtectionBadge lifecycle={lifecycle} />
        <p className="text-sm text-muted-foreground">
          {lifecycle.protection_reason ?? "Dữ liệu nghiên cứu của đề án"}. Bảo
          vệ này cố định: dự án chỉ có thể được lưu trữ, không thể chuyển vào
          Thùng rác hay xóa vĩnh viễn.
        </p>
      </div>
    );

  const error = protect.isError && (
    <p role="alert" className="text-sm text-destructive">
      {protect.error.message}
    </p>
  );

  if (lifecycle.protection === "user")
    return (
      <div className="space-y-2">
        <ProtectionBadge lifecycle={lifecycle} />
        {lifecycle.protection_reason && (
          <p className="text-sm text-muted-foreground">
            Lý do: {lifecycle.protection_reason}
          </p>
        )}
        <Button
          variant="outline"
          size="sm"
          disabled={protect.isPending}
          onClick={() => setConfirming(true)}
        >
          <LockOpenIcon data-icon="inline-start" />
          Bỏ bảo vệ
        </Button>
        {!confirming && error}
        <Dialog open={confirming} onOpenChange={setConfirming}>
          <DialogContent className="sm:max-w-md">
            <DialogHeader>
              <DialogTitle>Bỏ bảo vệ dự án?</DialogTitle>
              <DialogDescription>
                Sau khi bỏ bảo vệ, dự án «{projectName}» cùng mọi bản mã nguồn
                và lượt quét của nó có thể bị chuyển vào Thùng rác và xóa vĩnh
                viễn.
              </DialogDescription>
            </DialogHeader>
            {lifecycle.protection_reason && (
              <p className="text-sm">
                Lý do bảo vệ hiện tại: {lifecycle.protection_reason}
              </p>
            )}
            {confirming && error}
            <DialogFooter>
              <DialogClose asChild>
                <Button variant="outline">Giữ bảo vệ</Button>
              </DialogClose>
              <Button
                variant="destructive"
                disabled={protect.isPending}
                onClick={() =>
                  protect.mutate({
                    projectId,
                    protection: null,
                    confirm_removal: true,
                  })
                }
              >
                {protect.isPending ? "Đang bỏ bảo vệ…" : "Bỏ bảo vệ"}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      </div>
    );

  if (lifecycle.state === "trashed") return null;

  return (
    <div className="space-y-2">
      <Field>
        <FieldLabel htmlFor={`protection-reason-${projectId}`}>
          Lý do bảo vệ (không bắt buộc)
        </FieldLabel>
        <Input
          id={`protection-reason-${projectId}`}
          maxLength={500}
          value={reason}
          onChange={(event) => setReason(event.target.value)}
        />
        <FieldDescription>
          Dự án được bảo vệ không thể bị chuyển vào Thùng rác hay xóa vĩnh viễn
          cho đến khi bỏ bảo vệ.
        </FieldDescription>
      </Field>
      <Button
        variant="outline"
        size="sm"
        disabled={protect.isPending}
        onClick={() =>
          protect.mutate({ projectId, protection: "user", reason })
        }
      >
        <LockIcon data-icon="inline-start" />
        Bảo vệ dự án
      </Button>
      {error}
    </div>
  );
}
