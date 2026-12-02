import { zodResolver } from "@hookform/resolvers/zod";
import { useNavigate } from "@tanstack/react-router";
import { useState } from "react";
import {
  Controller,
  useForm,
  useWatch,
  type FieldPathByValue,
} from "react-hook-form";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import {
  Field,
  FieldDescription,
  FieldError,
  FieldGroup,
  FieldLabel,
} from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { paths } from "@/config/paths";
import {
  createScanInputSchema,
  type FormProfile,
  type FormScanCreate,
  DEFAULT_PROFILE,
  KNOWN_LIMITATIONS_NOTE,
  SCAN_PROFILES,
  useCreateScan,
} from "@/features/scans/api/create-scan";
import { isApiError } from "@/lib/api-client";

const EMPTY: FormScanCreate = {
  source: { kind: "npm", package: "", version: "" },
  profile: DEFAULT_PROFILE,
};

// A 503 names which dependency failed; say it in the interface's language, keep the API's words.
function submitErrorMessage(error: Error) {
  if (!isApiError(error, 503)) return error.message;
  if (error.message.includes("scan queue"))
    return `Hàng đợi quét (Redis) không sẵn sàng nên lượt quét chưa được đưa vào hàng đợi; lượt quét đã được ghi nhận là thất bại và không có gì được phân tích. Thử lại khi hàng đợi hoạt động. Chi tiết: ${error.message}`;
  if (error.message.includes("database"))
    return `Cơ sở dữ liệu (PostgreSQL) không sẵn sàng; lượt quét chưa được tạo. Chi tiết: ${error.message}`;
  return error.message;
}

export function CreateScanDialog({
  projectId,
  profilesWithoutJoern = [],
}: {
  projectId: string;
  /** Profiles whose rule G9 needs Joern while no live worker has it (from the system check). */
  profilesWithoutJoern?: readonly string[];
}) {
  const [open, setOpen] = useState(false);
  const navigate = useNavigate();
  const form = useForm<FormScanCreate>({
    resolver: zodResolver(createScanInputSchema),
    defaultValues: EMPTY,
  });
  const kind = useWatch({ control: form.control, name: "source.kind" });
  const profile = useWatch({ control: form.control, name: "profile" });
  const fields: {
    name: FieldPathByValue<FormScanCreate, string>;
    label: string;
    maxLength: number;
  }[] =
    kind === "npm"
      ? [
          { name: "source.package", label: "Tên npm", maxLength: 214 },
          { name: "source.version", label: "Phiên bản", maxLength: 256 },
        ]
      : [
          { name: "source.owner", label: "Owner GitHub", maxLength: 39 },
          { name: "source.repo", label: "Repo GitHub", maxLength: 100 },
          { name: "source.commit", label: "Commit", maxLength: 40 },
        ];
  const mutation = useCreateScan({
    mutationConfig: {
      meta: { handlesError: true },
      onSuccess: (scan) => {
        close();
        void navigate({
          to: paths.scan.path,
          params: { scanId: scan.scan_id },
          search: { page: 1 },
        });
      },
      onError: (error) => {
        if (!isApiError(error, 422)) return;
        for (const issue of error.validationIssues) {
          let name = issue.loc?.at(-1);
          // Backend coordinate validators currently report at the source model, not a field.
          if (issue.msg?.includes("Invalid npm package name")) name = "package";
          else if (issue.msg?.includes("exact SemVer")) name = "version";
          else if (issue.msg?.includes("Invalid GitHub owner")) name = "owner";
          else if (issue.msg?.includes("Invalid GitHub repository"))
            name = "repo";
          else if (issue.msg?.includes("GitHub commit")) name = "commit";
          const field = fields.find((field) => field.name === `source.${name}`);
          if (field)
            form.setError(
              field.name,
              { type: "server", message: issue.msg ?? "Giá trị không hợp lệ." },
              { shouldFocus: true },
            );
        }
      },
    },
  });

  function close() {
    setOpen(false);
    form.reset(EMPTY);
    mutation.reset();
  }

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!mutation.isPending) {
          if (next) setOpen(true);
          else close();
        }
      }}
    >
      <DialogTrigger asChild>
        <Button>Tạo scan</Button>
      </DialogTrigger>
      {/* Long profile descriptions must not push the submit button off a short screen. */}
      <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-lg">
        <form
          noValidate
          onSubmit={form.handleSubmit((data) => {
            form.clearErrors();
            mutation.mutate({ projectId, data });
          })}
        >
          <DialogHeader>
            <DialogTitle>Tạo scan mới</DialogTitle>
            <DialogDescription>
              Quét phiên bản npm hoặc commit GitHub cố định bằng một profile đã
              ghim phiên bản công cụ và luật.
            </DialogDescription>
          </DialogHeader>
          <FieldGroup className="py-6">
            <Field>
              <FieldLabel htmlFor="scan-profile">Profile</FieldLabel>
              <Select
                value={profile}
                disabled={mutation.isPending}
                onValueChange={(value) =>
                  form.setValue("profile", value as FormProfile)
                }
              >
                <SelectTrigger id="scan-profile">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {Object.entries(SCAN_PROFILES).map(([id, { label }]) => (
                    <SelectItem key={id} value={id}>
                      {label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <FieldDescription>
                {SCAN_PROFILES[profile].description}
              </FieldDescription>
              {profile !== DEFAULT_PROFILE && (
                <Alert>
                  <AlertDescription>{KNOWN_LIMITATIONS_NOTE}</AlertDescription>
                </Alert>
              )}
              {profilesWithoutJoern.includes(profile) && (
                <Alert>
                  <AlertDescription>
                    Worker hiện không có Joern: lượt quét này vẫn chạy và hoàn
                    tất, nhưng bước joern-confirm sẽ thất bại và quy tắc G9
                    không lọc gì. Kết quả sẽ không có xác nhận nào của Joern.
                  </AlertDescription>
                </Alert>
              )}
            </Field>
            <Field>
              <FieldLabel htmlFor="scan-source">Nguồn</FieldLabel>
              <Select
                value={kind}
                disabled={mutation.isPending}
                onValueChange={(value) => {
                  form.reset({
                    ...EMPTY,
                    profile: form.getValues("profile"),
                    source:
                      value === "npm"
                        ? EMPTY.source
                        : { kind: "github", owner: "", repo: "", commit: "" },
                  });
                  mutation.reset();
                }}
              >
                <SelectTrigger id="scan-source">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="npm">npm</SelectItem>
                  <SelectItem value="github">GitHub</SelectItem>
                </SelectContent>
              </Select>
            </Field>
            {fields.map(({ name, label, maxLength }) => (
              <Controller
                key={name}
                name={name}
                control={form.control}
                render={({ field, fieldState }) => (
                  <Field data-invalid={fieldState.invalid}>
                    <FieldLabel htmlFor={`scan-${name}`}>{label}</FieldLabel>
                    <Input
                      {...field}
                      id={`scan-${name}`}
                      value={field.value ?? ""}
                      maxLength={maxLength}
                      autoComplete="off"
                      disabled={mutation.isPending}
                      aria-invalid={fieldState.invalid}
                      aria-describedby={
                        fieldState.invalid ? `scan-${name}-error` : undefined
                      }
                    />
                    {fieldState.invalid && (
                      <FieldError
                        id={`scan-${name}-error`}
                        errors={[fieldState.error]}
                      />
                    )}
                  </Field>
                )}
              />
            ))}
            {mutation.error && (
              <Alert variant="destructive">
                <AlertDescription>
                  {submitErrorMessage(mutation.error)}
                </AlertDescription>
              </Alert>
            )}
          </FieldGroup>
          <DialogFooter>
            <DialogClose asChild>
              <Button
                type="button"
                variant="outline"
                disabled={mutation.isPending}
              >
                Hủy
              </Button>
            </DialogClose>
            <Button type="submit" disabled={mutation.isPending}>
              {mutation.isPending ? "Đang tạo…" : "Tạo scan"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
