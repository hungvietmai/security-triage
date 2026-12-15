import { zodResolver } from "@hookform/resolvers/zod";
import { useNavigate } from "@tanstack/react-router";
import { useState, type ReactNode } from "react";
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
  PROFILE_NOTES,
  SCAN_PROFILES,
  useCreateScan,
} from "@/features/scans/api/create-scan";
import { useSnapshots } from "@/features/scans/api/get-snapshots";
import { ResearchProfilesToggle } from "@/features/scans/components/profile-filter";
import {
  shortHash,
  snapshotName,
  sourceKindLabel,
  type Snapshot,
} from "@/features/scans/types";
import { isApiError } from "@/lib/api-client";
import { formatBytes } from "@/features/scans/utils/format-bytes";
import {
  formProfiles,
  isStandardProfile,
  RESEARCH_PROFILES_NOTE,
} from "@/features/scans/utils/profiles";

const EMPTY: FormScanCreate = {
  source: { kind: "npm", package: "", version: "" },
  profile: DEFAULT_PROFILE,
};

function initialValues(snapshot?: Snapshot): FormScanCreate {
  return snapshot
    ? {
        ...EMPTY,
        source: { kind: "snapshot", snapshot_id: snapshot.id },
      }
    : EMPTY;
}

/** Read-only description of the snapshot a scan is opened for. */
function SnapshotSummary({ snapshot }: { snapshot: Snapshot }) {
  return (
    <Field>
      <FieldLabel>Bản mã nguồn</FieldLabel>
      <div
        className="rounded-md border p-3 text-sm"
        data-testid="snapshot-summary"
      >
        <p className="font-medium break-all">{snapshotName(snapshot)}</p>
        <p className="text-muted-foreground">
          {sourceKindLabel(snapshot.source_kind)} · {snapshot.file_count ?? "—"}{" "}
          tệp · {formatBytes(snapshot.size_bytes)} · SHA-256{" "}
          <span className="font-mono">{shortHash(snapshot.sha256)}</span>
        </p>
      </div>
      <FieldDescription>
        Quét lại đúng các byte này; không tải lại nguồn.
      </FieldDescription>
    </Field>
  );
}

// One page of the newest snapshots; an older one is scanned from the project's "Mã nguồn" tab.
const SNAPSHOT_CHOICES = 100;

/** The project's ready snapshots as a select, for the source choice "Bản mã nguồn đã có". */
function SnapshotPicker({
  projectId,
  value,
  error,
  disabled,
  onChange,
}: {
  projectId: string;
  value: string;
  error?: string;
  disabled: boolean;
  onChange: (id: string) => void;
}) {
  const snapshots = useSnapshots({ projectId, pageSize: SNAPSHOT_CHOICES });
  const ready = (snapshots.data?.items ?? []).filter(
    (item) => item.status === "ready",
  );
  const truncated = (snapshots.data?.total ?? 0) > SNAPSHOT_CHOICES;
  return (
    <Field data-invalid={Boolean(error)}>
      <FieldLabel htmlFor="scan-snapshot">Bản mã nguồn</FieldLabel>
      <Select value={value} disabled={disabled} onValueChange={onChange}>
        <SelectTrigger id="scan-snapshot" aria-invalid={Boolean(error)}>
          <SelectValue placeholder="Chọn một bản mã nguồn" />
        </SelectTrigger>
        <SelectContent>
          {ready.map((item) => (
            <SelectItem key={item.id} value={item.id}>
              {snapshotName(item)} · {shortHash(item.sha256)}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      {truncated && (
        <FieldDescription>
          Hiện {SNAPSHOT_CHOICES} bản mới nhất (dự án có{" "}
          {snapshots.data?.total.toLocaleString("vi-VN")} bản); bản cũ hơn quét
          từ tab Mã nguồn.
        </FieldDescription>
      )}
      {snapshots.isSuccess && ready.length === 0 && (
        <FieldDescription>
          Dự án chưa có bản mã nguồn sẵn sàng; tải lên ở tab Mã nguồn hoặc quét
          một gói npm hoặc commit GitHub trước.
        </FieldDescription>
      )}
      {snapshots.isError && (
        <FieldDescription>
          Không tải được danh sách bản mã nguồn.
        </FieldDescription>
      )}
      {error && (
        <FieldError id="scan-snapshot-error" errors={[{ message: error }]} />
      )}
    </Field>
  );
}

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
  snapshot,
  trigger,
  returnFocusTo,
  open: controlledOpen,
  onOpenChange,
}: {
  projectId: string;
  /** Profiles whose rule G9 needs Joern while no live worker has it (from the system check). */
  profilesWithoutJoern?: readonly string[];
  /** Scan this snapshot: the source fields give way to a read-only summary of it. */
  snapshot?: Snapshot;
  /** Replaces the default "Tạo scan" button; `null` renders none (the parent opens the dialog). */
  trigger?: ReactNode;
  /**
   * Without a trigger Radix has nowhere to put focus back on close; the parent names the control
   * that opened the dialog (read when the dialog closes, so a ref's current value).
   */
  returnFocusTo?: () => HTMLElement | null | undefined;
  /** Controlled state, for a parent that opens the dialog from elsewhere. */
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
}) {
  const [innerOpen, setInnerOpen] = useState(false);
  // Normal use offers the standard configurations; the others are one explicit tick away.
  const [showResearch, setShowResearch] = useState(false);
  const open = controlledOpen ?? innerOpen;
  const setOpen = (next: boolean) => {
    setInnerOpen(next);
    onOpenChange?.(next);
  };
  const navigate = useNavigate();
  const form = useForm<FormScanCreate>({
    resolver: zodResolver(createScanInputSchema),
    defaultValues: initialValues(snapshot),
  });
  const kind = useWatch({ control: form.control, name: "source.kind" });
  const profile = useWatch({ control: form.control, name: "profile" });
  const fields: {
    name: FieldPathByValue<FormScanCreate, string>;
    label: string;
    maxLength: number;
  }[] =
    kind === "snapshot"
      ? []
      : kind === "npm"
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
    setShowResearch(false);
    form.reset(initialValues(snapshot));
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
      {trigger !== null && (
        <DialogTrigger asChild>
          {trigger ?? <Button>Tạo scan</Button>}
        </DialogTrigger>
      )}
      {/* Long profile descriptions must not push the submit button off a short screen. */}
      <DialogContent
        className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-lg"
        onCloseAutoFocus={(event) => {
          const opener = returnFocusTo?.();
          // An opener that is gone (e.g. inside a dialog that has closed) leaves Radix's default.
          if (!opener?.isConnected) return;
          event.preventDefault();
          opener.focus();
        }}
      >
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
              {snapshot
                ? "Quét một bản mã nguồn dự án đã giữ bằng một profile đã ghim phiên bản công cụ và luật."
                : "Quét phiên bản npm, commit GitHub cố định hoặc một bản mã nguồn đã có bằng một profile đã ghim phiên bản công cụ và luật."}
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
                  {formProfiles(showResearch).map((id) => (
                    <SelectItem key={id} value={id}>
                      {SCAN_PROFILES[id].label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <ResearchProfilesToggle
                checked={showResearch}
                disabled={mutation.isPending}
                onChange={(checked) => {
                  setShowResearch(checked);
                  // Hiding them again leaves no hidden profile selected.
                  if (!checked && !isStandardProfile(profile))
                    form.setValue("profile", DEFAULT_PROFILE);
                }}
              />
              {showResearch && (
                <FieldDescription>{RESEARCH_PROFILES_NOTE}</FieldDescription>
              )}
              <FieldDescription>
                {SCAN_PROFILES[profile].description}
              </FieldDescription>
              {profile !== DEFAULT_PROFILE && (
                <Alert>
                  <AlertDescription>
                    {PROFILE_NOTES[profile] ?? KNOWN_LIMITATIONS_NOTE}
                  </AlertDescription>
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
            {snapshot ? (
              <SnapshotSummary snapshot={snapshot} />
            ) : (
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
                          : value === "snapshot"
                            ? { kind: "snapshot", snapshot_id: "" }
                            : {
                                kind: "github",
                                owner: "",
                                repo: "",
                                commit: "",
                              },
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
                    <SelectItem value="snapshot">Bản mã nguồn đã có</SelectItem>
                  </SelectContent>
                </Select>
              </Field>
            )}
            {!snapshot && kind === "snapshot" && (
              <Controller
                name="source.snapshot_id"
                control={form.control}
                render={({ field, fieldState }) => (
                  <SnapshotPicker
                    projectId={projectId}
                    value={field.value ?? ""}
                    error={fieldState.error?.message}
                    disabled={mutation.isPending}
                    onChange={field.onChange}
                  />
                )}
              />
            )}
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
