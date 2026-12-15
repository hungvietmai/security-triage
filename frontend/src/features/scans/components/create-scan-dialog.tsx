import { zodResolver } from "@hookform/resolvers/zod";
import { useNavigate } from "@tanstack/react-router";
import { ScanSearchIcon } from "lucide-react";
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
import { cn } from "@/lib/utils";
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
        className="space-y-1 rounded-lg border bg-muted/30 p-3 text-sm"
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

/** A titled group of the form's fields. */
function FormSection({
  title,
  description,
  children,
}: {
  title: string;
  description: string;
  children: ReactNode;
}) {
  return (
    <section className="space-y-4">
      <div className="space-y-0.5">
        <h3 className="text-sm font-semibold">{title}</h3>
        <p className="text-xs text-muted-foreground">{description}</p>
      </div>
      {children}
    </section>
  );
}

// Long descriptions are folded to a few lines; the whole text stays in the page.
const FOLDED_LENGTH = 260;

/** What the chosen profile does, folded when long so the form stays readable. */
function ProfileDescription({ text }: { text: string }) {
  const [unfolded, setUnfolded] = useState(false);
  const long = text.length > FOLDED_LENGTH;
  return (
    <div className="rounded-lg bg-muted/50 px-3 py-2.5 text-xs leading-relaxed text-muted-foreground">
      <FieldDescription
        className={cn(
          "text-xs leading-relaxed",
          long && !unfolded && "line-clamp-4",
        )}
      >
        {text}
      </FieldDescription>
      {long && (
        <button
          type="button"
          aria-expanded={unfolded}
          onClick={() => setUnfolded((value) => !value)}
          className="mt-1 rounded-sm font-medium text-primary underline-offset-2 hover:underline"
        >
          {unfolded ? "Thu gọn mô tả" : "Xem đầy đủ mô tả"}
        </button>
      )}
    </div>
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
    placeholder: string;
    /** Said under the field until it holds an error. */
    hint?: string;
    /** Takes the whole row of the two-column grid. */
    wide?: boolean;
  }[] =
    kind === "snapshot"
      ? []
      : kind === "npm"
        ? [
            {
              name: "source.package",
              label: "Tên npm",
              maxLength: 214,
              placeholder: "express hoặc @scope/package",
            },
            {
              name: "source.version",
              label: "Phiên bản",
              maxLength: 256,
              placeholder: "1.2.3",
              hint: "Bản cố định, không dùng khoảng như ^1.2.3.",
            },
          ]
        : [
            {
              name: "source.owner",
              label: "Owner GitHub",
              maxLength: 39,
              placeholder: "owner",
            },
            {
              name: "source.repo",
              label: "Repo GitHub",
              maxLength: 100,
              placeholder: "repo",
            },
            {
              name: "source.commit",
              label: "Commit",
              maxLength: 40,
              placeholder: "40 ký tự hex",
              hint: "Mã đầy đủ của một commit cố định, không dùng tên nhánh hay tag.",
              wide: true,
            },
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
      {/* Long profile descriptions must not push the submit button off a short screen: the
          body scrolls between a fixed header and footer. */}
      <DialogContent
        className="flex max-h-[calc(100dvh-2rem)] flex-col gap-0 overflow-hidden p-0 sm:max-w-xl"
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
          className="flex min-h-0 flex-1 flex-col"
          onSubmit={form.handleSubmit((data) => {
            form.clearErrors();
            mutation.mutate({ projectId, data });
          })}
        >
          <DialogHeader className="flex-row items-start gap-3 border-b py-4 pr-12 pl-5 sm:pl-6">
            <span
              aria-hidden
              className="flex size-9 shrink-0 items-center justify-center rounded-lg bg-primary/10 text-primary"
            >
              <ScanSearchIcon className="size-4.5" />
            </span>
            <div className="min-w-0 space-y-1">
              <DialogTitle className="text-lg leading-snug font-semibold">
                Tạo scan mới
              </DialogTitle>
              <DialogDescription className="leading-relaxed">
                {snapshot
                  ? "Quét một bản mã nguồn dự án đã giữ bằng một profile đã ghim phiên bản công cụ và luật."
                  : "Quét phiên bản npm, commit GitHub cố định hoặc một bản mã nguồn đã có bằng một profile đã ghim phiên bản công cụ và luật."}
              </DialogDescription>
            </div>
          </DialogHeader>
          <div className="min-h-0 flex-1 overflow-y-auto px-5 py-5 sm:px-6">
            <FieldGroup className="gap-7">
              <FormSection
                title="Cấu hình phân tích"
                description="Công cụ, luật và chính sách lọc của lượt quét; cấu hình mặc định đứng đầu danh sách."
              >
                <Field>
                  <FieldLabel htmlFor="scan-profile">Profile</FieldLabel>
                  <Select
                    value={profile}
                    disabled={mutation.isPending}
                    onValueChange={(value) =>
                      form.setValue("profile", value as FormProfile)
                    }
                  >
                    <SelectTrigger id="scan-profile" className="w-full">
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
                    <FieldDescription>
                      {RESEARCH_PROFILES_NOTE}
                    </FieldDescription>
                  )}
                  <ProfileDescription
                    key={profile}
                    text={SCAN_PROFILES[profile].description}
                  />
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
                        Worker hiện không có Joern: lượt quét này vẫn chạy và
                        hoàn tất, nhưng bước joern-confirm sẽ thất bại và quy
                        tắc G9 không lọc gì. Kết quả sẽ không có xác nhận nào
                        của Joern.
                      </AlertDescription>
                    </Alert>
                  )}
                </Field>
              </FormSection>
              <FormSection
                title="Mã nguồn cần quét"
                description={
                  snapshot
                    ? "Bản mã nguồn đã lưu của dự án, có SHA-256."
                    : "Gói npm hay commit GitHub cố định được tải về và lưu thành một bản mã nguồn; hoặc chọn một bản đã có."
                }
              >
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
                      <SelectTrigger id="scan-source" className="w-full">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="npm">npm</SelectItem>
                        <SelectItem value="github">GitHub</SelectItem>
                        <SelectItem value="snapshot">
                          Bản mã nguồn đã có
                        </SelectItem>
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
                {fields.length > 0 && (
                  <div className="grid gap-x-4 gap-y-5 sm:grid-cols-2">
                    {fields.map(
                      ({ name, label, maxLength, placeholder, hint, wide }) => (
                        <Controller
                          key={name}
                          name={name}
                          control={form.control}
                          render={({ field, fieldState }) => (
                            <Field
                              data-invalid={fieldState.invalid}
                              className={cn(wide && "sm:col-span-2")}
                            >
                              <FieldLabel htmlFor={`scan-${name}`}>
                                {label}
                              </FieldLabel>
                              <Input
                                {...field}
                                id={`scan-${name}`}
                                value={field.value ?? ""}
                                maxLength={maxLength}
                                placeholder={placeholder}
                                autoComplete="off"
                                spellCheck={false}
                                className={cn(
                                  name === "source.commit" &&
                                    "font-mono placeholder:font-sans",
                                )}
                                disabled={mutation.isPending}
                                aria-invalid={fieldState.invalid}
                                aria-describedby={
                                  fieldState.invalid
                                    ? `scan-${name}-error`
                                    : undefined
                                }
                              />
                              {fieldState.invalid ? (
                                <FieldError
                                  id={`scan-${name}-error`}
                                  errors={[fieldState.error]}
                                />
                              ) : (
                                hint && (
                                  <FieldDescription>{hint}</FieldDescription>
                                )
                              )}
                            </Field>
                          )}
                        />
                      ),
                    )}
                  </div>
                )}
              </FormSection>
              {mutation.error && (
                <Alert variant="destructive">
                  <AlertDescription>
                    {submitErrorMessage(mutation.error)}
                  </AlertDescription>
                </Alert>
              )}
            </FieldGroup>
          </div>
          <DialogFooter className="mx-0 mb-0 shrink-0 px-5 py-3.5 sm:px-6">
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
