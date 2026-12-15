import { zodResolver } from "@hookform/resolvers/zod";
import { useNavigate } from "@tanstack/react-router";
import { FolderPlusIcon, Loader2Icon, PlusIcon } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Controller, useForm, useWatch } from "react-hook-form";
import { toast } from "sonner";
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
import { Textarea } from "@/components/ui/textarea";
import { paths } from "@/config/paths";
import {
  createProjectInputSchema,
  useCreateProject,
  type CreateProjectInput,
} from "@/features/projects/api/create-project";
import {
  PROJECT_DESCRIPTION_MAX,
  PROJECT_NAME_MAX,
} from "@/features/projects/types";

const EMPTY: CreateProjectInput = { name: "", description: "" };

export function CreateProjectDialog({
  trigger,
}: {
  /** Custom trigger element; defaults to a "Tạo dự án" button. */
  trigger?: ReactNode;
}) {
  const [open, setOpen] = useState(false);
  const navigate = useNavigate();
  const form = useForm<CreateProjectInput>({
    resolver: zodResolver(createProjectInputSchema),
    defaultValues: EMPTY,
  });
  const description = useWatch({ control: form.control, name: "description" });
  const createProject = useCreateProject({
    mutationConfig: {
      // The error is rendered inside the dialog, not as a global toast.
      meta: { handlesError: true },
      onSuccess: (project) => {
        toast.success(`Đã tạo dự án “${project.name}”.`);
        close();
        void navigate({
          to: paths.project.path,
          params: { projectId: project.id },
        });
      },
    },
  });

  function close() {
    setOpen(false);
    form.reset(EMPTY);
    createProject.reset();
  }

  function onOpenChange(next: boolean) {
    if (createProject.isPending) return;
    if (next) setOpen(true);
    else close();
  }

  const onSubmit = form.handleSubmit((values) => createProject.mutate(values));

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogTrigger asChild>
        {trigger ?? (
          <Button>
            <PlusIcon data-icon="inline-start" />
            Tạo dự án
          </Button>
        )}
      </DialogTrigger>
      <DialogContent className="flex max-h-[calc(100dvh-2rem)] flex-col gap-0 overflow-hidden p-0 sm:max-w-lg">
        <form
          onSubmit={onSubmit}
          noValidate
          className="flex min-h-0 flex-1 flex-col"
        >
          <DialogHeader className="flex-row items-start gap-3 border-b py-4 pr-12 pl-5 sm:pl-6">
            <span
              aria-hidden
              className="flex size-9 shrink-0 items-center justify-center rounded-lg bg-primary/10 text-primary"
            >
              <FolderPlusIcon className="size-4.5" />
            </span>
            <div className="min-w-0 space-y-1">
              <DialogTitle className="text-lg leading-snug font-semibold">
                Tạo dự án mới
              </DialogTitle>
              <DialogDescription>
                Dự án gom các bản mã nguồn, lượt quét và cảnh báo cần thẩm định.
              </DialogDescription>
            </div>
          </DialogHeader>
          <div className="min-h-0 flex-1 overflow-y-auto px-5 py-5 sm:px-6">
            <FieldGroup>
              <Controller
                name="name"
                control={form.control}
                render={({ field, fieldState }) => (
                  <Field data-invalid={fieldState.invalid}>
                    <FieldLabel htmlFor="project-name">Tên dự án</FieldLabel>
                    <Input
                      {...field}
                      id="project-name"
                      autoFocus
                      autoComplete="off"
                      maxLength={PROJECT_NAME_MAX}
                      placeholder="Ví dụ: Python command injection"
                      aria-invalid={fieldState.invalid}
                    />
                    {fieldState.invalid ? (
                      <FieldError errors={[fieldState.error]} />
                    ) : (
                      <FieldDescription>
                        Hiện trong danh sách dự án và trên mọi lượt quét của dự
                        án; tối đa {PROJECT_NAME_MAX} ký tự.
                      </FieldDescription>
                    )}
                  </Field>
                )}
              />
              <Controller
                name="description"
                control={form.control}
                render={({ field, fieldState }) => (
                  <Field data-invalid={fieldState.invalid}>
                    <div className="flex items-baseline justify-between gap-3">
                      <FieldLabel htmlFor="project-description">
                        Mô tả{" "}
                        <span className="font-normal text-muted-foreground">
                          (tùy chọn)
                        </span>
                      </FieldLabel>
                      <span className="text-xs text-muted-foreground tabular-nums">
                        {description.length}/{PROJECT_DESCRIPTION_MAX}
                      </span>
                    </div>
                    <Textarea
                      {...field}
                      id="project-description"
                      rows={4}
                      maxLength={PROJECT_DESCRIPTION_MAX}
                      placeholder="Phạm vi mã nguồn và mục tiêu đánh giá…"
                      aria-invalid={fieldState.invalid}
                    />
                    <FieldDescription>
                      Nguồn, phạm vi và mục tiêu đánh giá, để người rà sau hiểu
                      dự án gom gì.
                    </FieldDescription>
                    {fieldState.invalid && (
                      <FieldError errors={[fieldState.error]} />
                    )}
                  </Field>
                )}
              />
              {createProject.error && (
                <Alert variant="destructive">
                  <AlertDescription>
                    {createProject.error.message}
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
                disabled={createProject.isPending}
              >
                Hủy
              </Button>
            </DialogClose>
            <Button type="submit" disabled={createProject.isPending}>
              {createProject.isPending && (
                <Loader2Icon
                  data-icon="inline-start"
                  className="animate-spin"
                />
              )}
              Tạo dự án
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
