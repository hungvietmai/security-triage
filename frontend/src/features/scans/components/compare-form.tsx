import { zodResolver } from "@hookform/resolvers/zod";
import { GitCompareArrowsIcon } from "lucide-react";
import { Controller, useForm } from "react-hook-form";
import { z } from "zod";
import { Button } from "@/components/ui/button";
import {
  Field,
  FieldDescription,
  FieldError,
  FieldLabel,
} from "@/components/ui/field";
import { Input } from "@/components/ui/input";

const compareSchema = z.object({
  baselineId: z.uuid("Nhập mã (UUID) của một lượt quét."),
});

/** Asks for the baseline scan to compare this scan with (same snapshot, both finished). */
export function CompareForm({
  onCompare,
}: {
  onCompare: (baselineId: string) => void;
}) {
  const form = useForm<z.infer<typeof compareSchema>>({
    resolver: zodResolver(compareSchema),
    defaultValues: { baselineId: "" },
  });
  return (
    <form
      noValidate
      aria-label="So sánh với lượt quét khác"
      onSubmit={form.handleSubmit((values) =>
        onCompare(values.baselineId.trim()),
      )}
    >
      <Controller
        name="baselineId"
        control={form.control}
        render={({ field, fieldState }) => (
          <Field data-invalid={fieldState.invalid} className="max-w-2xl">
            <FieldLabel htmlFor="compare-baseline">Mã lượt quét mốc</FieldLabel>
            <div className="flex flex-col gap-2 sm:flex-row">
              <Input
                {...field}
                id="compare-baseline"
                autoComplete="off"
                spellCheck={false}
                className="font-mono text-[13px] sm:flex-1"
                placeholder="UUID của lượt quét cùng snapshot"
                aria-invalid={fieldState.invalid}
              />
              <Button type="submit" className="self-start">
                <GitCompareArrowsIcon data-icon="inline-start" />
                So sánh
              </Button>
            </div>
            <FieldDescription>
              Hai lượt phải đọc cùng snapshot và đã kết thúc.
            </FieldDescription>
            {fieldState.invalid && <FieldError errors={[fieldState.error]} />}
          </Field>
        )}
      />
    </form>
  );
}
