import { zodResolver } from "@hookform/resolvers/zod";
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
      className="flex flex-wrap items-end gap-2"
      onSubmit={form.handleSubmit((values) =>
        onCompare(values.baselineId.trim()),
      )}
    >
      <Controller
        name="baselineId"
        control={form.control}
        render={({ field, fieldState }) => (
          <Field data-invalid={fieldState.invalid} className="w-96">
            <FieldLabel htmlFor="compare-baseline">Mã lượt quét mốc</FieldLabel>
            <Input
              {...field}
              id="compare-baseline"
              autoComplete="off"
              placeholder="UUID của lượt quét cùng snapshot"
              aria-invalid={fieldState.invalid}
            />
            <FieldDescription>
              Hai lượt phải đọc cùng snapshot và đã kết thúc.
            </FieldDescription>
            {fieldState.invalid && <FieldError errors={[fieldState.error]} />}
          </Field>
        )}
      />
      <Button type="submit">So sánh</Button>
    </form>
  );
}
