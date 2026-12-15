import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";

/**
 * Adds archived records to a list (they are hidden by default; the trash is never listed). Drawn
 * as a chip the height of a button, so it sits in a filter row beside them.
 */
export function IncludeArchivedToggle({
  id,
  label,
  checked,
  onChange,
}: {
  id: string;
  label: string;
  checked: boolean;
  onChange: (checked: boolean) => void;
}) {
  return (
    <div className="inline-flex h-8 items-center gap-2 rounded-lg border bg-background px-2.5 transition-colors has-data-checked:border-primary/40 has-data-checked:bg-primary/5 dark:bg-input/30">
      <Checkbox
        id={id}
        checked={checked}
        onCheckedChange={(value) => onChange(value === true)}
      />
      <Label htmlFor={id} className="text-sm font-normal whitespace-nowrap">
        {label}
      </Label>
    </div>
  );
}
