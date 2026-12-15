import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";

/** Adds archived records to a list (they are hidden by default; the trash is never listed). */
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
    <div className="flex items-center gap-2">
      <Checkbox
        id={id}
        checked={checked}
        onCheckedChange={(value) => onChange(value === true)}
      />
      <Label htmlFor={id} className="text-sm font-normal">
        {label}
      </Label>
    </div>
  );
}
