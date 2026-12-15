import { Button } from "@/components/ui/button";
import {
  STATE_LABELS,
  type LifecycleState,
} from "@/features/data-management/types";

const STATES: LifecycleState[] = ["active", "archived", "trashed"];

/** "Đang dùng / Lưu trữ / Thùng rác": which records a list shows. */
export function StateFilter({
  value,
  onChange,
  label = "Trạng thái dữ liệu",
}: {
  value: LifecycleState;
  onChange: (state: LifecycleState) => void;
  label?: string;
}) {
  return (
    <div role="group" aria-label={label} className="flex flex-wrap gap-1">
      {STATES.map((state) => (
        <Button
          key={state}
          size="sm"
          variant={value === state ? "default" : "outline"}
          aria-pressed={value === state}
          onClick={() => onChange(state)}
        >
          {STATE_LABELS[state]}
        </Button>
      ))}
    </div>
  );
}
