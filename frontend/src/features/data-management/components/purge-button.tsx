import type { ComponentProps } from "react";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

/**
 * The button of a permanent deletion: the only solid red button of the interface, so it never
 * looks like the reversible actions (archive, restore) or the move to the trash beside it.
 */
export function PurgeButton({
  className,
  ...props
}: Omit<ComponentProps<typeof Button>, "variant">) {
  return (
    <Button
      variant="destructive"
      className={cn(
        // A deeper red than the destructive token, so the white label keeps its contrast in both
        // themes (the dark theme's destructive red is light).
        "bg-[oklch(0.52_0.2_27)] text-white hover:bg-[oklch(0.47_0.19_27)] focus-visible:ring-destructive/30 dark:bg-[oklch(0.52_0.2_27)] dark:hover:bg-[oklch(0.47_0.19_27)]",
        className,
      )}
      {...props}
    />
  );
}
