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
        "bg-destructive text-white hover:bg-destructive/90 focus-visible:ring-destructive/30 dark:bg-destructive/85 dark:hover:bg-destructive/75",
        className,
      )}
      {...props}
    />
  );
}
