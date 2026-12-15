import { useEffect, useState } from "react";
import { cn } from "@/lib/utils";

export interface SectionLink {
  id: string;
  label: string;
}

/**
 * The table of contents of a long page: links to the page's sections, sticky under the header.
 * Sections stay rendered (nothing is hidden behind it); the current one is highlighted.
 */
export function SectionNav({
  sections,
  label = "Mục trên trang",
}: {
  sections: SectionLink[];
  label?: string;
}) {
  const [current, setCurrent] = useState<string | undefined>(sections[0]?.id);

  useEffect(() => {
    if (typeof IntersectionObserver === "undefined") return;
    const targets = sections
      .map((section) => document.getElementById(section.id))
      .filter((el): el is HTMLElement => el !== null);
    // The callback only receives sections whose state changed: keep the set of sections inside the
    // band across calls and mark the topmost one, in page order.
    const inside = new Set<string>();
    const observer = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (entry.isIntersecting) inside.add(entry.target.id);
          else inside.delete(entry.target.id);
        }
        const top = sections.find((section) => inside.has(section.id));
        if (top) setCurrent(top.id);
      },
      { rootMargin: "-96px 0px -60% 0px" },
    );
    targets.forEach((target) => observer.observe(target));
    return () => observer.disconnect();
  }, [sections]);

  return (
    <nav
      aria-label={label}
      className="sticky top-14 z-[5] -mx-4 border-b bg-background/90 px-4 backdrop-blur supports-[backdrop-filter]:bg-background/75 md:-mx-6 md:px-6 lg:-mx-8 lg:px-8"
    >
      <ul className="-mb-px flex [scrollbar-width:none] gap-1 overflow-x-auto">
        {sections.map((section) => (
          <li key={section.id} className="shrink-0">
            <a
              href={`#${section.id}`}
              aria-current={current === section.id ? "location" : undefined}
              onClick={() => setCurrent(section.id)}
              className={cn(
                "inline-flex h-11 items-center border-b-2 border-transparent px-3 text-sm font-medium text-muted-foreground transition-colors hover:text-foreground focus-visible:outline-2 focus-visible:outline-ring",
                current === section.id && "border-primary text-foreground",
              )}
            >
              {section.label}
            </a>
          </li>
        ))}
      </ul>
    </nav>
  );
}
