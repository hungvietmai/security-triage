import { dataHandlers } from "@/testing/mocks/handlers/data";
import { healthHandlers } from "@/testing/mocks/handlers/health";
import { listsHandlers } from "@/testing/mocks/handlers/lists";
import { policyHandlers } from "@/testing/mocks/handlers/policy";
import { projectsHandlers } from "@/testing/mocks/handlers/projects";
import { reviewsHandlers } from "@/testing/mocks/handlers/reviews";
import { scansHandlers } from "@/testing/mocks/handlers/scans";
import { sourcesHandlers } from "@/testing/mocks/handlers/sources";

export const handlers = [
  // Before scansHandlers: it takes snapshot-source scans and lets the rest fall through.
  ...sourcesHandlers,
  ...projectsHandlers,
  ...healthHandlers,
  ...scansHandlers,
  ...policyHandlers,
  ...listsHandlers,
  ...reviewsHandlers,
  ...dataHandlers,
];
