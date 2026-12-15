import { Blob as NodeBlob, File as NodeFile } from "node:buffer";
import "@testing-library/jest-dom/vitest";
import { cleanup } from "@testing-library/react";
import { afterAll, afterEach, beforeAll, beforeEach } from "vitest";
import { resetDb } from "@/testing/mocks/db";
import { server } from "@test/support/server";

// jsdom lacks these browser APIs used by the theme provider, the sidebar and Radix.
// Node-environment tests (e.g. architecture.test.ts) have no window at all.
if (typeof window !== "undefined") {
  window.matchMedia ??= (query: string) =>
    ({
      matches: false,
      media: query,
      onchange: null,
      addEventListener: () => {},
      removeEventListener: () => {},
      addListener: () => {},
      removeListener: () => {},
      dispatchEvent: () => false,
    }) as MediaQueryList;
  globalThis.ResizeObserver ??= class {
    observe() {}
    unobserve() {}
    disconnect() {}
  };
  Element.prototype.scrollIntoView ??= () => {};
  Element.prototype.hasPointerCapture ??= () => false;
  Element.prototype.setPointerCapture ??= () => {};
  Element.prototype.releasePointerCapture ??= () => {};
  // jsdom defines scrollTo but only logs "Not implemented"; the router's scroll
  // restoration calls it on every navigation.
  window.scrollTo = () => {};
  await keepUploadBytes();
}

/**
 * Vitest copies a jsdom FormData into Node's FormData before Node's Request reads it, turning each
 * file into Node's Blob. Since Node 24.2x, Node's FormData then wraps that Blob with the global
 * File, which under jsdom is jsdom's: it cannot read a Node Blob and stores "[object Blob]" or
 * nothing, so every upload test posted an empty archive. Node's FormData now wraps such a Blob
 * with Node's own File first, keeping its bytes and type.
 */
async function keepUploadBytes() {
  const nodeFormData = (await new Response(new URLSearchParams()).formData())
    .constructor as typeof FormData;
  for (const method of ["append", "set"] as const) {
    const original = nodeFormData.prototype[method] as (
      this: FormData,
      ...args: unknown[]
    ) => void;
    Object.defineProperty(nodeFormData.prototype, method, {
      configurable: true,
      writable: true,
      value(this: FormData, name: string, value: unknown, filename?: string) {
        const kept =
          value instanceof NodeBlob && !(value instanceof NodeFile)
            ? new NodeFile([value], filename ?? "blob", { type: value.type })
            : value;
        if (filename === undefined) original.call(this, name, kept);
        else original.call(this, name, kept, filename);
      },
    });
  }
}

beforeAll(() => server.listen({ onUnhandledRequest: "error" }));
beforeEach(() => resetDb());
afterEach(() => {
  cleanup();
  server.resetHandlers();
});
afterAll(() => server.close());
