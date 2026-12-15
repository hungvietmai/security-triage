import { http, HttpResponse } from "msw";
import { env } from "@/config/env";
import { projectLifecycleOf, shown } from "@/testing/mocks/data-state";
import { db, makeProject } from "@/testing/mocks/db";
import type { Schemas } from "@/types/api";

export const projectsHandlers = [
  http.get(`${env.API_URL}/projects`, ({ request }) => {
    const url = new URL(request.url);
    const limit = Number(url.searchParams.get("limit") ?? 20);
    const offset = Number(url.searchParams.get("offset") ?? 0);
    // As the API: projects in use by default, else the archived ones or the trash.
    const state = url.searchParams.get("state") ?? "active";
    const includeArchived = url.searchParams.get("include_archived") === "true";
    const listed = db.projects.filter((project) => {
      const lifecycle = projectLifecycleOf(project);
      return state === "active"
        ? shown(lifecycle, includeArchived)
        : lifecycle.state === state;
    });
    const page: Schemas["ProjectPage"] = {
      items: listed.slice(offset, offset + limit),
      total: listed.length,
      limit,
      offset,
    };
    return HttpResponse.json(page);
  }),

  http.get(`${env.API_URL}/projects/:projectId`, ({ params }) => {
    const project = db.projects.find((item) => item.id === params.projectId);
    return project
      ? HttpResponse.json(project)
      : HttpResponse.json({ detail: "Project not found" }, { status: 404 });
  }),

  http.post(`${env.API_URL}/projects`, async ({ request }) => {
    const body = (await request.json()) as Schemas["ProjectCreate"];
    const project = makeProject({
      name: body.name.trim(),
      description: body.description ?? null,
      created_at: new Date().toISOString(),
    });
    db.projects.unshift(project);
    return HttpResponse.json(project, { status: 201 });
  }),
];
