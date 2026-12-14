import { http, HttpResponse } from "msw";
import { env } from "@/config/env";
import { policyDb } from "@/testing/mocks/policy-data";

const NO_POLICY =
  "This scan's profile names no safety policy; no policy summary or dossier was stored";

export const policyHandlers = [
  http.get(`${env.API_URL}/scans/:scanId/policy`, ({ params }) => {
    const scanId = String(params.scanId);
    policyDb.policyRequests.push(scanId);
    const policy = policyDb.policies[scanId];
    return policy
      ? HttpResponse.json(policy)
      : HttpResponse.json({ detail: NO_POLICY }, { status: 404 });
  }),
  http.get(
    `${env.API_URL}/scans/:scanId/units/:unitId/dossier`,
    ({ params }) => {
      if (!policyDb.policies[String(params.scanId)])
        return HttpResponse.json({ detail: NO_POLICY }, { status: 404 });
      const dossier = policyDb.dossiers[String(params.unitId)];
      return dossier
        ? HttpResponse.json(dossier)
        : HttpResponse.json(
            { detail: "No evidence dossier was stored for this unit" },
            { status: 404 },
          );
    },
  ),
];
