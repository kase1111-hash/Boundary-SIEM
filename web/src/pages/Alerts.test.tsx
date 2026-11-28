import React from "react";
import { describe, expect, it } from "vitest";
import { renderToString } from "react-dom/server";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { Alert } from "../types/api";
import { AlertDetailPage, formatMitre, lifecycleFields } from "./Alerts";

// E2E round 3: the alert detail page never showed who acknowledged or
// resolved an alert, although the API key dialog says those actions record
// the analyst's name, and a MITRE mapping without a technique name rendered
// as "Credential Access — (T1110)".

const alertID = "6a1b67b7-f7eb-43b2-a8a0-65a10b9dadcb";

const resolved: Alert = {
  id: alertID,
  rule_id: "community-brute-force-login",
  rule_name: "Brute Force Login Attempts",
  severity: "high",
  status: "resolved",
  title: "Brute Force Login Attempts",
  description: "More than 20 failed logins from one source",
  created_at: "2026-11-28T00:51:26Z",
  updated_at: "2026-11-28T00:52:00Z",
  acked_at: "2026-11-28T00:51:40Z",
  acked_by: "alice (api-key-1)",
  resolved_at: "2026-11-28T00:52:00Z",
  resolved_by: "bob (api-key-2)",
  event_count: 25,
  mitre: {
    tactic_id: "TA0006",
    tactic_name: "Credential Access",
    technique_id: "T1110",
    technique_name: "",
  },
};

describe("formatMitre", () => {
  it("omits an empty technique name", () => {
    expect(formatMitre(resolved.mitre!)).toBe("Credential Access — T1110");
  });
  it("shows the technique name with its ID", () => {
    expect(
      formatMitre({ ...resolved.mitre!, technique_name: "Brute Force" }),
    ).toBe("Credential Access — Brute Force (T1110)");
  });
  it("handles a mapping with only a tactic", () => {
    expect(
      formatMitre({
        tactic_id: "TA0006",
        tactic_name: "Credential Access",
        technique_id: "",
        technique_name: "",
      }),
    ).toBe("Credential Access");
  });
});

describe("lifecycleFields", () => {
  it("lists who acknowledged and who resolved the alert", () => {
    const fields = lifecycleFields(resolved);
    expect(fields.map((f) => f.label)).toEqual(["Acknowledged", "Resolved"]);
    expect(fields[0].value).toContain("alice (api-key-1)");
    expect(fields[1].value).toContain("bob (api-key-2)");
  });
  it("is empty for a new alert", () => {
    expect(
      lifecycleFields({
        ...resolved,
        status: "new",
        acked_at: undefined,
        acked_by: undefined,
        resolved_at: undefined,
        resolved_by: undefined,
      }),
    ).toEqual([]);
  });
});

describe("AlertDetailPage", () => {
  it("shows the analysts and a clean MITRE line", () => {
    const client = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    client.setQueryData(["alert", alertID], resolved);
    const html = renderToString(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={[`/alerts/${alertID}`]}>
          <Routes>
            <Route path="/alerts/:id" element={<AlertDetailPage />} />
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );
    expect(html).toContain("alice (api-key-1)");
    expect(html).toContain("bob (api-key-2)");
    expect(html).toContain("Credential Access — T1110");
    expect(html).not.toContain("— (");
  });
});
