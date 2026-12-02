import { describe, expect, it, vi } from "vitest";
import { validateEmailAddress } from "../src/email-validation";

const valid = {
  is_valid_format: { value: true }, is_disposable_email: { value: false },
  is_mx_found: { value: true }, is_smtp_valid: { value: true },
  is_catchall_email: { value: false }, deliverability: "DELIVERABLE",
  quality_score: "0.92", autocorrect: ""
};

describe("Abstract email validation", () => {
  it("keeps the API key server-side and accepts deliverable email", async () => {
    const fetcher = vi.fn(async (input: RequestInfo | URL) => {
      const url = new URL(String(input));
      expect(url.hostname).toBe("emailvalidation.abstractapi.com");
      expect(url.searchParams.get("api_key")).toBe("secret-test");
      expect(url.searchParams.get("email")).toBe("person@example.com");
      return new Response(JSON.stringify(valid), { status: 200 });
    });
    const result = await validateEmailAddress("person@example.com", "secret-test", fetcher as any);
    expect(result.status).toBe("valid");
    expect(fetcher).toHaveBeenCalledTimes(1);
  });

  it("rejects disposable addresses", async () => {
    const fetcher = vi.fn(async () => new Response(JSON.stringify({ ...valid, is_disposable_email: { value: true } }), { status: 200 }));
    const result = await validateEmailAddress("person@example.com", "secret-test", fetcher as any);
    expect(result.status).toBe("invalid");
  });

  it("rejects undeliverable addresses", async () => {
    const fetcher = vi.fn(async () => new Response(JSON.stringify({ ...valid, deliverability: "UNDELIVERABLE" }), { status: 200 }));
    const result = await validateEmailAddress("person@example.com", "secret-test", fetcher as any);
    expect(result.status).toBe("invalid");
  });

  it("fails open with an explicit unavailable result when provider is down", async () => {
    const result = await validateEmailAddress("person@example.com", "secret-test", vi.fn(async () => new Response("down", { status: 503 })) as any);
    expect(result.status).toBe("unavailable");
  });

  it("does not call the provider without a key", async () => {
    const fetcher = vi.fn();
    const result = await validateEmailAddress("person@example.com", undefined, fetcher as any);
    expect(result.status).toBe("unavailable");
    expect(fetcher).not.toHaveBeenCalled();
  });
});
