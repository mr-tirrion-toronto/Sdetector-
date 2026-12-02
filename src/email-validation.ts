export type EmailValidationResult =
  | { status: "valid"; deliverability: string; disposable: boolean; catchAll: boolean; qualityScore: number | null; suggestion: string | null }
  | { status: "invalid"; reason: string }
  | { status: "unavailable"; reason: string };

type FetchLike = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

function flag(value: unknown): boolean {
  return value === true || (typeof value === "object" && value !== null && (value as { value?: unknown }).value === true);
}

export async function validateEmailAddress(
  email: string,
  apiKey: string | undefined,
  fetcher: FetchLike = fetch
): Promise<EmailValidationResult> {
  if (!apiKey) return { status: "unavailable", reason: "Email validation provider is not configured." };
  const endpoint = new URL("https://emailvalidation.abstractapi.com/v1/");
  endpoint.searchParams.set("api_key", apiKey);
  endpoint.searchParams.set("email", email);
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 3500);
  try {
    const response = await fetcher(endpoint, { method: "GET", headers: { accept: "application/json" }, signal: controller.signal, redirect: "error" });
    if (!response.ok) return { status: "unavailable", reason: "Email validation provider returned HTTP " + response.status + "." };
    const raw = await response.text();
    if (new TextEncoder().encode(raw).byteLength > 32 * 1024) return { status: "unavailable", reason: "Email validation response exceeded the size limit." };
    const data = JSON.parse(raw) as Record<string, any>;
    if (!flag(data.is_valid_format)) return { status: "invalid", reason: "The email address format is invalid." };
    if (flag(data.is_disposable_email)) return { status: "invalid", reason: "Disposable email addresses are not accepted." };
    if (data.deliverability === "UNDELIVERABLE" || data.is_mx_found?.value === false || data.is_smtp_valid?.value === false) {
      return { status: "invalid", reason: "This email address does not appear deliverable. Check the spelling and try again." };
    }
    if (!["DELIVERABLE", "RISKY", "UNKNOWN"].includes(String(data.deliverability))) {
      return { status: "unavailable", reason: "Email validation returned an inconclusive result." };
    }
    const quality = Number(data.quality_score);
    return {
      status: "valid",
      deliverability: String(data.deliverability),
      disposable: flag(data.is_disposable_email),
      catchAll: flag(data.is_catchall_email),
      qualityScore: Number.isFinite(quality) ? quality : null,
      suggestion: typeof data.autocorrect === "string" && data.autocorrect ? data.autocorrect.slice(0, 254) : null
    };
  } catch (error) {
    return { status: "unavailable", reason: error instanceof Error && error.name === "AbortError" ? "Email validation timed out." : "Email validation provider could not be reached." };
  } finally {
    clearTimeout(timeout);
  }
}
