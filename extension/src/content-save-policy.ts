/** Minimal DOM-only HTTPS origin extractor; Background WASM performs authoritative validation. */
export function domHttpsOrigin(rawUrl: string): string | null {
  try {
    const trimmed = rawUrl.trim();
    const schemeSep = trimmed.indexOf("://");
    if (schemeSep === -1) return null;
    const afterScheme = trimmed.slice(schemeSep + 3);
    const authorityEnd = afterScheme.search(/[/?#\\]/);
    const authority = authorityEnd === -1 ? afterScheme : afterScheme.slice(0, authorityEnd);
    if (authority.includes("@")) return null;
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "https:" || parsed.username || parsed.password || parsed.port === "0") {
      return null;
    }
    const host = parsed.hostname.toLowerCase();
    if (!host || host.endsWith(".")) return null;
    return parsed.port ? `https://${host}:${parsed.port}` : `https://${host}`;
  } catch {
    return null;
  }
}

/** Attribute values collected from the armed form and submitter using DOM prototypes. */
export interface SubmissionAttributes {
  documentUrl: string;
  baseUrl: string;
  formAction: string | null;
  submitterAction: string | null;
  formMethod: string | null;
  submitterMethod: string | null;
  formTarget: string | null;
  submitterTarget: string | null;
  baseTarget: string | null;
  nativeDefaultPrevented: boolean;
}

export type GenerationSubmissionAttributes = Omit<SubmissionAttributes, "nativeDefaultPrevented">;

function resolveDestinationWithPolicy(
  input: Omit<SubmissionAttributes, "nativeDefaultPrevented">,
  allowOmittedMethod: boolean,
  nativeDefaultPrevented: boolean
): string | null {
  try {
    const docOrigin = domHttpsOrigin(input.documentUrl);
    if (!docOrigin) return null;
    const documentUrl = new URL(input.documentUrl);
    const method = (input.submitterMethod ?? input.formMethod)?.toLowerCase();
    if (allowOmittedMethod) {
      if (method === undefined ? !nativeDefaultPrevented : method !== "post") return null;
    } else {
      if (method !== "post") return null;
    }
    const target = (input.submitterTarget ?? input.formTarget ?? input.baseTarget ?? "").toLowerCase();
    if (target !== "" && target !== "_self") return null;
    const action = input.submitterAction ?? input.formAction;
    const destination = action === null || action === "" ? new URL(documentUrl.href) : new URL(action, input.baseUrl);
    const destOrigin = domHttpsOrigin(destination.href);
    if (!destOrigin || destOrigin !== docOrigin) {
      return null;
    }
    return destination.href;
  } catch {
    return null;
  }
}

export function resolveSaveSubmission(input: SubmissionAttributes): string | null {
  return resolveDestinationWithPolicy(input, true, input.nativeDefaultPrevented);
}

export function resolveGenerationSubmission(input: GenerationSubmissionAttributes): string | null {
  return resolveDestinationWithPolicy(input, false, false);
}

export function permitsSaveSubmission(input: SubmissionAttributes): boolean {
  return resolveSaveSubmission(input) !== null;
}

/** A trusted submit event is insufficient without a matching trusted click or Enter key. */
export function permitsGesture(proof: {
  trustedSubmit: boolean; active: boolean; sameForm: boolean; matchingSubmitter: boolean;
  gestureAt: number; now: number;
}): boolean {
  return proof.trustedSubmit && proof.active && proof.sameForm && proof.matchingSubmitter &&
    proof.now >= proof.gestureAt && proof.now - proof.gestureAt <= 500;
}
