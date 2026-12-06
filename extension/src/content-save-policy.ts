import { extractCanonicalOrigin } from "./shared/origin.js";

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
    const docOrigin = extractCanonicalOrigin(input.documentUrl, { allowDevLocalhost: false });
    if (!docOrigin.ok || docOrigin.scheme !== "https") return null;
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
    const destOrigin = extractCanonicalOrigin(destination.href, { allowDevLocalhost: false });
    if (!destOrigin.ok || destOrigin.scheme !== "https" || destOrigin.origin !== docOrigin.origin) {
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
