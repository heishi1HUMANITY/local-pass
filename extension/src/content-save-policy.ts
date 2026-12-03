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

export function resolveSaveSubmission(input: SubmissionAttributes): string | null {
  try {
    const documentUrl = new URL(input.documentUrl);
    if (documentUrl.protocol !== "https:" || documentUrl.username || documentUrl.password || documentUrl.origin === "null") return null;
    const method = (input.submitterMethod ?? input.formMethod)?.toLowerCase();
    if (method === undefined ? !input.nativeDefaultPrevented : method !== "post") return null;
    const target = (input.submitterTarget ?? input.formTarget ?? input.baseTarget ?? "").toLowerCase();
    if (target !== "" && target !== "_self") return null;
    const action = input.submitterAction ?? input.formAction;
    const destination = action === null || action === "" ? new URL(documentUrl.href) : new URL(action, input.baseUrl);
    return destination.protocol === "https:" && destination.origin === documentUrl.origin &&
      destination.username === "" && destination.password === "" ? destination.href : null;
  } catch {
    return null;
  }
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
