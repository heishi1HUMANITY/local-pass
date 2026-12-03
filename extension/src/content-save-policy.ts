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

export function permitsSaveSubmission(input: SubmissionAttributes): boolean {
  try {
    const documentUrl = new URL(input.documentUrl);
    if (documentUrl.protocol !== "https:" || documentUrl.username || documentUrl.password || documentUrl.origin === "null") return false;
    const method = (input.submitterMethod ?? input.formMethod)?.toLowerCase();
    if (method === undefined ? !input.nativeDefaultPrevented : method !== "post") return false;
    const target = (input.submitterTarget ?? input.formTarget ?? input.baseTarget ?? "").toLowerCase();
    if (target !== "" && target !== "_self") return false;
    const action = input.submitterAction ?? input.formAction;
    const destination = action === null || action === "" ? new URL(documentUrl.href) : new URL(action, input.baseUrl);
    return destination.protocol === "https:" && destination.origin === documentUrl.origin &&
      destination.username === "" && destination.password === "";
  } catch {
    return false;
  }
}
