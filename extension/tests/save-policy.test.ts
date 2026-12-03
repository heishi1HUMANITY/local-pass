import assert from "node:assert/strict";
import test from "node:test";
import {
  permitsGesture,
  permitsSaveSubmission,
  resolveSaveSubmission,
  type SubmissionAttributes,
} from "../src/content-save-policy.js";

const safe: SubmissionAttributes = {
  documentUrl: "https://example.com/signup", baseUrl: "https://example.com/base/",
  formAction: null, submitterAction: null, formMethod: null, submitterMethod: null,
  formTarget: null, submitterTarget: null, baseTarget: null, nativeDefaultPrevented: true,
};

test("resolves document action, base URLs, submitter overrides and same HTTPS origin", () => {
  assert.equal(resolveSaveSubmission(safe), "https://example.com/signup");
  // Empty/missing action resolves against documentUrl even when <base href> is cross-origin.
  assert.equal(
    resolveSaveSubmission({ ...safe, baseUrl: "https://other.example/dir/", formAction: "" }),
    "https://example.com/signup"
  );
  assert.equal(
    resolveSaveSubmission({ ...safe, baseUrl: "https://other.example/dir/", formAction: "https://other.example/x", submitterAction: "" }),
    "https://example.com/signup"
  );
  // Relative action resolves against <base href>.
  assert.equal(
    resolveSaveSubmission({ ...safe, formAction: "finish" }),
    "https://example.com/base/finish"
  );
  assert.equal(
    resolveSaveSubmission({ ...safe, formAction: "/account/finish" }),
    "https://example.com/account/finish"
  );
  assert.equal(permitsSaveSubmission({ ...safe, baseUrl: "https://other.example/", formAction: "finish" }), false);
  // Submitter formaction overrides form action in both directions.
  assert.equal(permitsSaveSubmission({ ...safe, formAction: "/ok", submitterAction: "https://other.example/" }), false);
  assert.equal(
    resolveSaveSubmission({ ...safe, baseUrl: "https://other.example/", formAction: "https://other.example/evil", submitterAction: "https://example.com/override" }),
    "https://example.com/override"
  );
  assert.equal(
    resolveSaveSubmission({ ...safe, formAction: "/old", submitterAction: "sub/new" }),
    "https://example.com/base/sub/new"
  );
  assert.equal(permitsSaveSubmission({ ...safe, documentUrl: "http://localhost/signup" }), false);
  assert.equal(permitsSaveSubmission({ ...safe, documentUrl: "http://127.0.0.1:8080/signup" }), false);
  assert.equal(permitsSaveSubmission({ ...safe, formAction: "https://user@example.com/" }), false);
});

test("rejects get, dialog, omitted native method and inherited or overridden non-self targets", () => {
  for (const method of ["get", "GET", "dialog", "DIALOG", "invalid", "", " post "]) {
    assert.equal(permitsSaveSubmission({ ...safe, formMethod: method, nativeDefaultPrevented: true }), false);
    assert.equal(permitsSaveSubmission({ ...safe, formMethod: method, nativeDefaultPrevented: false }), false);
  }
  // Submitter formmethod overrides form method in both directions.
  assert.equal(permitsSaveSubmission({ ...safe, formMethod: "post", submitterMethod: "get" }), false);
  assert.equal(permitsSaveSubmission({ ...safe, formMethod: "post", submitterMethod: "dialog" }), false);
  assert.equal(permitsSaveSubmission({ ...safe, formMethod: "get", submitterMethod: "post", nativeDefaultPrevented: false }), true);
  assert.equal(permitsSaveSubmission({ ...safe, formMethod: "dialog", submitterMethod: "POST", nativeDefaultPrevented: false }), true);
  assert.equal(permitsSaveSubmission({ ...safe, formMethod: "POST", formTarget: "_SELF" }), true);
  // Omitted method is rejected on native submission (defaults to GET) and allowed only when defaultPrevented.
  assert.equal(permitsSaveSubmission({ ...safe, formMethod: null, submitterMethod: null, nativeDefaultPrevented: false }), false);
  assert.equal(permitsSaveSubmission({ ...safe, formMethod: null, submitterMethod: null, nativeDefaultPrevented: true }), true);
  assert.equal(permitsSaveSubmission({ ...safe, formMethod: "post", nativeDefaultPrevented: false }), true);
  // Effective target precedence: submitter formtarget > form target > <base target>.
  assert.equal(permitsSaveSubmission({ ...safe, formTarget: " _self " }), false);
  assert.equal(permitsSaveSubmission({ ...safe, baseTarget: "_blank" }), false);
  assert.equal(permitsSaveSubmission({ ...safe, baseTarget: "namedFrame" }), false);
  assert.equal(permitsSaveSubmission({ ...safe, baseTarget: "_self" }), true);
  assert.equal(permitsSaveSubmission({ ...safe, baseTarget: "_blank", formTarget: "_self" }), true);
  assert.equal(permitsSaveSubmission({ ...safe, baseTarget: "_blank", submitterTarget: "_self" }), true);
  assert.equal(permitsSaveSubmission({ ...safe, formTarget: "_blank", submitterTarget: "_self" }), true);
  assert.equal(permitsSaveSubmission({ ...safe, formTarget: "_self", submitterTarget: "named" }), false);
  assert.equal(permitsSaveSubmission({ ...safe, formTarget: "_self", submitterTarget: "_blank" }), false);
  assert.equal(permitsSaveSubmission({ ...safe, formTarget: "_self", submitterTarget: "_top" }), false);
  assert.equal(permitsSaveSubmission({ ...safe, formTarget: "_self", submitterTarget: "_parent" }), false);
});

test("trusted submit needs a matching recent trusted user gesture", () => {
  const proof = { trustedSubmit: true, active: true, sameForm: true, matchingSubmitter: true, gestureAt: 100, now: 500 };
  assert.equal(permitsGesture(proof), true);
  assert.equal(permitsGesture({ ...proof, trustedSubmit: false }), false);
  assert.equal(permitsGesture({ ...proof, active: false }), false);
  assert.equal(permitsGesture({ ...proof, sameForm: false }), false);
  assert.equal(permitsGesture({ ...proof, matchingSubmitter: false }), false);
  assert.equal(permitsGesture({ ...proof, now: 2000 }), false);
  assert.equal(permitsGesture({ ...proof, now: 0 }), false);
});
