import assert from "node:assert/strict";
import test from "node:test";
import { permitsSaveSubmission, type SubmissionAttributes } from "../src/content-save-policy.js";

const safe: SubmissionAttributes = {
  documentUrl: "https://example.com/signup", baseUrl: "https://example.com/base/",
  formAction: null, submitterAction: null, formMethod: null, submitterMethod: null,
  formTarget: null, submitterTarget: null, baseTarget: null, nativeDefaultPrevented: true,
};

test("resolves document action, base URLs, submitter overrides and same HTTPS origin", () => {
  assert.equal(permitsSaveSubmission(safe), true);
  assert.equal(permitsSaveSubmission({ ...safe, baseUrl: "https://other.example/", formAction: "" }), true);
  assert.equal(permitsSaveSubmission({ ...safe, formAction: "finish" }), true);
  assert.equal(permitsSaveSubmission({ ...safe, baseUrl: "https://other.example/", formAction: "finish" }), false);
  assert.equal(permitsSaveSubmission({ ...safe, formAction: "/ok", submitterAction: "https://other.example/" }), false);
  assert.equal(permitsSaveSubmission({ ...safe, documentUrl: "http://localhost/signup" }), false);
  assert.equal(permitsSaveSubmission({ ...safe, formAction: "https://user@example.com/" }), false);
});

test("rejects get, dialog and inherited or overridden non-self targets", () => {
  for (const method of ["get", "dialog", "invalid", "", " post "]) assert.equal(permitsSaveSubmission({ ...safe, formMethod: method }), false);
  assert.equal(permitsSaveSubmission({ ...safe, formMethod: "post", submitterMethod: "get" }), false);
  assert.equal(permitsSaveSubmission({ ...safe, formMethod: "POST", formTarget: "_SELF" }), true);
  assert.equal(permitsSaveSubmission({ ...safe, nativeDefaultPrevented: false }), false);
  assert.equal(permitsSaveSubmission({ ...safe, formMethod: "post", nativeDefaultPrevented: false }), true);
  assert.equal(permitsSaveSubmission({ ...safe, formTarget: " _self " }), false);
  assert.equal(permitsSaveSubmission({ ...safe, baseTarget: "_blank" }), false);
  assert.equal(permitsSaveSubmission({ ...safe, formTarget: "_self", submitterTarget: "named" }), false);
});
