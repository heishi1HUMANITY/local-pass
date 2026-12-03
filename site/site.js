const form = document.querySelector("#demo-form");
form.addEventListener("submit", (event) => {
  event.preventDefault();
  document.querySelector("#demo-status").textContent =
    "Demo complete. Nothing was submitted.";
});
