// Shows that the check is running, because it can take a few seconds
const form = document.getElementById("check");
const button = form.querySelector("button");

form.addEventListener("submit", () => {
  document.getElementById("problem").textContent = "";
  document.getElementById("wait").textContent = "Checking your domain. This can take up to half a minute.";
  button.disabled = true;
});

// Browsers can restore the page as it was when the visitor goes back
window.addEventListener("pageshow", () => {
  document.getElementById("wait").textContent = "";
  button.disabled = false;
});
