fetch("/v1/session").then(function (response) {
  if (!response.ok) return null;
  return response.json();
}).then(function (session) {
  if (!session) return;
  document.getElementById("session").textContent =
    "Signed in as " + session.subject + ". This page does not decrypt.";
});
