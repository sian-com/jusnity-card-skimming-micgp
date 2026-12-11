// lab checkout form handler (demo only / fictional data only)
(function () {
  "use strict";
  var form = document.getElementById("checkout-form");
  var result = document.getElementById("checkout-result");
  if (!form || !result) {
    return;
  }
  form.addEventListener("submit", function (ev) {
    ev.preventDefault();
    var payload = {
      card_number: form.elements.card_number.value,
      exp_month: form.elements.exp_month.value,
      exp_year: form.elements.exp_year.value,
      cvc: form.elements.cvc.value,
      amount: 1980
    };
    fetch("/api/checkout", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      credentials: "same-origin"
    })
      .then(function (r) { return r.json(); })
      .then(function (j) {
        result.textContent = j.status === "accepted"
          ? "決済を受け付けました（カード末尾 " + j.last4 + "）"
          : "決済できませんでした";
      })
      .catch(function () {
        result.textContent = "通信エラーが起きました";
      });
  });
})();
