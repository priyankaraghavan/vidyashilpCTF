// Debug helper (remove before launch!)
(function () {
  var c = [70,76,65,71,123,99,48,110,115,48,108,51,95,119,104,49,115,112,51,114,115,125];
  console.log("%cPsst... you found the developer console! 👀", "color:#3cf29a;font-size:16px;font-weight:bold");
  console.log("Here's your flag: " + String.fromCharCode.apply(null, c));
})();
