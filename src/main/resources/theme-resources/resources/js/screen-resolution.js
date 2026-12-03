// The screen-size step's page submits itself: screen-resolution.ftl loads this file.
// It is a file, and not a script written in the page, so a realm whose Content Security
// Policy allows scripts from its own origin only still runs it.
(function () {
    document.getElementById("screenRes").value = window.screen.width + "x" + window.screen.height;
    document.getElementById("kc-screen-resolution-form").submit();
})();
