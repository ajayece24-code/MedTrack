document.addEventListener("DOMContentLoaded", function () {
    const viewport = document.getElementById("qr-reader-viewport");
    const input = document.getElementById("qr_input");
    const form = document.getElementById("qrScanForm");
    if (typeof Html5QrcodeScanner !== "undefined" && viewport) {
        try {
            const scanner = new Html5QrcodeScanner("qr-reader-viewport", { fps: 10, qrbox: 220 }, false);
            scanner.render(function (decodedText) {
                input.value = decodedText;
                scanner.clear().catch(function () {});
                form.submit();
            });
        } catch (err) {
            viewport.innerHTML = '<span class="text-muted small">Camera unavailable — use manual token entry below.</span>';
        }
    }
});
