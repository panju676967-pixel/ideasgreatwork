document.addEventListener("DOMContentLoaded", async () => {
    const statusElem = document.getElementById("system-status");
    if (!statusElem) return;

    try {
        const response = await fetch("/health");
        if (response.ok) {
            const data = await response.json();
            statusElem.textContent = `Online (${data.status}). Engine: ${data.details.engine}, DB: ${data.database}`;
            statusElem.style.color = "var(--success)";
        } else {
            statusElem.textContent = `Service reported error code: ${response.status}`;
            statusElem.style.color = "#b3261e";
        }
    } catch (err) {
        statusElem.textContent = "Unable to reach backend API.";
        statusElem.style.color = "#b3261e";
    }
});
