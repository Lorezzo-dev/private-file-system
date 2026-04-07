// preview.js

function openPreview(file) {

    const modal = document.getElementById("previewModal");
    const content = document.getElementById("previewContent");

    modal.style.display = "flex";
    content.innerHTML = "Loading...";

    fetch(`/preview/${file.id}`)
    .then(async res => {

        const type = res.headers.get("content-type");

        // IMAGE / PDF
        if (type && (type.includes("image") || type.includes("pdf"))) {

            const url = `/preview/${file.id}`;

            if (type.includes("pdf")) {
                content.innerHTML = `<iframe src="${url}" class="preview-frame"></iframe>`;
            } else {
                content.innerHTML = `
                    <div class="preview-center">
                        <img src="${url}" class="preview-img">
                    </div>
                `;
            }

            return;
        }

        const data = await res.json();
        if (data.type === "office") {
            content.innerHTML = `
                <iframe src="${data.url}" class="preview-frame"></iframe>
            `;
            return;
        }

        if (data.type === "text") {
content.innerHTML = `<pre><code>${escapeHtml(data.content)}</code></pre>`;
            return;
        }

        content.innerHTML = `
            <div class="preview-fallback">
                <h2>Preview not supported</h2>
                <a href="/download/${file.id}" class="preview-download-btn">
                    Download File
                </a>
            </div>
        `;
    });
}

function closePreview(){
    document.getElementById("previewModal").style.display = "none";
}

function escapeHtml(text){
    return text
        .replace(/&/g,"&amp;")
        .replace(/</g,"&lt;")
        .replace(/>/g,"&gt;");
}
