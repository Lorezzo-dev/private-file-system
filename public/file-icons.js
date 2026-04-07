function getFileIcon(filename) {

    if (!filename) return "📄";

    const ext = filename.split(".").pop().toLowerCase();

    const imageTypes = [
        "jpg","jpeg","png","gif","webp","bmp","tiff","svg"
    ];

    const videoTypes = [
        "mp4","webm","avi","mov","mkv"
    ];

    const audioTypes = [
        "mp3","wav","ogg","aac","flac"
    ];

    const codeTypes = [
        "js","html","css","json","xml","py","java","cpp","c","php","sql","ts"
    ];

    const wordTypes = [
        "doc","docx"
    ];

    const excelTypes = [
        "xls","xlsx","csv"
    ];

    const powerpointTypes = [
        "ppt","pptx"
    ];

    const zipTypes = [
        "zip","rar","7z","tar","gz"
    ];

    if (imageTypes.includes(ext)) return '<i class="fa-solid fa-image"></i>';
    if (videoTypes.includes(ext)) return '<i class="fa-solid fa-video"></i>';
    if (audioTypes.includes(ext)) return '<i class="fa-solid fa-music"></i>';
    if (codeTypes.includes(ext)) return '<i class="fa-solid fa-code"></i>';
    if (wordTypes.includes(ext)) return '<i class="fa-solid fa-file-word"></i>';
    if (excelTypes.includes(ext)) return '<i class="fa-solid fa-file-excel"></i>';
    if (powerpointTypes.includes(ext)) return '<i class="fa-solid fa-file-powerpoint"></i>';
    if (zipTypes.includes(ext)) return '<i class="fa-solid fa-file-zipper"></i>';

    if (ext === "pdf") {
        return '<img src="/icons/pdf.png" class="file-icon-img">';
    }
    if (ext === "txt" || ext === "md") return '<i class="fa-solid fa-file-lines"></i>';

    return '<i class="fa-solid fa-file"></i>';
}


function getFileType(filename) {

    if (!filename) return "Unknown";

    const ext = filename.split(".").pop().toLowerCase();

    if (["jpg","jpeg","png","gif","webp","bmp","svg","tiff"].includes(ext)) return "Image";
    if (["mp4","webm","avi","mov","mkv"].includes(ext)) return "Video";
    if (["mp3","wav","ogg","aac","flac"].includes(ext)) return "Audio";
    if (["pdf"].includes(ext)) return "PDF";
    if (["doc","docx"].includes(ext)) return "Word";
    if (["xls","xlsx","csv"].includes(ext)) return "Spreadsheet";
    if (["ppt","pptx"].includes(ext)) return "Presentation";
    if (["zip","rar","7z","tar","gz"].includes(ext)) return "Archive";
    if (["js","html","css","json","xml","py","java","cpp","c","php","ts"].includes(ext)) return "Code";
    if (["txt","md"].includes(ext)) return "Text";

    return ext.toUpperCase();
}
