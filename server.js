/* ==========================================================
   IMPORTS
========================================================== */

const express = require("express");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const session = require("express-session");
const bcrypt = require("bcrypt");
const archiver = require("archiver");
const AdmZip = require("adm-zip");

const pool = require("./db");

const app = express();
const PORT = 3000;

/* ==========================================================
   SAFE LOGGER
========================================================== */

const logAction = (message) => {
    const logsDir = path.join(__dirname, "logs");

    if (!fs.existsSync(logsDir)) {
        fs.mkdirSync(logsDir);
    }

    const logLine = `[${new Date().toISOString()}] ${message}\n`;

    fs.appendFileSync(
        path.join(logsDir, "activity.log"),
        logLine
    );
};

async function logAudit(userId, fileId, action, details = null) {
    try {
        await pool.query(
            "INSERT INTO audit_logs (user_id, file_id, action, details) VALUES ($1,$2,$3,$4)",
            [userId, fileId, action, details]
        );
    } catch (err) {
        console.error("Audit log failed:", err);
    }
}
/* ==========================================================
   PERMISSION HELPERS
========================================================== */

async function getFolderPermission(userId, folderId, role) {
    const folderResult = await pool.query(
        "SELECT * FROM folders WHERE id = $1",
        [folderId]
    );

    if (folderResult.rows.length === 0) return null;

    const folder = folderResult.rows[0];

    // 🔁 Mounted folder → check original
    if (folder.mounted_from) {
        return getFolderPermission(userId, folder.mounted_from, role);
    }

    // 🟢 ADMIN OVERRIDE
    if (role === "admin") return "owner";

    if (folder.user_id === userId) return "owner";

    // 🔥 Recursive permission lookup
    const permissionResult = await pool.query(`
        WITH RECURSIVE parent_chain AS (
            SELECT id, parent_id
            FROM folders
            WHERE id = $1

            UNION ALL

            SELECT f.id, f.parent_id
            FROM folders f
            JOIN parent_chain pc ON f.id = pc.parent_id
        )
        SELECT sf.permission
        FROM parent_chain pc
        JOIN shared_folders sf
            ON pc.id = sf.folder_id
        WHERE sf.shared_with_id = $2
        ORDER BY pc.id = $1 DESC
        LIMIT 1
    `, [folderId, userId]);

    if (permissionResult.rows.length > 0) {
        return permissionResult.rows[0].permission;
    }

    return null;
}


async function getFilePermission(userId, fileId) {

    const fileResult = await pool.query(
        "SELECT * FROM files WHERE id = $1",
        [fileId]
    );

    if (fileResult.rows.length === 0) return null;

    const file = fileResult.rows[0];

    // Owner
    if (file.user_id === userId) return "owner";

    // File-level share
    const fileShare = await pool.query(
        "SELECT permission FROM shared_files WHERE file_id=$1 AND shared_with_id=$2",
        [fileId, userId]
    );

    if (fileShare.rows.length > 0) {
        return fileShare.rows[0].permission;
    }

// Folder-level recursive share
const folderPermission = await getFolderPermission(
    userId,
    file.folder_id,
    null
);

return folderPermission;
}

/* ==========================================================
  DUPLICATION FIX
========================================================== */
async function generateUniqueName(baseName, extension, folderId, userId, isFolder = false) {

    let counter = 0;
    let candidate;

    while (true) {

        if (counter === 0) {
            candidate = isFolder
                ? baseName
                : `${baseName}${extension}`;
        } else {
            candidate = isFolder
                ? `${baseName} (${counter})`
                : `${baseName} (${counter})${extension}`;
        }

        let exists;

        if (isFolder) {
            exists = await pool.query(
                `SELECT id FROM folders
                 WHERE name = $1
                 AND user_id = $2
                 AND parent_id IS NOT DISTINCT FROM $3
                 AND deleted_at IS NULL`,
                [candidate, userId, folderId]
            );
        } else {
            exists = await pool.query(
                `SELECT id FROM files
                 WHERE filename = $1
                 AND user_id = $2
                 AND folder_id IS NOT DISTINCT FROM $3
                 AND deleted_at IS NULL`,
                [candidate, userId, folderId]
            );
        }

        if (exists.rows.length === 0) return candidate;

        counter++;
    }
}

/* ==========================================================
   MIDDLEWARE
========================================================== */
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

app.use(session({
    secret: "supersecretkey",
    resave: false,
    saveUninitialized: false
}));

if (!fs.existsSync("uploads")) {
    fs.mkdirSync("uploads");
}

/* ==========================================================
   AUTH
========================================================== */
function requireLogin(req, res, next) {
    if (req.session.loggedIn) return next();

    const isAjax =
        req.headers.accept &&
        req.headers.accept.includes("application/json");

    if (isAjax) {
        return res.status(401).json({ success:false });
    }

    res.redirect("/login");
}

/* ==========================================================
   MULTER CONFIG
========================================================== */

const storage = multer.diskStorage({
    destination: (req, file, cb) => cb(null, "uploads/"),

    filename: (req, file, cb) => {

      const cleanName = file.originalname
          .replace(/[^\w.\-]/g, "_")
          .slice(0, 120);

        cb(null, Date.now() + "-" + cleanName);

    }
});



const upload = multer({
    storage: storage,

    fileFilter: (req, file, cb) => {

      const allowedTypes = [

      /* =====================
         IMAGES
      ===================== */

      "image/jpeg",
      "image/png",
      "image/webp",
      "image/gif",
      "image/svg+xml",
      "image/bmp",
      "image/tiff",

      /* =====================
         VIDEO
      ===================== */

      "video/mp4",
      "video/webm",
      "video/ogg",
      "video/x-msvideo",

      /* =====================
         AUDIO
      ===================== */

      "audio/mpeg",
      "audio/wav",
      "audio/ogg",

      /* =====================
         DOCUMENTS
      ===================== */

      "application/pdf",

      "application/msword",
      "application/vnd.openxmlformats-officedocument.wordprocessingml.document",

      "application/vnd.ms-excel",
      "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",

      "application/vnd.ms-powerpoint",
      "application/vnd.openxmlformats-officedocument.presentationml.presentation",

      "text/plain",

      /* =====================
         WEB FILES
      ===================== */

      "text/html",
      "text/css",
      "text/javascript",
      "application/javascript",

      "application/json",
      "application/xml",

      "text/x-sql",
      "application/sql",

      /* =====================
         ARCHIVES
      ===================== */

      "application/zip",
      "application/x-rar-compressed",
      "application/x-7z-compressed",
      "application/x-tar",
      "application/gzip"

      ];

      const allowedExtensions = [

      /* web dev */

      ".html",
      ".htm",
      ".css",
      ".js",
      ".json",
      ".xml",
      ".svg",
      ".sql",

      /* text */

      ".txt",
      ".md",
      ".csv",

      /* images */

      ".png",
      ".jpg",
      ".jpeg",
      ".webp",
      ".gif",
      ".bmp",
      ".tiff",

      /* audio */

      ".mp3",
      ".wav",
      ".ogg",

      /* video */

      ".mp4",
      ".webm",
      ".avi",

      /* documents */

      ".pdf",
      ".doc",
      ".docx",
      ".xls",
      ".xlsx",
      ".ppt",
      ".pptx",

      /* archives */

      ".zip",
      ".rar",
      ".7z",
      ".tar",
      ".gz"

      ];

        const ext = path.extname(file.originalname).toLowerCase();

        if (allowedTypes.includes(file.mimetype) || allowedExtensions.includes(ext)) {
            return cb(null, true);
        }

        cb(new Error("File type not allowed"));
    }

});

/* ==========================================================
   RECURSIVE DELETE
========================================================== */
async function softDeleteFolderCascade(folderId) {

    // Mark all subfolders deleted
    await pool.query(`
        WITH RECURSIVE subtree AS (
            SELECT id
            FROM folders
            WHERE id = $1

            UNION ALL

            SELECT f.id
            FROM folders f
            JOIN subtree s ON f.parent_id = s.id
        )
        UPDATE folders
        SET deleted_at = NOW()
        WHERE id IN (SELECT id FROM subtree);
    `, [folderId]);

    // Mark all files inside subtree deleted
    await pool.query(`
        UPDATE files
        SET deleted_at = NOW()
        WHERE folder_id IN (
            WITH RECURSIVE subtree AS (
                SELECT id
                FROM folders
                WHERE id = $1

                UNION ALL

                SELECT f.id
                FROM folders f
                JOIN subtree s ON f.parent_id = s.id
            )
            SELECT id FROM subtree
        );
    `, [folderId]);
}

/* ==========================================================
   FOLDER SIZE PROPAGATION
========================================================== */

async function updateFolderSize(folderId, sizeDelta) {
    if (!folderId) return;

    let currentId = folderId;

    while (currentId) {

        await pool.query(
            `
            UPDATE folders
            SET size = COALESCE(size, 0) + $1
            WHERE id = $2
            `,
            [sizeDelta, currentId]
        );

        const parent = await pool.query(
            `
            SELECT parent_id
            FROM folders
            WHERE id = $1
            `,
            [currentId]
        );

        currentId = parent.rows[0]?.parent_id || null;
    }
}

/* ==========================================================
   LOGIN
========================================================== */
app.get("/login", (req, res) => {
    if (req.session.loggedIn) {
        return res.redirect("/");
    }

    res.sendFile(path.join(__dirname, "public", "login.html"));
});

app.post("/login", async (req, res) => {
    try {
        const { username, password } = req.body;

        const result = await pool.query(
            "SELECT * FROM users WHERE username = $1",
            [username]
        );

        if (result.rows.length === 0)
            return res.redirect("/login?error=1");

        const user = result.rows[0];
        const match = await bcrypt.compare(password, user.password);

        if (!match)
        return res.redirect("/login?error=1");

        req.session.loggedIn = true;
        req.session.userId = user.id;
        req.session.username = user.username;
        req.session.role = user.role;

        res.redirect("/");
    } catch (err) {
        console.error(err);
        res.send("Server error");
    }
});

/* ==========================================================
   USER INFO
========================================================== */
app.get("/me", requireLogin, (req, res) => {
    res.json({
        username: req.session.username,
        role: req.session.role
    });
});

/* ==========================================================
   CREATE FOLDER
========================================================== */
app.post("/create-folder", requireLogin, async (req, res) => {
    try {
      const folderName = req.body?.folderName;
      const parentId = req.body?.parentId;

        if (!folderName || folderName.trim() === "")
            return res.send("Folder name required.");

            const sanitized = folderName.trim();
            const parentFolderId = parentId || null;

            const finalFolderName = await generateUniqueName(
                sanitized,
                "",
                parentFolderId,
                req.session.userId,
                true
            );

        let depth = 0;
        let currentParent = parentFolderId;

        while (currentParent) {
            const parentResult = await pool.query(
                "SELECT parent_id FROM folders WHERE id = $1",
                [currentParent]
            );

            if (parentResult.rows.length === 0) break;

            currentParent = parentResult.rows[0].parent_id;
            depth++;

           // if (depth >= 5)
                //return res.send("Maximum folder depth (5 levels) reached.");
        }

        const newFolder = await pool.query(
            "INSERT INTO folders (name, user_id, parent_id) VALUES ($1,$2,$3) RETURNING id",
            [finalFolderName, req.session.userId, parentFolderId]
        );

        logAction(`${req.session.username} created folder ${finalFolderName}`);
        const redirectFolder = req.body?.currentFolderId || null;

        return res.json({
            success:true,
            id:newFolder.rows[0].id
          });
    } catch (err) {
        console.error(err);
        res.status(500).send("Error creating folder");
    }
});


/* ==========================================================
   FETCH FOLDERS (FINAL WORKING MOUNT MODEL)
========================================================== */
app.get("/folders", requireLogin, async (req, res) => {
    try {

        const parentId = req.query.parentId
            ? parseInt(req.query.parentId)
            : null;

        let effectiveParentId = parentId;
        let isMountedView = false;

        // 🔁 Detect mounted folder
        if (parentId) {
            const mountCheck = await pool.query(
                "SELECT mounted_from FROM folders WHERE id = $1",
                [parentId]
            );

            if (
                mountCheck.rows.length > 0 &&
                mountCheck.rows[0].mounted_from
            ) {
                effectiveParentId = mountCheck.rows[0].mounted_from;
                isMountedView = true;
            }
        }

        let query;
        let values;

        /* ===============================
           ADMIN
        =============================== */
        if (req.session.role === "admin") {

            if (effectiveParentId) {
                query = `
                    SELECT folders.*, users.username
                    FROM folders
                    JOIN users ON folders.user_id = users.id
                    WHERE folders.deleted_at IS NULL
                    AND folders.parent_id = $1
                `;
                values = [effectiveParentId];
            } else {
                query = `
                    SELECT folders.*, users.username
                    FROM folders
                    JOIN users ON folders.user_id = users.id
                    WHERE folders.deleted_at IS NULL
                    AND folders.parent_id IS NULL
                `;
                values = [];
            }
        }

        /* ===============================
           NORMAL USER
        =============================== */
        else {

            // Inside mounted folder → DO NOT filter by user_id
            if (isMountedView) {

                query = `
                    SELECT folders.*, users.username
                    FROM folders
                    JOIN users ON folders.user_id = users.id
                    WHERE folders.deleted_at IS NULL
                    AND folders.parent_id = $1
                `;
                values = [effectiveParentId];

            }

            // Inside owned folder
            else if (effectiveParentId) {

                query = `
                    SELECT folders.*, users.username
                    FROM folders
                    JOIN users ON folders.user_id = users.id
                    WHERE folders.deleted_at IS NULL
                    AND folders.parent_id = $1
                    AND folders.user_id = $2
                `;
                values = [effectiveParentId, req.session.userId];

            }

            //  Root
            else {

                query = `
                    SELECT folders.*, users.username
                    FROM folders
                    JOIN users ON folders.user_id = users.id
                    WHERE folders.deleted_at IS NULL
                    AND folders.parent_id IS NULL
                    AND folders.user_id = $1
                `;
                values = [req.session.userId];
            }
        }

        const result = await pool.query(query, values);

        /* ===============================
           PERMISSION FILTER
        =============================== */
        const output = [];

        for (const folder of result.rows) {

            const permission = await getFolderPermission(
                req.session.userId,
                folder.id,
                req.session.role
            );

            if (!permission) continue;

            const sharedUsers = await pool.query(
                `
                SELECT users.id, users.username
                FROM shared_folders
                JOIN users
                ON shared_folders.shared_with_id = users.id
                WHERE shared_folders.folder_id = $1
                `,
                [folder.mounted_from || folder.id]
            );

            output.push({
                ...folder,
                user_permission: permission,
                shared_with: sharedUsers.rows
            });
        }

        res.json(output);

    } catch (err) {
        console.error("Folders route error:", err);
        res.status(500).send("Error fetching folders");
    }
});
/* ==========================================================
   FETCH FILES (FINAL WORKING MOUNT MODEL)
========================================================== */
app.get("/files", requireLogin, async (req, res) => {
    try {

        let folderId = req.query.folderId
            ? parseInt(req.query.folderId)
            : null;

        let isMountedView = false;

        //  Detect mounted folder
        if (folderId) {
            const mountCheck = await pool.query(
                "SELECT mounted_from FROM folders WHERE id = $1",
                [folderId]
            );

            if (
                mountCheck.rows.length > 0 &&
                mountCheck.rows[0].mounted_from
            ) {
                folderId = mountCheck.rows[0].mounted_from;
                isMountedView = true;
            }
        }

        let query;
        let values;

        /* ===============================
            ADMIN
        =============================== */
        if (req.session.role === "admin") {

            if (folderId) {
                query = `
                    SELECT files.*, users.username
                    FROM files
                    JOIN users ON files.user_id = users.id
                    WHERE files.deleted_at IS NULL
                    AND files.folder_id = $1
                `;
                values = [folderId];
            } else {
                query = `
                    SELECT files.*, users.username
                    FROM files
                    JOIN users ON files.user_id = users.id
                    WHERE files.deleted_at IS NULL
                    AND files.folder_id IS NULL
                `;
                values = [];
            }
        }

        /* ===============================
            NORMAL USER
        =============================== */
        else {

            //  Inside mounted folder
            if (isMountedView) {

                query = `
                    SELECT files.*, users.username
                    FROM files
                    JOIN users ON files.user_id = users.id
                    WHERE files.deleted_at IS NULL
                    AND files.folder_id = $1
                `;
                values = [folderId];

            }

            //  Inside owned folder
            else if (folderId) {

                const permission = await getFolderPermission(
                    req.session.userId,
                    folderId,
                    req.session.role
                );

                if (!permission) {
                    return res.status(403).json([]);
                }

                query = `
                    SELECT files.*, users.username
                    FROM files
                    JOIN users ON files.user_id = users.id
                    WHERE files.deleted_at IS NULL
                    AND files.folder_id = $1
                `;
                values = [folderId];

            }

            //  Root
            else {

                query = `
                    SELECT files.*, users.username
                    FROM files
                    JOIN users ON files.user_id = users.id
                    WHERE files.deleted_at IS NULL
                    AND (
                        files.user_id = $1
                        OR files.id IN (
                            SELECT file_id
                            FROM shared_files
                            WHERE shared_with_id = $1
                        )
                    )
                    AND files.folder_id IS NULL
                `;
                values = [req.session.userId];
            }
        }

        const result = await pool.query(query, values);

        const output = [];

        for (const file of result.rows) {

            const permission = await getFilePermission(
                req.session.userId,
                file.id
            );

            if (!permission) continue;

            const sharedUsers = await pool.query(
                `
                SELECT users.id, users.username
                FROM shared_files
                JOIN users
                ON shared_files.shared_with_id = users.id
                WHERE shared_files.file_id = $1
                `,
                [file.id]
            );

            output.push({
                ...file,
                user_permission: permission,
                shared_with: sharedUsers.rows
            });
        }

        res.json(output);

    } catch (err) {
        console.error(err);
        res.status(500).send("Error fetching files");
    }
});
/* ==========================================================
   MOVE FILE
========================================================== */
app.post("/move-file/:id", requireLogin, async (req, res) => {
    try {

        const fileId = parseInt(req.params.id);
        const newFolderId = req.body.newFolderId
            ? parseInt(req.body.newFolderId)
            : null;

        const fileResult = await pool.query(
            "SELECT * FROM files WHERE id = $1",
            [fileId]
        );

        if (fileResult.rows.length === 0)
            return res.status(404).json({ success:false, message:"File not found" });

        const file = fileResult.rows[0];

        const permission = await getFilePermission(
            req.session.userId,
            fileId
        );

        if (permission !== "owner") {

            let targetFolder = null;

            if (newFolderId) {
                const targetResult = await pool.query(
                    "SELECT * FROM folders WHERE id = $1",
                    [newFolderId]
                );

                if (targetResult.rows.length > 0) {
                    targetFolder = targetResult.rows[0];
                }
            }

            const movingToPrivate =
                !newFolderId ||
                (
                    targetFolder &&
                    targetFolder.user_id === req.session.userId &&
                    !targetFolder.mounted_from
                );

                if (movingToPrivate) {

                    const oldPath = path.join(__dirname, "uploads", file.stored_name);

                    const newStoredName =
                        Date.now() +
                        "-" +
                        Math.random().toString(36).slice(2) +
                        "-" +
                        file.filename;

                    const newPath = path.join(__dirname, "uploads", newStoredName);

                    fs.copyFileSync(oldPath, newPath);

                    await pool.query(
                        `
                        INSERT INTO files (filename, stored_name, user_id, folder_id, size)
                        VALUES ($1,$2,$3,$4,$5)
                        `,
                        [
                            file.filename,
                            newStoredName,
                            req.session.userId,
                            newFolderId,
                            file.size
                        ]
                    );

                    await updateFolderSize(newFolderId, file.size);

                    return res.json({
                        success:true,
                        copied:true
                    });
                }
        }

      if (!permission || !["owner","read","write","full"].includes(permission)) {
            return res.status(403).json({
                success:false,
                message:"Unauthorized"
            });
        }

        // 🔒 OWNER = normal move
        if (["owner","read","write","full"].includes(permission)) {
          let effectiveTargetFolderId = newFolderId;

          if (newFolderId) {
              const targetFolderResult = await pool.query(
                  "SELECT * FROM folders WHERE id = $1",
                  [newFolderId]
              );

              if (
                  targetFolderResult.rows.length > 0 &&
                  targetFolderResult.rows[0].mounted_from
              ) {
                  effectiveTargetFolderId = targetFolderResult.rows[0].mounted_from;
              }
          }
            await updateFolderSize(file.folder_id, -file.size);
            await updateFolderSize(effectiveTargetFolderId, file.size);

            await pool.query(
            `
            UPDATE files
            SET folder_id = $1,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = $2
            `,
            [effectiveTargetFolderId, fileId]
            );

            await logAudit(req.session.userId, fileId, "MOVE",
                `Moved to ${newFolderId || "Root"}`);

const isAjax = req.headers.accept && req.headers.accept.includes("application/json");

if (isAjax) {
    return res.json({ success:true });
} else {
    const redirectFolder = req.body?.currentFolderId || null;
    if (redirectFolder) {
        return res.redirect(`/?folderId=${redirectFolder}`);
    } else {
        return res.redirect("/");
    }
}
        }


    } catch (err) {
        console.error(err);
        res.status(500).json({ success:false, message:"Move failed" });
    }
});


/* ==========================================================
COPY FILE
========================================================== */

app.post("/copy-file/:id", requireLogin, async (req, res) => {
    try {

        const fileId = parseInt(req.params.id);
        const targetFolderId = req.body.newFolderId
            ? parseInt(req.body.newFolderId)
            : null;

        const result = await pool.query(
            "SELECT * FROM files WHERE id = $1",
            [fileId]
        );

        if (!result.rows.length) {
            return res.status(404).json({ success:false });
        }

        const file = result.rows[0];

        const permission = await getFilePermission(
            req.session.userId,
            fileId
        );

        if (!permission) {
            return res.status(403).json({ success:false });
        }

        const ext = path.extname(file.filename);
        const base = path.basename(file.filename, ext);

        const newName = await generateUniqueName(
            base,
            ext,
            targetFolderId,
            req.session.userId,
            false
        );

        const oldPath = path.join(__dirname, "uploads", file.stored_name);
        const newStoredName = Date.now() + "-" + Math.random().toString(36).slice(2) + "-" + file.filename;
        const newPath = path.join(__dirname, "uploads", newStoredName);

        fs.copyFileSync(oldPath, newPath);

        await pool.query(
            `
            INSERT INTO files
            (filename, stored_name, user_id, folder_id, size)
            VALUES ($1,$2,$3,$4,$5)
            `,
            [
                newName,
                newStoredName,
                req.session.userId,
                targetFolderId,
                file.size
            ]
        );

        await updateFolderSize(targetFolderId, file.size);

        res.json({ success:true });

    } catch (err) {
        console.error(err);
        res.status(500).json({ success:false });
    }
});

/* ==========================================================
COPY FOLDER
========================================================== */

async function copyFolderRecursive(sourceFolderId, targetParentId, userId) {

    const folderResult = await pool.query(
        "SELECT * FROM folders WHERE id = $1",
        [sourceFolderId]
    );

    if (!folderResult.rows.length) return null;

    const sourceFolder = folderResult.rows[0];

    const newFolderName = await generateUniqueName(
        sourceFolder.name,
        "",
        targetParentId,
        userId,
        true
    );

    const createdFolder = await pool.query(
        `
        INSERT INTO folders (name, user_id, parent_id, size)
        VALUES ($1,$2,$3,0)
        RETURNING id
        `,
        [newFolderName, userId, targetParentId]
    );

    const newFolderId = createdFolder.rows[0].id;
    let totalSize = 0;

    const files = await pool.query(
        "SELECT * FROM files WHERE folder_id = $1 AND deleted_at IS NULL",
        [sourceFolderId]
    );

    for (const file of files.rows) {

        const ext = path.extname(file.filename);
        const base = path.basename(file.filename, ext);

        const newName = await generateUniqueName(
            base,
            ext,
            newFolderId,
            userId,
            false
        );

        const oldPath = path.join(__dirname, "uploads", file.stored_name);
        const newStoredName = Date.now() + "-" + Math.random().toString(36).slice(2) + "-" + file.filename;
        const newPath = path.join(__dirname, "uploads", newStoredName);

        fs.copyFileSync(oldPath, newPath);

        await pool.query(
            `
            INSERT INTO files (filename, stored_name, user_id, folder_id, size)
            VALUES ($1,$2,$3,$4,$5)
            `,
            [
                newName,
                newStoredName,
                userId,
                newFolderId,
                file.size
            ]
        );

        totalSize += Number(file.size);
    }

    const children = await pool.query(
        "SELECT id FROM folders WHERE parent_id = $1 AND deleted_at IS NULL",
        [sourceFolderId]
    );

    for (const child of children.rows) {
      const childSize = await copyFolderRecursive(child.id, newFolderId, userId);
      totalSize += childSize;
    }

    await pool.query(
        "UPDATE folders SET size = $1 WHERE id = $2",
        [totalSize, newFolderId]
    );

    await updateFolderSize(targetParentId, totalSize);

    return totalSize;
}

app.post("/copy-folder/:id", requireLogin, async (req, res) => {
    try {

        const folderId = parseInt(req.params.id);
        const targetFolderId = req.body.newFolderId
            ? parseInt(req.body.newFolderId)
            : null;

            if (targetFolderId === folderId) {
                return res.status(400).json({
                    success:false,
                    message:"Cannot copy folder into itself."
                });
            }

            if (targetFolderId) {
                const subTree = await pool.query(`
                    WITH RECURSIVE subfolders AS (
                        SELECT id FROM folders WHERE parent_id = $1
                        UNION
                        SELECT f.id
                        FROM folders f
                        JOIN subfolders s ON f.parent_id = s.id
                    )
                    SELECT id FROM subfolders;
                `, [folderId]);

                const descendantIds = subTree.rows.map(r => r.id);

                if (descendantIds.includes(targetFolderId)) {
                    return res.status(400).json({
                        success:false,
                        message:"Cannot copy folder into its own subfolder."
                    });
                }
            }

        const permission = await getFolderPermission(
            req.session.userId,
            folderId,
            req.session.role
        );

        if (!permission) {
            return res.status(403).json({ success:false });
        }

        await copyFolderRecursive(
            folderId,
            targetFolderId,
            req.session.userId
        );

        res.json({ success:true });

    } catch (err) {
        console.error(err);
        res.status(500).json({ success:false });
    }
});



/* ==========================================================
   DELETE FILE
========================================================== */
app.post("/delete-file/:id", requireLogin, async (req, res) => {
    try {

        const fileResult = await pool.query(
            "SELECT * FROM files WHERE id = $1",
            [req.params.id]
        );

        if (fileResult.rows.length === 0)
            return res.status(404).send("File not found");

        const file = fileResult.rows[0];

        if (file.user_id !== req.session.userId) {

    await pool.query(
        `
        DELETE FROM shared_files
        WHERE file_id = $1
        AND shared_with_id = $2
        `,
        [req.params.id, req.session.userId]
    );

    return res.redirect("/");
}

        const permission = await getFilePermission(req.session.userId, req.params.id);

        if (!permission || !["owner","full"].includes(permission)) {
            return res.status(403).json({ success:false, message:"Unauthorized" });
        }

        //  SUBTRACT SIZE BEFORE SOFT DELETE
        await updateFolderSize(file.folder_id, -file.size);

        await pool.query(
            "UPDATE files SET deleted_at = NOW() WHERE id = $1",
            [req.params.id]
        );

        logAction(`${req.session.username} deleted file ${file.filename}`);
        await logAudit(req.session.userId, req.params.id, "DELETE", file.filename);

        const redirectFolder = req.body?.currentFolderId || null;

        if (redirectFolder) {
            res.redirect(`/?folderId=${redirectFolder}`);
        } else {
            res.redirect("/");
        }

    } catch (err) {
        console.error(err);
        res.status(500).send("Error deleting file");
    }
});

/* ==========================================================
   DELETE FOLDER
========================================================== */
app.post("/delete-folder/:id", requireLogin, async (req, res) => {
    try {

        const folderId = req.params.id;

        const folderResult = await pool.query(
            "SELECT * FROM folders WHERE id = $1",
            [folderId]
        );

        if (folderResult.rows.length === 0)
            return res.status(404).send("Folder not found");

        const folder = folderResult.rows[0];

        if (folder.mounted_from && folder.user_id === req.session.userId) {

    await pool.query(
        "DELETE FROM folders WHERE id = $1",
        [folderId]
    );

    return res.redirect("/");
}

        const permission = await getFolderPermission(
            req.session.userId,
            folderId,
            req.session.role
        );

        if (!permission || !["owner","full"].includes(permission)) {
            return res.status(403).json({ success:false, message:"Unauthorized" });
        }

        //  SUBTRACT FULL FOLDER SIZE FROM PARENTS
        await updateFolderSize(folder.parent_id, -folder.size);

        await pool.query("BEGIN");
        try {
            await softDeleteFolderCascade(folderId);
            await pool.query("COMMIT");
        } catch (err) {
            await pool.query("ROLLBACK");
            throw err;
        }

        logAction(`${req.session.username} deleted folder ${folder.name}`);

        const redirectFolder = req.body?.currentFolderId || null;

        if (redirectFolder) {
            res.redirect(`/?folderId=${redirectFolder}`);
        } else {
            res.redirect("/");
        }

    } catch (err) {
        console.error(err);
        res.status(500).send("Error deleting folder");
    }
});
/* ==========================================================
   RENAME FILE
========================================================== */
app.post("/rename-file/:id", requireLogin, async (req, res) => {
    try {
        const fileId = req.params.id;
        const newName = req.body.newName;

        if (!newName || newName.trim() === "")
            return res.send("File name required");

        //  Get file FIRST
        const result = await pool.query(
            "SELECT * FROM files WHERE id = $1",
            [fileId]
        );

        if (result.rows.length === 0)
            return res.status(404).send("File not found");

        const file = result.rows[0];

        //  Permission check
const permission = await getFilePermission(req.session.userId, fileId);

if (!permission || !["owner","write","full"].includes(permission)) {
return res.status(403).json({ success:false, message:"Unauthorized" });
}

        //  Preserve extension
        const sanitizedInput = newName.trim();
        const originalExtension = path.extname(file.filename);

        let finalName;

        if (path.extname(sanitizedInput)) {
            finalName = sanitizedInput;
        } else {
            finalName = sanitizedInput + originalExtension;
        }

        //  Update DB
        await pool.query(
        `
        UPDATE files
        SET filename = $1,
            updated_at = CURRENT_TIMESTAMP
        WHERE id = $2
        `,
        [finalName, fileId]
        );

        logAction(`${req.session.username} renamed file ${file.filename} to ${finalName}`);
        await logAudit(req.session.userId, fileId, "RENAME", `${file.filename} → ${finalName}`);
        const redirectFolder = req.body?.currentFolderId || null;
        if (redirectFolder) {
            res.redirect(`/?folderId=${redirectFolder}`);
        } else {
            res.redirect("/");
        }

    } catch (err) {
        console.error(err);
        res.status(500).send("Error renaming file");
    }
});

/* ==========================================================
   RENAME FOLDER
========================================================== */
app.post("/rename-folder/:id", requireLogin, async (req, res) => {
    try {
        const folderId = req.params.id;
        const newName = req.body.newName;

        if (!newName || newName.trim() === "")
            return res.send("Name required.");

        const sanitized = newName.trim();

        const result = await pool.query(
            "SELECT * FROM folders WHERE id = $1",
            [folderId]
        );

        if (result.rows.length === 0)
            return res.status(404).send("Folder not found");

        const folder = result.rows[0];

const permission = await getFolderPermission(
    req.session.userId,
    folderId,
    req.session.role
);

if (folder.mounted_from) {
    return res.status(403).send("Cannot rename mounted shared folder.");
}

        if (!permission || !["owner","write","full"].includes(permission)) {
return res.status(403).json({ success:false, message:"Unauthorized" });
		}

    await pool.query(
    `
    UPDATE folders
    SET name = $1,
        updated_at = CURRENT_TIMESTAMP
    WHERE id = $2
    `,
    [sanitized, folderId]
    );

        logAction(`${req.session.username} renamed folder ${folder.name} to ${sanitized}`);
        const redirectFolder = req.body?.currentFolderId || null;

        if (redirectFolder) {
            res.redirect(`/?folderId=${redirectFolder}`);
         } else {
            res.redirect("/");
        }
    } catch (err) {
        console.error(err);
        res.status(500).send("Error renaming folder");
    }
});

/* ==========================================================
   UPLOAD
========================================================== */
app.post("/upload", requireLogin, upload.array("file", 20), async (req, res) => {
    try {

        if (!req.files || req.files.length === 0) {
            return res.status(400).json({ success: false, message: "No files uploaded" });
        }

        const folderId = req.body.folderId || null;

		if (folderId) {
    const permission = await getFolderPermission(
        req.session.userId,
        folderId,
        req.session.role
    );

    if (!permission || !["owner","write","full"].includes(permission)) {
        return res.status(403).json({
            success:false,
            message:"No permission to upload here"
        });
    }
}
        const redirectFolder = req.body?.currentFolderId || null;

        let uploaded = [];
        let skipped = [];

        for (const file of req.files) {

          const ext = path.extname(file.originalname);
const base = path.basename(file.originalname, ext);

const finalName = await generateUniqueName(
    base,
    ext,
    folderId,
    req.session.userId,
    false
);

            //  Check duplicate inside same folder (including NULL root)
            const duplicateCheck = await pool.query(
                `
                SELECT id FROM files
                WHERE filename = $1
                AND user_id = $2
                AND folder_id IS NOT DISTINCT FROM $3
                `,
                [
                    file.originalname,
                    req.session.userId,
                    folderId
                ]
            );

if (duplicateCheck.rows.length > 0) {

    const existingFile = await pool.query(
        `SELECT * FROM files WHERE id = $1`,
        [duplicateCheck.rows[0].id]
    );

    const oldFile = existingFile.rows[0];

    //  Get next version number
    const versionResult = await pool.query(
        `
        SELECT COALESCE(MAX(version_number), 0) + 1 AS next_version
        FROM file_versions
        WHERE original_file_id = $1
        `,
        [oldFile.id]
    );

    const nextVersion = versionResult.rows[0].next_version;

    //  Move old file to versions table
    await pool.query(
        `
        INSERT INTO file_versions
        (original_file_id, filename, stored_name, size, version_number)
        VALUES ($1,$2,$3,$4,$5)
        `,
        [
            oldFile.id,
            oldFile.filename,
            oldFile.stored_name,
            oldFile.size,
            nextVersion
        ]
    );

	//  Keep only last 10 versions
await pool.query(`
    DELETE FROM file_versions
    WHERE id IN (
        SELECT id FROM file_versions
        WHERE original_file_id = $1
        ORDER BY version_number DESC
        OFFSET 10
    )
`, [oldFile.id]);

    //  Adjust folder size (remove old size)
    await updateFolderSize(oldFile.folder_id, -oldFile.size);
    const oldPath = path.join(__dirname, "uploads", oldFile.stored_name);

    if (fs.existsSync(oldPath)) {
        fs.unlinkSync(oldPath);
    }
    //  Replace main file record
    await pool.query(
        `
        UPDATE files
        SET stored_name = $1,
            size = $2,
            updated_at = CURRENT_TIMESTAMP
        WHERE id = $3
        `,
        [
        file.filename,   // OK if multer stored_name
        file.size,
        oldFile.id
        ]
    );

    //  Add new size
    await updateFolderSize(oldFile.folder_id, file.size);

    uploaded.push(file.originalname + " (replaced)");

    logAction(`${req.session.username} replaced file ${file.originalname}`);
    await logAudit(req.session.userId, oldFile.id, "VERSION_REPLACE", `Version ${nextVersion}`);

    continue;
}

            //  Insert into DB
await pool.query(
    `
    INSERT INTO files (filename, stored_name, user_id, folder_id, size)
    VALUES ($1, $2, $3, $4, $5)
    `,
    [
        file.originalname,
        file.filename,
        req.session.userId,
        folderId,
        file.size
    ]
);

           await updateFolderSize(folderId, file.size);
            uploaded.push(file.originalname);

            logAction(`${req.session.username} uploaded file ${file.originalname}`);
            await logAudit(req.session.userId, null, "UPLOAD", file.originalname);
        }

        /* ==========================================================
           RESPONSE HANDLING
        ========================================================== */

        const isAjax = req.headers.accept && req.headers.accept.includes("application/json");

        if (isAjax) {
            return res.json({
                success: true,
                uploaded,
                skipped
            });
        }

        // Fallback for normal form submission
        if (redirectFolder) {
            return res.redirect(`/?folderId=${redirectFolder}`);
        } else {
            return res.redirect("/");
        }

    } catch (err) {
        console.error("Upload failed:", err);

        return res.status(500).json({
            success: false,
            message: "Upload failed"
        });
    }
});

/* ==========================================================
   UPLOAD FOLDER
========================================================== */

app.post("/upload-folder", requireLogin, upload.array("files", 10000), async (req, res) => {

    try {
		await pool.query("BEGIN");

        const folderId = req.body.folderId || null;

		// 🔐 Permission check on target folder
if (folderId) {
    const permission = await getFolderPermission(
        req.session.userId,
        folderId,
        req.session.role
    );

    if (!permission || !["owner","write","full"].includes(permission)) {
        return res.status(403).json({
            success:false,
            message:"No permission to upload into this folder"
        });
    }
}

        for (let i = 0; i < req.files.length; i++) {

            const file = req.files[i];
            const relativePath = req.body.paths[i];

            // Create nested folders in DB if needed
            const parts = relativePath.split("/");

            let currentParent = folderId;

            // Create folder tree in DB
            for (let j = 0; j < parts.length - 1; j++) {

                const folderName = parts[j];

                let existing = await pool.query(
                    `
                    SELECT * FROM folders
                    WHERE name = $1
                    AND parent_id IS NOT DISTINCT FROM $2
                    AND user_id = $3
                    `,
                    [folderName, currentParent, req.session.userId]
                );

                if (existing.rows.length > 0) {
                    currentParent = existing.rows[0].id;
                } else {
                    const created = await pool.query(
                        `
                        INSERT INTO folders (name, user_id, parent_id)
                        VALUES ($1,$2,$3)
                        RETURNING id
                        `,
                        [folderName, req.session.userId, currentParent]
                    );
                    currentParent = created.rows[0].id;
                }
            }

            // Insert file into DB
//  Duplicate check
const duplicate = await pool.query(
    `
    SELECT id FROM files
    WHERE filename = $1
    AND user_id = $2
    AND folder_id IS NOT DISTINCT FROM $3
    `,
    [
        parts[parts.length - 1],
        req.session.userId,
        currentParent
    ]
);

if (duplicate.rows.length > 0) {
    // delete physical uploaded file
    const filePath = path.join(__dirname, "uploads", file.filename);
    if (fs.existsSync(filePath)) {
        fs.unlinkSync(filePath);
    }
    continue;
}

// Insert if not duplicate
await pool.query(
    `
    INSERT INTO files (filename, stored_name, user_id, folder_id, size)
    VALUES ($1,$2,$3,$4,$5)
    `,
    [
        parts[parts.length - 1],
        file.filename,
        req.session.userId,
        currentParent,
        file.size
    ]
);

            await updateFolderSize(currentParent, file.size);
        }
        await pool.query("COMMIT");
        res.json({ success: true });

    } catch (err) {

        console.error(err);
		await pool.query("ROLLBACK");
        res.status(500).send("Folder upload failed");

    }
});

/* ==========================================================
   UPLOAD ZIP
========================================================== */


app.post("/upload-zip", requireLogin, upload.single("zipfile"), async (req, res) => {

    try {
		await pool.query("BEGIN");

        const folderId = req.body.folderId || null;

        const zip = new AdmZip(req.file.path);
        const zipEntries = zip.getEntries();

        for (const entry of zipEntries) {

            if (entry.isDirectory) continue;
//  Prevent ZIP path traversal attack
if (
    entry.entryName.includes("..") ||
    entry.entryName.startsWith("/") ||
    entry.entryName.startsWith("\\")
) {
    continue; // skip malicious entry
}
            const parts = entry.entryName.split("/");

            let currentParent = folderId;

            // Create folders in DB
            for (let i = 0; i < parts.length - 1; i++) {

                const folderName = parts[i];

                let existing = await pool.query(
                    `
                    SELECT * FROM folders
                    WHERE name = $1
                    AND parent_id IS NOT DISTINCT FROM $2
                    AND user_id = $3
                    `,
                    [folderName, currentParent, req.session.userId]
                );

                if (existing.rows.length > 0) {
                    currentParent = existing.rows[0].id;
                } else {
                    const created = await pool.query(
                        `
                        INSERT INTO folders (name, user_id, parent_id)
                        VALUES ($1,$2,$3)
                        RETURNING id
                        `,
                        [folderName, req.session.userId, currentParent]
                    );
                    currentParent = created.rows[0].id;
                }
            }

            // Extract file physically
            const newStoredName = Date.now() + "-" + parts[parts.length - 1];
            const newPath = path.join(__dirname, "uploads", newStoredName);

            fs.writeFileSync(newPath, entry.getData());

            await pool.query(
                `
                INSERT INTO files (filename, stored_name, user_id, folder_id, size)
                VALUES ($1,$2,$3,$4,$5)
                `,
                [
                    parts[parts.length - 1],
                    newStoredName,
                    req.session.userId,
                    currentParent,
                    entry.header.size
                ]
            );

            await updateFolderSize(currentParent, entry.header.size);
        }

        fs.unlinkSync(req.file.path); // remove uploaded zip
		await pool.query("COMMIT");
        res.json({ success: true });

    } catch (err) {
        console.error(err);
		await pool.query("ROLLBACK")
        res.status(500).send("ZIP extraction failed");
		;
    }
});

/* ==========================================================
   DOWNLOAD FOLDER AS ZIP
========================================================== */

app.get("/download-folder/:id", requireLogin, async (req, res) => {

    try {

        const folderId = req.params.id;

        const permission = await getFolderPermission(
            req.session.userId,
            folderId,
            req.session.role
        );

        if (!permission) {
            return res.status(403).send("Unauthorized");
        }

        const folderResult = await pool.query(
            "SELECT * FROM folders WHERE id = $1",
            [folderId]
        );

        if (folderResult.rows.length === 0)
            return res.status(404).send("Folder not found");

        const folder = folderResult.rows[0];

        res.attachment(folder.name + ".zip");

        const archive = archiver("zip");
        archive.pipe(res);

        //  Recursive fetch
        const tree = await pool.query(`
            WITH RECURSIVE subtree AS (
                SELECT id, name, parent_id
                FROM folders
                WHERE id = $1

                UNION ALL

                SELECT f.id, f.name, f.parent_id
                FROM folders f
                JOIN subtree s ON f.parent_id = s.id
            )
            SELECT * FROM subtree;
        `, [folderId]);

        const folderMap = {};
        tree.rows.forEach(f => folderMap[f.id] = f);

        const files = await pool.query(
            "SELECT * FROM files WHERE folder_id = ANY($1::int[])",
            [tree.rows.map(f => f.id)]
        );

        for (const file of files.rows) {

            const filePath = path.join(__dirname, "uploads", file.stored_name);

            let currentFolderId = file.folder_id;
            let relativePath = file.filename;

            while (currentFolderId && currentFolderId !== folderId) {
                const folderNode = folderMap[currentFolderId];
                if (!folderNode) break;

                relativePath = folderNode.name + "/" + relativePath;
                currentFolderId = folderNode.parent_id;
            }

            relativePath = folder.name + "/" + relativePath;

            archive.file(filePath, { name: relativePath });
        }

        archive.finalize();

    } catch (err) {
        console.error(err);
        res.status(500).send("Folder download failed");
    }
});

/* ==========================================================
   DOWNLOAD
========================================================== */
app.get("/download/:id", requireLogin, async (req, res) => {
    try {
        const result = await pool.query(
            "SELECT * FROM files WHERE id = $1",
            [req.params.id]
        );

        if (result.rows.length === 0)
            return res.status(404).send("File not found");

        const file = result.rows[0];

const permission = await getFilePermission(req.session.userId, req.params.id);

if (!permission) {
return res.status(403).json({ success:false, message:"Unauthorized" });
}

        const filePath = path.join(__dirname, "uploads", file.stored_name);
        res.download(filePath, file.filename);
    } catch (err) {
        console.error(err);
        res.status(500).send("Download error");
    }
});

/* ==========================================================
   LOGOUT
========================================================== */
app.get("/logout", (req, res) => {
    req.session.destroy();
    res.redirect("/login");
});

/* ==========================================================
   STATIC + ROOT
========================================================== */
app.use(express.static("public", {
    index: false
}));

app.get("/", (req, res) => {
    if (!req.session.loggedIn) {
        return res.redirect("/login");
    }

    res.sendFile(path.join(__dirname, "public", "index.html"));
});

app.get("/all-folders", requireLogin, async (req, res) => {
    try {
        let query;
        let values;

        if (req.session.role === "admin") {
            query = `
                SELECT folders.*, users.username
                FROM folders
                JOIN users ON folders.user_id = users.id
            `;
            values = [];
        } else {
            query = `
                SELECT folders.*, users.username
                FROM folders
                JOIN users ON folders.user_id = users.id
                WHERE folders.user_id = $1
            `;
            values = [req.session.userId];
        }

        const result = await pool.query(query, values);
        res.json(result.rows);

    } catch (err) {
        console.error(err);
        res.status(500).send("Error fetching all folders");
    }
});


/* ==========================================================
   MOVE FOLDER (SAFE)
========================================================== */
app.post("/move-folder/:id", requireLogin, async (req, res) => {
    try {
        const folderId = parseInt(req.params.id);
        const newParentId = req.body.newParentId
            ? parseInt(req.body.newParentId)
            : null;

        // Get folder
        const folderResult = await pool.query(
            "SELECT * FROM folders WHERE id = $1",
            [folderId]
        );

        if (folderResult.rows.length === 0)
            return res.status(404).send("Folder not found");

        const folder = folderResult.rows[0];

		//  Prevent moving mounted shared root
if (folder.mounted_from && !folder.parent_id) {
    return res.status(403).json({
        success:false,
        message:"Cannot move mounted shared root folder."
    });
}

        // Permission check
const permission = await getFolderPermission(
    req.session.userId,
    folderId,
    req.session.role
);

if (permission !== "owner") {

    let targetFolder = null;

    if (newParentId) {
        const targetResult = await pool.query(
            "SELECT * FROM folders WHERE id = $1",
            [newParentId]
        );

        if (targetResult.rows.length > 0) {
            targetFolder = targetResult.rows[0];
        }
    }

    const movingToPrivate =
        !newParentId ||
        (
            targetFolder &&
            targetFolder.user_id === req.session.userId &&
            !targetFolder.mounted_from
        );

    if (movingToPrivate) {
        return res.status(403).json({
            success:false,
            message:"Shared folders cannot be copied yet."
        });
    }
}

if (!permission || !["owner","write","full"].includes(permission)){
return res.status(403).json({ success:false, message:"Unauthorized" });
        }


        // Prevent self move
        if (newParentId === folderId) {
return res.status(400).json({ success:false, message:"Cannot move folder into itself." });
        }

        // If moving inside another folder, validate it exists
        if (newParentId) {
            const parentResult = await pool.query(
                "SELECT * FROM folders WHERE id = $1",
                [newParentId]
            );

            if (parentResult.rows.length === 0)
return res.status(404).json({ success:false, message:"Target folder not found" });

            const parentFolder = parentResult.rows[0];

            // Non-admin cannot move into someone else's folder
const targetPermission = await getFolderPermission(
    req.session.userId,
    newParentId,
    req.session.role
);

if (!targetPermission || !["owner","write","full"].includes(targetPermission)) {
    return res.status(403).json({
        success:false,
        message:"No permission to move into target folder"
    });
}

            // 🚨 Prevent moving into own descendant (cycle protection)
            const subTree = await pool.query(
                `
                WITH RECURSIVE subfolders AS (
                    SELECT id FROM folders WHERE parent_id = $1
                    UNION
                    SELECT f.id
                    FROM folders f
                    JOIN subfolders s ON f.parent_id = s.id
                )
                SELECT id FROM subfolders;
                `,
                [folderId]
            );

            const descendantIds = subTree.rows.map(r => r.id);

if (descendantIds.includes(newParentId)) {
    return res.status(400).json({
        success: false,
        message: "Cannot move folder into its own subfolder."
    });
}

            //  Depth check
            const depthCheck = await pool.query(
                `
                WITH RECURSIVE depth_calc AS (
                    SELECT id, parent_id, 1 AS depth
                    FROM folders
                    WHERE id = $1

                    UNION ALL

                    SELECT f.id, f.parent_id, d.depth + 1
                    FROM folders f
                    JOIN depth_calc d ON f.parent_id = d.id
                )
                SELECT MAX(depth) as max_depth FROM depth_calc;
                `,
                [newParentId]
            );

            const newParentDepth = depthCheck.rows[0].max_depth || 1;

            // Now calculate height of moving subtree
            const subtreeHeightResult = await pool.query(
                `
                WITH RECURSIVE subtree AS (
                    SELECT id, parent_id, 1 AS depth
                    FROM folders
                    WHERE id = $1

                    UNION ALL

                    SELECT f.id, f.parent_id, s.depth + 1
                    FROM folders f
                    JOIN subtree s ON f.parent_id = s.id
                )
                SELECT MAX(depth) as height FROM subtree;
                `,
                [folderId]
            );

            const subtreeHeight = subtreeHeightResult.rows[0].height || 1;

        }



let effectiveTargetParentId = newParentId;

if (newParentId) {
    const targetFolderResult = await pool.query(
        "SELECT * FROM folders WHERE id = $1",
        [newParentId]
    );

    if (
        targetFolderResult.rows.length > 0 &&
        targetFolderResult.rows[0].mounted_from
    ) {
        effectiveTargetParentId = targetFolderResult.rows[0].mounted_from;
    }
}
// Remove from old parent
await updateFolderSize(folder.parent_id, -folder.size);

// Add to new parent
await updateFolderSize(effectiveTargetParentId, folder.size);

// Perform move
await pool.query(
`
UPDATE folders
SET parent_id = $1,
    updated_at = CURRENT_TIMESTAMP
WHERE id = $2
`,
[effectiveTargetParentId, folderId]
);

        logAction(`${req.session.username} moved folder ${folder.name}`);

const isAjax = req.headers.accept && req.headers.accept.includes("application/json");

if (isAjax) {
    return res.json({ success:true });
} else {
    const redirectFolder = req.body?.currentFolderId || null;
    if (redirectFolder) {
        return res.redirect(`/?folderId=${redirectFolder}`);
    } else {
        return res.redirect("/");
    }
}


    } catch (err) {
        console.error(err);
        res.status(500).send("Error moving folder");
    }
});
/* ==========================================================
   FOLDER PATH
========================================================== */
app.get("/folder-path/:id", requireLogin, async (req, res) => {
    try {
        const folderId = req.params.id;

        const result = await pool.query(`
            WITH RECURSIVE parents AS (
                SELECT id, name, parent_id
                FROM folders
                WHERE id = $1

                UNION ALL

                SELECT f.id, f.name, f.parent_id
                FROM folders f
                JOIN parents p ON f.id = p.parent_id
            )
            SELECT * FROM parents;
        `, [folderId]);

        res.json(result.rows);

    } catch (err) {
        console.error(err);
        res.status(500).send("Error fetching folder path");
    }

});
/* ==========================================================
   SHARE FILE
========================================================== */
app.post("/share-file/:id", requireLogin, async (req, res) => {
    try {
        const fileId = req.params.id;
        const { username, permission } = req.body;
        const finalPermission = permission || "read";

        const fileResult = await pool.query(
            "SELECT * FROM files WHERE id = $1",
            [fileId]
        );

        if (fileResult.rows.length === 0)
            return res.status(404).send("File not found");

        const file = fileResult.rows[0];

        // Only owner can share
        if (file.user_id !== req.session.userId)
return res.status(403).json({ success:false, message:"Unauthorized" });

        const userResult = await pool.query(
            "SELECT * FROM users WHERE username = $1",
            [username]
        );

        if (userResult.rows.length === 0)
            return res.send("User not found");

        const targetUser = userResult.rows[0];

        // Prevent duplicate share
        const existing = await pool.query(
            "SELECT * FROM shared_files WHERE file_id = $1 AND shared_with_id = $2",
            [fileId, targetUser.id]
        );

        if (existing.rows.length > 0)
            return res.send("Already shared");

            await pool.query(
                "INSERT INTO shared_files (file_id, owner_id, shared_with_id, permission) VALUES ($1,$2,$3,$4)",
                [fileId, req.session.userId, targetUser.id, finalPermission]
            );

            await pool.query(
                "UPDATE files SET updated_at = CURRENT_TIMESTAMP WHERE id = $1",
                [fileId]
            );

        logAction(`${req.session.username} shared file ${file.filename} with ${username}`);
        await logAudit(req.session.userId, fileId, "SHARE", `Shared with ${username} (${finalPermission})`);
        res.redirect("/");

    } catch (err) {
        console.error(err);
        res.status(500).send("Error sharing file");
    }
});
/* ==========================================================
   REVOKE SHARE
========================================================== */
app.post("/revoke-share/:fileId/:userId", requireLogin, async (req, res) => {
    try {
        const { fileId, userId } = req.params;

        // Check file exists
        const fileResult = await pool.query(
            "SELECT * FROM files WHERE id = $1",
            [fileId]
        );

        if (fileResult.rows.length === 0)
            return res.status(404).send("File not found");

        const file = fileResult.rows[0];

        // Only owner can revoke
        if (file.user_id !== req.session.userId)
return res.status(403).json({ success:false, message:"Unauthorized" });

        await pool.query(
            "DELETE FROM shared_files WHERE file_id = $1 AND shared_with_id = $2",
            [fileId, userId]
        );

        logAction(`${req.session.username} revoked sharing of file ${file.filename}`);
		await logAudit(req.session.userId, fileId, "REVOKE", `Revoked user ${userId}`);
        res.redirect("/");

    } catch (err) {
        console.error(err);
        res.status(500).send("Error revoking share");
    }
});



/* ==========================================================
   UPDATE SHARE PERMISSION
========================================================== */
app.post("/update-permission/:fileId/:userId", requireLogin, async (req, res) => {
    try {
        const { fileId, userId } = req.params;
        const { permission } = req.body;

        if (!["read", "write", "full"].includes(permission)) {
            return res.status(400).send("Invalid permission");
        }

        const fileResult = await pool.query(
            "SELECT * FROM files WHERE id = $1",
            [fileId]
        );

        if (fileResult.rows.length === 0)
            return res.status(404).send("File not found");

        const file = fileResult.rows[0];

        // Only owner can update permissions
        if (file.user_id !== req.session.userId)
return res.status(403).json({ success:false, message:"Unauthorized" });

        await pool.query(
            "UPDATE shared_files SET permission = $1 WHERE file_id = $2 AND shared_with_id = $3",
            [permission, fileId, userId]
        );

        logAction(`${req.session.username} updated permission for file ${file.filename}`);
        await logAudit(req.session.userId, fileId, "UPDATE_PERMISSION", `User ${userId} → ${permission}`);
        res.redirect("/");

    } catch (err) {
        console.error(err);
        res.status(500).send("Error updating permission");
    }
});

/* ==========================================================
   FILE HISTORY
========================================================== */
app.get("/file-history/:id", requireLogin, async (req, res) => {
    try {
        const fileId = req.params.id;

        const result = await pool.query(
            `
            SELECT audit_logs.*, users.username
            FROM audit_logs
            LEFT JOIN users ON audit_logs.user_id = users.id
            WHERE file_id = $1
            ORDER BY created_at DESC
            `,
            [fileId]
        );

        res.json(result.rows);

    } catch (err) {
        console.error(err);
        res.status(500).send("Error fetching history");
    }
});

/* ==========================================================
   SHARE FOLDER
========================================================== */
app.post("/share-folder/:id", requireLogin, async (req, res) => {
    try {
        const folderId = parseInt(req.params.id);
        const { username, permission } = req.body;
        const finalPermission = permission || "read";

        if (!["read","write","full"].includes(finalPermission)) {
            return res.status(400).send("Invalid permission");
        }

        const folderResult = await pool.query(
            "SELECT * FROM folders WHERE id = $1",
            [folderId]
        );

        if (folderResult.rows.length === 0)
            return res.status(404).send("Folder not found");

        const folder = folderResult.rows[0];

        //  Prevent sharing mounted folder
        if (folder.mounted_from) {
            return res.status(403).send("Cannot share a mounted folder.");
        }

        if (folder.user_id !== req.session.userId)
            return res.status(403).json({ success:false, message:"Unauthorized" });

        const userResult = await pool.query(
            "SELECT * FROM users WHERE username = $1",
            [username]
        );

        if (userResult.rows.length === 0)
            return res.send("User not found");

        const targetUser = userResult.rows[0];

        const existing = await pool.query(
            "SELECT * FROM shared_folders WHERE folder_id=$1 AND shared_with_id=$2",
            [folderId, targetUser.id]
        );

        if (existing.rows.length > 0) {

            const mountedCheck = await pool.query(
                `
                SELECT * FROM folders
                WHERE mounted_from = $1
                AND user_id = $2
                `,
                [folderId, targetUser.id]
            );

            if (mountedCheck.rows.length > 0) {
                return res.send("Already shared");
            }

            await pool.query(
                `
                INSERT INTO folders (name, user_id, parent_id, mounted_from, created_at, updated_at)
                VALUES ($1,$2,NULL,$3,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)
                `,
                [
                    `${folder.name} (Shared by ${req.session.username})`,
                    targetUser.id,
                    folderId
                ]
            );

            return res.redirect("/");
        }

        //  Insert share record
        await pool.query(
            "INSERT INTO shared_folders (folder_id, owner_id, shared_with_id, permission) VALUES ($1,$2,$3,$4)",
            [folderId, req.session.userId, targetUser.id, finalPermission]
        );

        await pool.query(
    "UPDATE folders SET updated_at = CURRENT_TIMESTAMP WHERE id = $1",
    [folderId]
);

        //  Create mounted folder for recipient
        await pool.query(
            `
            INSERT INTO folders (name, user_id, parent_id, mounted_from, created_at, updated_at)
            VALUES ($1,$2,NULL,$3,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)
            `,
            [
                `${folder.name} (Shared by ${req.session.username})`,
                targetUser.id,
                folderId
            ]
        );

        await logAudit(
            req.session.userId,
            null,
            "SHARE_FOLDER",
            `Folder ${folder.name} → ${username} (${finalPermission})`
        );

        res.redirect("/");

    } catch (err) {
        console.error(err);
        res.status(500).send("Error sharing folder");
    }
});

/* ==========================================================
   UPDATE FOLDER PERMISSION
========================================================== */
app.post("/update-folder-permission/:folderId/:userId", requireLogin, async (req, res) => {
    try {
        const { folderId, userId } = req.params;
        const { permission } = req.body;

        if (!["read","write","full"].includes(permission)) {
            return res.status(400).send("Invalid permission");
        }

        const folderResult = await pool.query(
            "SELECT * FROM folders WHERE id = $1",
            [folderId]
        );

        if (folderResult.rows.length === 0)
            return res.status(404).send("Folder not found");

        const folder = folderResult.rows[0];

        // Only owner can update
        if (folder.user_id !== req.session.userId)
return res.status(403).json({ success:false, message:"Unauthorized" });

        await pool.query(
            "UPDATE shared_folders SET permission=$1 WHERE folder_id=$2 AND shared_with_id=$3",
            [permission, folderId, userId]
        );

        await logAudit(req.session.userId, null, "UPDATE_FOLDER_PERMISSION",
            `Folder ${folder.name} → user ${userId} (${permission})`);

        res.redirect("/");

    } catch (err) {
        console.error(err);
        res.status(500).send("Error updating folder permission");
    }
});

/* ==========================================================
   REVOKE FOLDER SHARE
========================================================== */
app.post("/revoke-folder-share/:folderId/:userId", requireLogin, async (req, res) => {
    try {
        const { folderId, userId } = req.params;

        const folderResult = await pool.query(
            "SELECT * FROM folders WHERE id = $1",
            [folderId]
        );

        if (folderResult.rows.length === 0)
            return res.status(404).send("Folder not found");

        const folder = folderResult.rows[0];

        if (folder.mounted_from && folder.user_id === req.session.userId) {

    await pool.query(
        "DELETE FROM folders WHERE id = $1",
        [folderId]
    );

    return res.redirect("/");
}

        if (folder.user_id !== req.session.userId)
            return res.status(403).json({ success: false, message: "Unauthorized" });

        //  Remove share record
        await pool.query(
            "DELETE FROM shared_folders WHERE folder_id = $1 AND shared_with_id = $2",
            [folderId, userId]
        );

        //  Remove mounted folder from recipient
        await pool.query(
            "DELETE FROM folders WHERE mounted_from = $1 AND user_id = $2",
            [folderId, userId]
        );

        await logAudit(
            req.session.userId,
            null,
            "REVOKE_FOLDER_SHARE",
            `Folder ${folder.name} revoked from user ${userId}`
        );

        res.redirect("/");
    } catch (err) {
        console.error(err);
        res.status(500).send("Error revoking folder share");
    }
});
/* ==========================================================
   TRASH
========================================================== */
app.get("/trash", requireLogin, async (req, res) => {
    try {

        // Show only top-level deleted folders
        const deletedFolders = await pool.query(`
            SELECT *
            FROM folders f
            WHERE f.user_id = $1
            AND f.deleted_at IS NOT NULL
            AND (
                f.parent_id IS NULL
                OR NOT EXISTS (
                    SELECT 1 FROM folders p
                    WHERE p.id = f.parent_id
                    AND p.deleted_at IS NOT NULL
                )
            )
        `, [req.session.userId]);

        // Show only deleted files whose parent folder is NOT deleted
        const deletedFiles = await pool.query(`
            SELECT *
            FROM files fi
            WHERE fi.user_id = $1
            AND fi.deleted_at IS NOT NULL
            AND (
                fi.folder_id IS NULL
                OR NOT EXISTS (
                    SELECT 1 FROM folders f
                    WHERE f.id = fi.folder_id
                    AND f.deleted_at IS NOT NULL
                )
            )
        `, [req.session.userId]);

        res.json({
            folders: deletedFolders.rows,
            files: deletedFiles.rows
        });

    } catch (err) {
        console.error(err);
        res.status(500).send("Error loading trash");
    }
});

/* ==========================================================
   RESTORE FILE
========================================================== */

app.post("/restore-file/:id", requireLogin, async (req, res) => {

    const fileResult = await pool.query(
        "SELECT * FROM files WHERE id = $1 AND user_id = $2",
        [req.params.id, req.session.userId]
    );

    if (fileResult.rows.length === 0)
        return res.status(404).send("Not found");

    const file = fileResult.rows[0];

    await pool.query(
        "UPDATE files SET deleted_at = NULL WHERE id = $1",
        [req.params.id]
    );

    //  Add size back
    await updateFolderSize(file.folder_id, file.size);

    res.redirect("/");
});
/* ==========================================================
   RESTORE FOLDER
========================================================== */
app.post("/restore-folder/:id", requireLogin, async (req, res) => {
    try {

        const folderId = req.params.id;

        const folderResult = await pool.query(
            "SELECT * FROM folders WHERE id = $1 AND user_id = $2",
            [folderId, req.session.userId]
        );

        if (folderResult.rows.length === 0)
            return res.status(404).send("Not found");

        const folder = folderResult.rows[0];

        await pool.query(`
            WITH RECURSIVE subtree AS (
                SELECT id
                FROM folders
                WHERE id = $1

                UNION ALL

                SELECT f.id
                FROM folders f
                JOIN subtree s ON f.parent_id = s.id
            )
            UPDATE folders
            SET deleted_at = NULL
            WHERE id IN (SELECT id FROM subtree);
        `, [folderId]);

        await pool.query(`
            UPDATE files
            SET deleted_at = NULL
            WHERE folder_id IN (
                WITH RECURSIVE subtree AS (
                    SELECT id
                    FROM folders
                    WHERE id = $1

                    UNION ALL

                    SELECT f.id
                    FROM folders f
                    JOIN subtree s ON f.parent_id = s.id
                )
                SELECT id FROM subtree
            );
        `, [folderId]);

        //  Add folder size back to parent tree
        await updateFolderSize(folder.parent_id, folder.size);

        res.redirect("/");

    } catch (err) {
        console.error(err);
        res.status(500).send("Restore failed");
    }
});

/* ==========================================================
PERMANENT FILE
========================================================== */
app.post("/permanent-delete-file/:id", requireLogin, async (req, res) => {

    const file = await pool.query(
        "SELECT * FROM files WHERE id=$1 AND user_id=$2",
        [req.params.id, req.session.userId]
    );

    if (file.rows.length === 0)
        return res.status(404).send("Not found");

    const filePath = path.join(__dirname, "uploads", file.rows[0].stored_name);

    if (fs.existsSync(filePath)) {
        fs.unlinkSync(filePath);
    }
    const versions = await pool.query(
        "SELECT stored_name FROM file_versions WHERE original_file_id = $1",
        [req.params.id]
    );

    for (const version of versions.rows) {
        const versionPath = path.join(__dirname, "uploads", version.stored_name);
        if (fs.existsSync(versionPath)) {
            fs.unlinkSync(versionPath);
        }
    }

    await pool.query(
        "DELETE FROM file_versions WHERE original_file_id = $1",
        [req.params.id]
    );
    await pool.query("DELETE FROM files WHERE id=$1", [req.params.id]);

    res.redirect("/");
});
/* ==========================================================
   PERMANENT DELETE FOLDER
========================================================== */
app.post("/permanent-delete-folder/:id", requireLogin, async (req, res) => {
    try {

        const folderId = req.params.id;

        // Ensure folder belongs to user and is deleted
        const folder = await pool.query(
            "SELECT * FROM folders WHERE id=$1 AND user_id=$2 AND deleted_at IS NOT NULL",
            [folderId, req.session.userId]
        );

        if (folder.rows.length === 0)
            return res.status(404).send("Not found");

		//  Remove all mounted folders referencing this folder
await pool.query(`
    DELETE FROM folders
    WHERE mounted_from = $1
`, [folderId]);

//  Remove all share records
await pool.query(`
    DELETE FROM shared_folders
    WHERE folder_id = $1
`, [folderId]);

        //  Get full subtree
        const subtree = await pool.query(`
            WITH RECURSIVE tree AS (
                SELECT id
                FROM folders
                WHERE id = $1

                UNION ALL

                SELECT f.id
                FROM folders f
                JOIN tree t ON f.parent_id = t.id
            )
            SELECT id FROM tree;
        `, [folderId]);

        const folderIds = subtree.rows.map(r => r.id);

        //  Get ALL files inside subtree
        const files = await pool.query(
            `SELECT * FROM files WHERE folder_id = ANY($1::int[])`,
            [folderIds]
        );

        //  Delete physical files
        for (const file of files.rows) {
            const filePath = path.join(__dirname, "uploads", file.stored_name);
            if (fs.existsSync(filePath)) {
                fs.unlinkSync(filePath);
            }
        }

        //  Delete files from DB
        await pool.query(
            `DELETE FROM files WHERE folder_id = ANY($1::int[])`,
            [folderIds]
        );

        //  Delete folders from DB
        await pool.query(
            `DELETE FROM folders WHERE id = ANY($1::int[])`,
            [folderIds]
        );

res.redirect("/");

    } catch (err) {
        console.error(err);
        res.status(500).send("Permanent delete failed");
    }
});
/* ==========================================================
   AUTO DELETE
========================================================== */
async function autoPurgeTrash() {
    try {

        console.log("Running trash auto purge...");

        //  Find folders older than 30 days
        const oldFolders = await pool.query(`
            SELECT id
            FROM folders
            WHERE deleted_at IS NOT NULL
            AND deleted_at < NOW() - INTERVAL '30 days'
        `);

        for (const folder of oldFolders.rows) {

            const subtree = await pool.query(`
                WITH RECURSIVE tree AS (
                    SELECT id FROM folders WHERE id = $1
                    UNION ALL
                    SELECT f.id FROM folders f
                    JOIN tree t ON f.parent_id = t.id
                )
                SELECT id FROM tree;
            `, [folder.id]);

            const folderIds = subtree.rows.map(r => r.id);

            // Delete files from subtree
            const files = await pool.query(
                `SELECT * FROM files WHERE folder_id = ANY($1::int[])`,
                [folderIds]
            );

            for (const file of files.rows) {
                const filePath = path.join(__dirname, "uploads", file.stored_name);
                if (fs.existsSync(filePath)) {
                    fs.unlinkSync(filePath);
                }
            }

            await pool.query(
                `DELETE FROM files WHERE folder_id = ANY($1::int[])`,
                [folderIds]
            );

            await pool.query(
                `DELETE FROM folders WHERE id = ANY($1::int[])`,
                [folderIds]
            );
        }

// 2 Find standalone files older than threshold
const oldFiles = await pool.query(`
    SELECT id, stored_name
    FROM files
    WHERE deleted_at IS NOT NULL
    AND deleted_at < NOW() - INTERVAL '30 days'
`);

for (const file of oldFiles.rows) {
    const filePath = path.join(__dirname, "uploads", file.stored_name);

    if (fs.existsSync(filePath)) {
        fs.unlinkSync(filePath);
    }

    //  Delete row immediately after deleting file
    await pool.query(
        "DELETE FROM files WHERE id = $1",
        [file.id]
    );
}
        console.log("Trash purge complete.");

    } catch (err) {
        console.error("Auto purge failed:", err);
    }

	const debug = await pool.query(`
    SELECT id, deleted_at
    FROM files
    WHERE deleted_at IS NOT NULL
`);
console.log("Deleted files:", debug.rows);
}

setInterval(autoPurgeTrash, 1000 * 60 * 60 * 24);

/* ==========================================================
   EMPTY TRASH (PERMANENT DELETE ALL)
========================================================== */
app.post("/empty-trash", requireLogin, async (req, res) => {
    try {

        //  Get all deleted folders belonging to user
        const deletedFolders = await pool.query(
            `
            SELECT id
            FROM folders
            WHERE user_id = $1
            AND deleted_at IS NOT NULL
            `,
            [req.session.userId]
        );

        for (const folder of deletedFolders.rows) {

			await pool.query(
    "DELETE FROM folders WHERE mounted_from = $1",
    [folder.id]
);

await pool.query(
    "DELETE FROM shared_folders WHERE folder_id = $1",
    [folder.id]
);

            // Get full subtree
            const subtree = await pool.query(`
                WITH RECURSIVE tree AS (
                    SELECT id FROM folders WHERE id = $1
                    UNION ALL
                    SELECT f.id
                    FROM folders f
                    JOIN tree t ON f.parent_id = t.id
                )
                SELECT id FROM tree;
            `, [folder.id]);

            const folderIds = subtree.rows.map(r => r.id);

            // Delete files physically
            const files = await pool.query(
                `SELECT stored_name FROM files WHERE folder_id = ANY($1::int[])`,
                [folderIds]
            );

            for (const file of files.rows) {
                const filePath = path.join(__dirname, "uploads", file.stored_name);
                if (fs.existsSync(filePath)) {
                    fs.unlinkSync(filePath);
                }
            }

            // Delete files from DB
            await pool.query(
                `DELETE FROM files WHERE folder_id = ANY($1::int[])`,
                [folderIds]
            );

            // Delete folders from DB
            await pool.query(
                `DELETE FROM folders WHERE id = ANY($1::int[])`,
                [folderIds]
            );
        }

        // Delete standalone deleted files (not inside deleted folder)
        const deletedFiles = await pool.query(
            `
            SELECT id, stored_name
            FROM files
            WHERE user_id = $1
            AND deleted_at IS NOT NULL
            `,
            [req.session.userId]
        );

        for (const file of deletedFiles.rows) {
            const filePath = path.join(__dirname, "uploads", file.stored_name);
            if (fs.existsSync(filePath)) {
                fs.unlinkSync(filePath);
            }

            await pool.query(
                "DELETE FROM files WHERE id = $1",
                [file.id]
            );
        }

        logAction(`${req.session.username} emptied trash`);

        res.redirect("/");

    } catch (err) {
        console.error(err);
        res.status(500).send("Empty trash failed");
    }
});
/* ==========================================================
   FILE VERSIONING
========================================================== */
app.get("/file-versions/:id", requireLogin, async (req, res) => {

    const fileId = req.params.id;

    const versions = await pool.query(
        `
SELECT id, filename, version_number, size, created_at
FROM file_versions
WHERE original_file_id = $1
ORDER BY version_number DESC
        `,
        [fileId]
    );

    res.json(versions.rows);
});

app.post("/restore-version/:versionId", requireLogin, async (req, res) => {

    await pool.query("BEGIN");

    try {

        const versionResult = await pool.query(
            "SELECT * FROM file_versions WHERE id = $1",
            [req.params.versionId]
        );

        if (!versionResult.rows.length)
            return res.status(404).send("Version not found");

        const v = versionResult.rows[0];

        // 🔐 Permission check AFTER fetching version
        const permission = await getFilePermission(
            req.session.userId,
            v.original_file_id
        );

        if (!permission || !["owner","write","full"].includes(permission)) {
            return res.status(403).send("Unauthorized");
        }

        const currentFile = await pool.query(
            "SELECT * FROM files WHERE id = $1",
            [v.original_file_id]
        );

        if (!currentFile.rows.length)
            return res.status(404).send("File not found");

        const current = currentFile.rows[0];

        //  Next version number
        const nextVersionResult = await pool.query(
            `
            SELECT COALESCE(MAX(version_number), 0) + 1 AS next_version
            FROM file_versions
            WHERE original_file_id = $1
            `,
            [current.id]
        );

        const nextVersion = nextVersionResult.rows[0].next_version;

        // Move current file into versions
        await pool.query(
            `
            INSERT INTO file_versions
            (original_file_id, filename, stored_name, size, version_number)
            VALUES ($1,$2,$3,$4,$5)
            `,
            [
                current.id,
                current.filename,
                current.stored_name,
                current.size,
                nextVersion
            ]
        );

        //  Keep only last 10 versions
        await pool.query(`
            DELETE FROM file_versions
            WHERE id IN (
                SELECT id FROM file_versions
                WHERE original_file_id = $1
                ORDER BY version_number DESC
                OFFSET 10
            )
        `, [current.id]);

        //  Adjust folder size
        await updateFolderSize(current.folder_id, -current.size);

        await pool.query(
            `
            UPDATE files
            SET stored_name = $1,
                size = $2,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = $3
            `,
            [
                v.stored_name,
                v.size,
                current.id
            ]
        );

        await updateFolderSize(current.folder_id, v.size);

        await pool.query("COMMIT");

        res.redirect("/");

    } catch (err) {
        await pool.query("ROLLBACK");
        console.error(err);
        res.status(500).send("Restore failed");
    }
});
/* ==========================================================
  DOWNLOAD VERSION
========================================================== */
app.get("/download-version/:id", requireLogin, async (req, res) => {

    const version = await pool.query(
        "SELECT * FROM file_versions WHERE id = $1",
        [req.params.id]
    );

    if (!version.rows.length)
        return res.status(404).send("Version not found");

    const v = version.rows[0];

    const filePath = path.join(__dirname, "uploads", v.stored_name);

    res.download(filePath, v.filename);
});

/* ==========================================================
STORAGE CHECK
========================================================== */
app.get("/storage-summary", requireLogin, async (req, res) => {
    try {

        const myStorage = await pool.query(`
            SELECT COALESCE(SUM(size),0) AS total
            FROM files
            WHERE user_id = $1
        `, [req.session.userId]);

        let systemStorage = null;

        if (req.session.role === "admin") {
            const system = await pool.query(`
                SELECT COALESCE(SUM(size),0) AS total
                FROM files
            `);

            systemStorage = system.rows[0].total;
        }

        res.json({
            myStorage: Number(myStorage.rows[0].total),
            systemStorage: systemStorage !== null ? Number(systemStorage) : null,
            role: req.session.role
        });

    } catch (err) {
        console.error(err);
        res.status(500).send("Storage summary failed");
    }
});

/* ==========================================================
   FILE PREVIEW (STREAM / TEXT)
========================================================== */
app.get("/preview/:id", requireLogin, async (req, res) => {
    try {
        const result = await pool.query(
            "SELECT * FROM files WHERE id = $1",
            [req.params.id]
        );

        if (!result.rows.length)
            return res.status(404).send("File not found");

        const file = result.rows[0];

        const permission = await getFilePermission(
            req.session.userId,
            file.id
        );

        if (!permission) {
            return res.status(403).send("Unauthorized");
        }

        const filePath = path.join(__dirname, "uploads", file.stored_name);

        const ext = path.extname(file.filename).toLowerCase();

        // TEXT / CODE → return raw text
        if ([
            ".txt",".md",".js",".html",".css",".json",".xml",
            ".py",".java",".cpp",".c",".php",".ts",".jsx",".tsx",
            ".sql",".sh",".go",".rs",".swift",".kt"
        ].includes(ext)) {

            const content = fs.readFileSync(filePath, "utf-8");
            return res.json({ type: "text", content });
        }

        const isOffice = [
            ".doc",".docx",".xls",".xlsx",".ppt",".pptx"
        ].includes(ext);

        if (isOffice) {
            const fileUrl = `${req.protocol}://${req.get("host")}/download/${file.id}`;

            return res.json({
                type: "office",
                url: `https://view.officeapps.live.com/op/embed.aspx?src=${encodeURIComponent(fileUrl)}`
            });
        }

        // IMAGE / PDF → stream directly
        if ([
            ".jpg",".jpeg",".png",".gif",".webp",".bmp",".svg",".pdf"
        ].includes(ext)) {

            return res.sendFile(filePath);
        }

        // fallback
        res.json({ type: "unsupported" });

    } catch (err) {
        console.error(err);
        res.status(500).send("Preview failed");
    }
});

/* ==========================================================
   START SERVER
========================================================== */
app.listen(PORT, () => {
    console.log(`Server running at http://localhost:${PORT}`);
});
