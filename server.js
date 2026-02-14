// ================= LOAD ENV =================
require("dotenv").config();

// ================= IMPORTS =================
const express = require("express");
const mysql = require("mysql2");
const cors = require("cors");
const multer = require("multer");
const path = require("path");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const helmet = require("helmet");
const morgan = require("morgan");
const rateLimit = require("express-rate-limit");
const fs = require("fs");

const app = express();

// ================= CONFIG =================
const PORT = process.env.PORT || 5000;
const SECRET = process.env.JWT_SECRET;

// ================= SECURITY MIDDLEWARE =================
app.use(helmet());
app.use(cors());
app.use(express.json({ limit: "5mb" }));
app.use(morgan("combined"));

// Rate limit login (protect against brute force)
const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: 10,
    message: { error: "Too many login attempts. Try again later." }
});

// ================= STATIC FILES =================
app.use(express.static(path.join(__dirname, "public")));

app.use("/uploads", express.static(path.join(__dirname, "uploads"), {
    index: false,
    dotfiles: "deny"
}));

// ================= DATABASE =================
const db = mysql.createPool({
    host: process.env.DB_HOST,
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD,
    database: process.env.DB_NAME,
    waitForConnections: true,
    connectionLimit: 10
});

// ================= AUTH MIDDLEWARE =================
function verifyToken(req, res, next) {
    const authHeader = req.headers.authorization;
    if (!authHeader) return res.status(401).json({ error: "Access denied" });

    const token = authHeader.split(" ")[1];
    if (!token) return res.status(401).json({ error: "Invalid token" });

    try {
        const verified = jwt.verify(token, SECRET);
        req.user = verified;
        next();
    } catch {
        return res.status(403).json({ error: "Invalid or expired token" });
    }
}

function verifyAdmin(req, res, next) {
    if (req.user.role !== "admin") {
        return res.status(403).json({ error: "Admins only" });
    }
    next();
}

// ================= ENSURE UPLOAD FOLDERS =================
["uploads/books", "uploads/videos", "uploads/courses"].forEach(folder => {
    if (!fs.existsSync(folder)) {
        fs.mkdirSync(folder, { recursive: true });
    }
});

// ================= FILE FILTERS =================
function fileFilter(type) {
    return function (req, file, cb) {
        if (type === "pdf" && file.mimetype !== "application/pdf")
            return cb(new Error("Only PDF files allowed"));
        if (type === "video" && file.mimetype !== "video/mp4")
            return cb(new Error("Only MP4 videos allowed"));
        if (type === "image" && !file.mimetype.startsWith("image/"))
            return cb(new Error("Only image files allowed"));
        cb(null, true);
    };
}

function storage(folder) {
    return multer.diskStorage({
        destination: (req, file, cb) => cb(null, folder),
        filename: (req, file, cb) =>
            cb(null, Date.now() + "-" + Math.round(Math.random() * 1e9) + path.extname(file.originalname))
    });
}

// ================= MULTER CONFIG =================
const uploadBook = multer({
    storage: storage("uploads/books"),
    fileFilter: fileFilter("pdf"),
    limits: { fileSize: 10 * 1024 * 1024 }
});

const uploadVideo = multer({
    storage: storage("uploads/videos"),
    fileFilter: fileFilter("video"),
    limits: { fileSize: 200 * 1024 * 1024 }
});

const uploadCourse = multer({
    storage: storage("uploads/courses"),
    fileFilter: fileFilter("image"),
    limits: { fileSize: 5 * 1024 * 1024 }
});

// ================= AUTH ROUTES =================
app.post("/register", async (req, res) => {
    const { name, email, password } = req.body;
    if (!name || !email || !password)
        return res.status(400).json({ error: "All fields required" });

    const hashed = await bcrypt.hash(password, 12);

    db.query(
        "INSERT INTO users (name,email,password,role) VALUES (?,?,?,?)",
        [name, email, hashed, "student"],
        err => {
            if (err) return res.status(500).json({ error: "Registration failed" });
            res.json({ message: "Registered successfully" });
        }
    );
});

app.post("/login", loginLimiter, (req, res) => {
    const { email, password } = req.body;

    db.query("SELECT * FROM users WHERE email = ?", [email], async (err, results) => {
        if (err || results.length === 0)
            return res.status(400).json({ error: "Invalid credentials" });

        const user = results[0];
        const valid = await bcrypt.compare(password, user.password);
        if (!valid)
            return res.status(400).json({ error: "Invalid credentials" });

        const token = jwt.sign(
            { id: user.id, role: user.role },
            SECRET,
            { expiresIn: "8h" }
        );

        res.json({ token, role: user.role, name: user.name });
    });
});

// ================= BOOK ROUTES =================
app.post("/upload-book", verifyToken, verifyAdmin, uploadBook.single("file"), (req, res) => {
    if (!req.file || !req.body.title)
        return res.status(400).json({ error: "Missing title or file" });

    const filePath = "books/" + req.file.filename;

    db.query("INSERT INTO books (title, file_path) VALUES (?,?)",
        [req.body.title, filePath],
        err => {
            if (err) return res.status(500).json({ error: "Upload failed" });
            res.json({ message: "Book uploaded" });
        });
});

app.get("/books", verifyToken, (req, res) => {
    db.query("SELECT * FROM books ORDER BY id DESC", (err, results) => {
        if (err) return res.status(500).json([]);
        res.json(results);
    });
});

// ================= VIDEO ROUTES =================
app.post("/upload-video", verifyToken, verifyAdmin, uploadVideo.single("file"), (req, res) => {
    if (!req.file || !req.body.title)
        return res.status(400).json({ error: "Missing title or file" });

    const filePath = "videos/" + req.file.filename;

    db.query("INSERT INTO videos (title, file_path) VALUES (?,?)",
        [req.body.title, filePath],
        err => {
            if (err) return res.status(500).json({ error: "Upload failed" });
            res.json({ message: "Video uploaded" });
        });
});

app.get("/videos", verifyToken, (req, res) => {
    db.query("SELECT * FROM videos ORDER BY id DESC", (err, results) => {
        if (err) return res.status(500).json([]);
        res.json(results);
    });
});

// ================= COURSES =================
app.post("/create-course", verifyToken, verifyAdmin, uploadCourse.single("thumbnail"), (req, res) => {
    const { title, description } = req.body;
    if (!title || !description)
        return res.status(400).json({ error: "Title and description required" });

    const thumbnail = req.file ? "courses/" + req.file.filename : null;

    db.query("INSERT INTO courses (title, description, thumbnail) VALUES (?,?,?)",
        [title, description, thumbnail],
        err => {
            if (err) return res.status(500).json({ error: "Course creation failed" });
            res.json({ message: "Course created" });
        });
});

app.get("/courses", verifyToken, (req, res) => {
    db.query("SELECT * FROM courses ORDER BY id DESC", (err, results) => {
        if (err) return res.status(500).json([]);
        res.json(results);
    });
});

// ================= GLOBAL ERROR HANDLER =================
app.use((err, req, res, next) => {
    console.error("Error:", err.message);
    res.status(500).json({ error: "Internal server error" });
});

// ================= START SERVER =================
app.listen(PORT, () => {
    console.log(`🚀 LMS running on port ${PORT}`);
});
