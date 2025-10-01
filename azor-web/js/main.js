// server.js
import express from "express";
import session from "express-session";
import bcrypt from "bcrypt";
import multer from "multer";
import sqlite3 from "sqlite3";
import path from "path";
import { fileURLToPath } from "url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const db = new sqlite3.Database("./database.db");

app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(express.static("public"));

app.use(
  session({
    secret: "super-secret-key", // change this to something unique
    resave: false,
    saveUninitialized: false,
  })
);

const upload = multer({ dest: "public/img/uploads/" });

// Database tables
db.run(`CREATE TABLE IF NOT EXISTS admins (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE,
  password TEXT
)`);

db.run(`CREATE TABLE IF NOT EXISTS dogs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT,
  description TEXT,
  image TEXT
)`);

// Create default admin (if none)
db.get("SELECT * FROM admins LIMIT 1", async (err, row) => {
  if (!row) {
    const hashed = await bcrypt.hash("admin123", 10);
    db.run("INSERT INTO admins (username, password) VALUES (?, ?)", [
      "admin",
      hashed,
    ]);
    console.log("Default admin created (user: admin / pass: admin123)");
  }
});

// --- ROUTES ---

// Serve admin dashboard if logged in
app.get("/admin", (req, res) => {
  if (!req.session.loggedIn) return res.redirect("/login.html");
  res.sendFile(path.join(__dirname, "public/admin.html"));
});

// Handle login
app.post("/login", (req, res) => {
  const { username, password } = req.body;
  db.get("SELECT * FROM admins WHERE username = ?", [username], async (err, row) => {
    if (!row) return res.status(401).send("Invalid credentials");
    const match = await bcrypt.compare(password, row.password);
    if (!match) return res.status(401).send("Invalid credentials");
    req.session.loggedIn = true;
    res.redirect("/admin");
  });
});

// Handle logout
app.post("/logout", (req, res) => {
  req.session.destroy(() => res.redirect("/login.html"));
});

// Add a new dog (with image upload)
app.post("/dogs", upload.single("image"), (req, res) => {
  if (!req.session.loggedIn) return res.status(403).send("Not authorized");
  const { name, description } = req.body;
  const image = req.file ? `/img/uploads/${req.file.filename}` : null;
  db.run(
    "INSERT INTO dogs (name, description, image) VALUES (?, ?, ?)",
    [name, description, image],
    function (err) {
      if (err) return res.status(500).send("Error saving data");
      res.redirect("/admin");
    }
  );
});

// Get all dogs (for front end)
app.get("/dogs", (req, res) => {
  db.all("SELECT * FROM dogs", (err, rows) => {
    res.json(rows);
  });
});

const PORT = 3000;
app.listen(PORT, () => console.log(`Server running at http://localhost:${PORT}`));
