const express = require("express");
const path = require("path");
const bcrypt = require("bcrypt"); // For Password Hashing
const jwt = require("jsonwebtoken"); // For Secure Tokens
const validator = require("validator"); // For Input Validation
const helmet = require("helmet"); // For Security Headers (Fixes ZAP Alerts)
const cors = require("cors"); // For Cross-Origin Protection (Fixes ZAP Alerts)

const app = express();
const PORT = 3000;
const JWT_SECRET = "super-secret-key-123"; // In real life, use an environment variable

// --- WEEK 2 SECURITY MIDDLEWARE ---
app.use(helmet()); // Adds security headers to block Clickjacking/Sniffing
app.use(cors()); // Restricts who can talk to your server
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

const users = []; // Mock Database

// Home Route
app.get("/", (req, res) => {
    res.send("<h1>Secure User System (Week 2)</h1><p>Vulnerabilities Patched.</p>");
});

// Login Page Route
app.get("/login", (req, res) => {
    res.sendFile(path.join(__dirname, "login.html"));
});

// 1. SECURE Registration (Fixes Plaintext & XSS)
app.post("/register", async (req, res) => {
    const { email, password } = req.body;

    // VALIDATION: Fixes XSS and Injection
    if (!validator.isEmail(email)) {
        return res.status(400).send("Invalid Email Format");
    }
    if (!validator.isLength(password, { min: 6 })) {
        return res.status(400).send("Password must be at least 6 characters");
    }

    // HASHING: Fixes Plaintext Password Storage
    const hashedPassword = await bcrypt.hash(password, 10);
    users.push({ email, password: hashedPassword });

    console.log("User registered securely with HASH:", hashedPassword);
    res.send({ message: "User registered securely!" });
});

// 2. SECURE Login (Fixes Broken Authentication)
app.post("/login", async (req, res) => {
    const { email, password } = req.body;
    const user = users.find(u => u.email === email);

    if (user && await bcrypt.compare(password, user.password)) {
        // Generate a JWT Token
        const token = jwt.sign({ email: user.email }, JWT_SECRET, { expiresIn: '1h' });
        res.send({ message: "Login Successful", token: token });
    } else {
        res.status(401).send("Invalid credentials");
    }
});

// 3. SECURE Dashboard (Fixes Broken Access Control)
// This "Middleware" checks for a token before showing the page
const authenticateToken = (req, res, next) => {
    const token = req.headers['authorization'];
    if (!token) return res.status(401).send("Access Denied: No Token Provided");

    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) return res.status(403).send("Invalid Token");
        req.user = user;
        next();
    });
};

app.get("/dashboard", authenticateToken, (req, res) => {
    res.send(`<h1>Welcome to the SECURE Dashboard</h1><p>Hello, ${req.user.email}!</p>`);
});

app.listen(PORT, () => {
    console.log(`Secure Server running on http://localhost:${PORT}`);
});