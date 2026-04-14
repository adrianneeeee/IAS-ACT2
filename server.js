const express = require('express');
const mysql = require('mysql2');
const session = require('express-session');
const cookieParser = require('cookie-parser');
const cors = require('cors');
const multer = require('multer');
const { exec } = require('child_process');
const axios = require('axios');
const fs = require('fs');
const path = require('path');
require('dotenv').config();
const bcrypt = require('bcrypt');

const app = express();
const port = process.env.PORT || 3000;

app.use(cors({ origin: '*' }));

app.use(cookieParser());

app.use(session({
    secret: process.env.SESSION_SECRET || 'super_secret',
    resave: false,
    saveUninitialized: true,
    cookie: {
        secure: false,
        httpOnly: false
    }
}));

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static('public'));

// Unrestricted File Upload Setup
// [VULNERABILITY 9] - Unrestricted File Upload
// Ang dating setup ay walang filter. Nilagyan ko ito ng 'fileFilter' para 
// tanggapin lamang ang PDF at Word documents, at ginamitan ng 'storage' 
// engine para maging safe ang filenames.

const storage = multer.diskStorage({
    destination: 'public/uploads/',
    filename: (req, file, cb) => {
        // Ginagawang safe ang pangalan ng file at nilalagyan ng timestamp
        const safeName = Date.now() + '-' + path.basename(file.originalname);
        cb(null, safeName);
    }
});

const upload = multer({ 
    storage: storage,
    fileFilter: (req, file, cb) => {
        const allowedTypes = /pdf|doc|docx/;
        const isExtValid = allowedTypes.test(path.extname(file.originalname).toLowerCase());
        const isMimeValid = allowedTypes.test(file.mimetype);

        if (isExtValid && isMimeValid) {
            cb(null, true);
        } else {
            cb(new Error('Only .pdf, .doc, and .docx files are allowed!'));
        }
    }
});
// Database Connection
const db = mysql.createPool({
    host: process.env.DB_HOST || '127.0.0.1',
    user: process.env.DB_USER || 'root',
    password: process.env.DB_PASSWORD || '',
    database: process.env.DB_NAME || 'infosec_grading'
});

// Middleware to expose session to templates (simulated)
app.use((req, res, next) => {
    res.locals.user = req.session.user || null;
    next();
});

// ----------------------------------------------------------------------
// ENDPOINTS
// ----------------------------------------------------------------------



app.post('/api/login', (req, res) => {
    const { username, password } = req.body;

    // [VULNERABILITY 1] - SQL Injection (Login)
    // Attackers could bypass authentication using 'OR 1=1'. I fixed this by using parameterized queries (?) to separate user input from the SQL command
    
    // [VULNERABILITY 10] - Insecure Password Storage
    // Passwords were previously compared in plain text. I fixed this by fetching the user by username 
    // and using bcrypt.compare() to verify the hashed password against the user's input.
    
    const query = 'SELECT * FROM users WHERE username = ?';

    db.query(query, [username], async (err, results) => {
        if (err) {
            // [VULNERABILITY FOUND] - Security Misconfiguration (Information Exposure)
            // Fixed by logging the error locally and sending a generic message to the user.
            console.error(err);
            return res.status(500).json({ success: false, message: 'An internal error occurred.' });
        }

        if (results.length > 0) {
            const user = results[0];

            // Bcrypt compares the typed password with the hash from the database
            const isMatch = await bcrypt.compare(password, user.password);

            if (isMatch) {
                req.session.user = {
                    id: user.id,
                    username: user.username,
                    role: user.role
                };
                return res.json({ success: true, message: 'Logged in successfully', role: user.role });
            }
        }

        // Always return a generic message for failed attempts to prevent username enumeration
        res.status(401).json({ success: false, message: 'Invalid credentials' });
    });
});

app.post('/api/logout', (req, res) => {
    req.session.destroy();
    res.json({ success: true });
});


app.get('/api/courses/search', (req, res) => {
    const searchQuery = req.query.q;

    // [VULNERABILITY 2] - SQL Injection (Search)
    // The search bar allowed for database dumping via URL injection. I implemented parameterization to ensure input is treated as a string, not executable code.
    const sql = `SELECT DISTINCT course_name FROM grades WHERE course_name LIKE ?`;
    db.query(sql, [`%${searchQuery}%`], (err, results) => {
        if (err) return res.status(500).send(err.message);

        if (req.headers.accept && req.headers.accept.includes('text/html')) {
            // [VULNERABILITY 6] - Reflected XSS
// The search query was echoed back to the user without sanitization. I fixed it by escaping the < and > characters.
const safeQuery = searchQuery.replace(/</g, "&lt;").replace(/>/g, "&gt;");
return res.send(`<h3>Search Results for Course: ${safeQuery}</h3> ...`);
        }

        res.json({ query: searchQuery, results });
    });
});

app.get('/api/transcript', (req, res) => {
    // [VULNERABILITY 7] - IDOR
    // Users could view other students' grades by changing the student_id in the URL. I fixed it by forcing the use of the session's user ID.
    if (!req.session.user) return res.status(401).json({ error: 'Not logged in' });
    const studentId = req.session.user.id; // Ignore req.query.student_id

    db.query('SELECT course_name, grade, comments FROM grades WHERE student_id = ?', [studentId], (err, results) => {
        if (err) return res.status(500).send("Database error.");
        res.json(results);
    });
});


app.post('/api/profile/update', (req, res) => {
    if (!req.session.user) return res.status(401).json({ error: 'Unauthorized' });

    const userId = req.session.user.id;
    const { profile_bio } = req.body; // Extract ONLY allowed fields

    // [VULNERABILITY 8] - Privilege Escalation
    // Attackers could change their role to 'admin' by sending it in the request body. I fixed it by removing 'role' from the update logic.
    const sql = `UPDATE users SET profile_bio = ? WHERE id = ?`;
    
    db.query(sql, [profile_bio, userId], (err, result) => {
        if (err) return res.status(500).send("Update failed.");
        res.json({ success: true, message: 'Profile updated successfully' });
    });
});


app.post('/api/feedback', (req, res) => {
    
    const username = req.session.user ? req.session.user.username : 'Anonymous_Hacker';
    const { course_name, comment } = req.body;
    
    const sql = `INSERT INTO feedback (username, course_name, comment) VALUES ('${username}', '${course_name}', '${comment}')`;

    db.query(sql, (err) => {
        if (err) return res.status(500).send(err.message);
        res.json({ success: true, message: 'Feedback submitted!' });
    });
});

app.get('/api/feedback', (req, res) => {
    db.query('SELECT * FROM feedback ORDER BY created_at DESC', (err, results) => {
        if (err) return res.status(500).send("An error occurred.");
        
        // [VULNERABILITY 5] - Stored XSS
        // Malicious scripts could be saved in the DB. I fixed it by escaping HTML characters before sending data to the client.
        const safeResults = results.map(row => ({
            ...row,
            comment: row.comment.replace(/</g, "&lt;").replace(/>/g, "&gt;")
        }));
        res.json(safeResults);
    });
});
app.post('/api/system/diagnostics', (req, res) => {
    const host = req.body.host;
    
    // [VULNERABILITY 3] - Command Injection
    // This allowed attackers to execute system commands using ; or &. I fixed it by validating the input using Regex for IP addresses.
    const ipRegex = /^(?:\d{1,3}\.){3}\d{1,3}$/;
    if (!ipRegex.test(host)) {
        return res.status(400).json({ success: false, output: 'Invalid IP address format.' });
    }

    exec(`ping -n 1 ${host}`, (error, stdout, stderr) => {
        if (error) return res.json({ success: false, output: stderr || error.message });
        res.json({ success: true, output: stdout });
    });
});

app.post('/api/upload-submission', (req, res) => {
    // Tinatawag natin ang upload process nang manual para mahuli ang security errors
    upload.single('document')(req, res, (err) => {
        if (err) {
            // Dito lalabas ang "Only .pdf... allowed" na error kapag bawal ang file
            return res.status(400).json({ success: false, error: err.message });
        }

        if (!req.file) {
            return res.status(400).json({ success: false, error: 'No file uploaded' });
        }

        // Pansinin: Wala na tayong fs.renameSync dito dahil si 'storage' engine na ang gumawa nito.
        res.json({ 
            success: true, 
            message: 'Submission uploaded successfully.', 
            path: `/uploads/${req.file.filename}` 
        });
    });
});

app.get('/api/download-syllabus', (req, res) => {
    // [VULNERABILITY 4] - Path Traversal (LFI)
    // Attackers could use ../ to access system files. I fixed it by using path.basename to strip directory traversal characters.
    const filename = path.basename(req.query.file); 
    const filePath = path.join(__dirname, 'public/uploads', filename);

    res.download(filePath, (err) => {
        if (err) res.status(404).send("File not found.");
    });
});

app.post('/api/curriculum/fetch', async (req, res) => {
    const targetUrl = req.body.url;
    try {
        
        const response = await axios.get(targetUrl);
        res.send(response.data);
    } catch (error) {
        res.status(500).send('Error fetching remote curriculum: ' + error.message);
    }
});

app.get('/api/redirect', (req, res) => {
    const targetUrl = req.query.continue;
    
    res.redirect(targetUrl);
});

app.get('/api/users/directory', (req, res) => {
    
    db.query('SELECT * FROM users', (err, results) => {
        if (err) return res.status(500).send(err.message);
        res.json(results);
    });
});

app.listen(port, () => {
    console.log(`[!] Grading Management System starting on http://localhost:${port}`);
    console.log('Ensure your XAMPP Apache and MySQL are running, and database is imported!');
});
