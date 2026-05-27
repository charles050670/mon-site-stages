const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const path = require('path');
const bcrypt = require('bcryptjs');

const app = express();
const PORT = 3000;

app.use(express.json());
app.use(express.static('public'));

const db = new sqlite3.Database('./database.db');

db.run(`CREATE TABLE IF NOT EXISTS opportunities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    type TEXT,
    domaine TEXT,
    explication TEXT,
    ville TEXT,
    prixFCFA TEXT,
    pays TEXT,
    lien TEXT
)`);

db.run(`CREATE TABLE IF NOT EXISTS admins (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    password_hash TEXT
)`);

// Mot de passe par défaut
db.get("SELECT * FROM admins", (err, row) => {
    if (!row) {
        const hash = bcrypt.hashSync("UIPA2025", 10);
        db.run("INSERT INTO admins (password_hash) VALUES (?)", [hash]);
    }
});

// API
app.post('/api/login', (req, res) => {
    const { password } = req.body;
    db.get("SELECT password_hash FROM admins WHERE id = 1", (err, row) => {
        if (row && bcrypt.compareSync(password, row.password_hash)) {
            res.json({ success: true });
        } else {
            res.status(401).json({ success: false });
        }
    });
});

app.post('/api/change-password', (req, res) => {
    const { oldPassword, newPassword } = req.body;
    db.get("SELECT password_hash FROM admins WHERE id = 1", (err, row) => {
        if (!row || !bcrypt.compareSync(oldPassword, row.password_hash)) {
            res.status(401).json({ success: false });
            return;
        }
        const newHash = bcrypt.hashSync(newPassword, 10);
        db.run("UPDATE admins SET password_hash = ? WHERE id = 1", [newHash]);
        res.json({ success: true });
    });
});

app.get('/api/opportunities', (req, res) => {
    db.all("SELECT * FROM opportunities ORDER BY id DESC", [], (err, rows) => {
        res.json(rows || []);
    });
});

app.post('/api/opportunities', (req, res) => {
    const { type, domaine, explication, ville, prixFCFA, pays, lien } = req.body;
    db.run(`INSERT INTO opportunities (type, domaine, explication, ville, prixFCFA, pays, lien)
            VALUES (?, ?, ?, ?, ?, ?, ?)`, [type, domaine, explication, ville, prixFCFA, pays, lien], function(err) {
        res.json({ id: this.lastID, success: true });
    });
});

app.put('/api/opportunities/:id', (req, res) => {
    const { type, domaine, explication, ville, prixFCFA, pays, lien } = req.body;
    db.run(`UPDATE opportunities SET type=?, domaine=?, explication=?, ville=?, prixFCFA=?, pays=?, lien=? WHERE id=?`,
        [type, domaine, explication, ville, prixFCFA, pays, lien, req.params.id], () => {
        res.json({ success: true });
    });
});

app.delete('/api/opportunities/:id', (req, res) => {
    db.run("DELETE FROM opportunities WHERE id=?", req.params.id, () => {
        res.json({ success: true });
    });
});

app.listen(PORT, () => {
    console.log(`✅ Serveur démarré sur http://localhost:${PORT}`);
});