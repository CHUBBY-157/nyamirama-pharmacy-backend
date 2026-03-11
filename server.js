const express = require('express');
const mysql = require('mysql2/promise');
const multer = require('multer');
const cors = require('cors');
const path = require('path');
const fs = require('fs');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();

// --- CONFIGURATION ---
const PORT = process.env.PORT || 5000;
const SECRET_KEY = 'nyamirama_secret_key_2024';

// --- MIDDLEWARE ---
app.use(cors());
app.use(express.json());

const uploadDir = './uploads';
if (!fs.existsSync(uploadDir)) {
    fs.mkdirSync(uploadDir);
}

app.use('/uploads', express.static('uploads'));
app.use(express.static('public'));

// --- MYSQL CONNECTION ---
const pool = mysql.createPool({
    host: 'localhost',
    user: 'root',
    password: '',
    database: 'chubby_pharmacy',
    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0
});

async function testConnection() {
    try {
        const conn = await pool.getConnection();
        console.log('MySQL Database Connected Successfully!');
        conn.release();
        initDb();
    } catch (err) {
        console.error('MySQL Connection Failed:', err.message);
    }
}
testConnection();

async function initDb() {
    try {
        // Users Table
        await pool.query(`CREATE TABLE IF NOT EXISTS users (
            id INT AUTO_INCREMENT PRIMARY KEY,
            username VARCHAR(255) NOT NULL UNIQUE,
            password VARCHAR(255) NOT NULL,
            role VARCHAR(50) DEFAULT 'customer'
        )`);

        // Medicines Table
        await pool.query(`CREATE TABLE IF NOT EXISTS medicines (
            id INT AUTO_INCREMENT PRIMARY KEY,
            name VARCHAR(255) NOT NULL,
            genericName VARCHAR(255),
            price DECIMAL(10, 2) NOT NULL,
            description TEXT,
            requiresPrescription BOOLEAN DEFAULT FALSE,
            stock INT DEFAULT 0
        )`);

        // Orders Table (Added userId column)
        // NOTE: If you have existing data, you might need to add the column manually or drop the table.
        await pool.query(`CREATE TABLE IF NOT EXISTS orders (
            id INT AUTO_INCREMENT PRIMARY KEY,
            userId INT,
            customerName VARCHAR(255) NOT NULL,
            customerPhone VARCHAR(50),
            deliveryAddress TEXT,
            prescriptionImage VARCHAR(255),
            status VARCHAR(50) DEFAULT 'Pending',
            createdAt TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )`);

        // Order Items Table
        await pool.query(`CREATE TABLE IF NOT EXISTS order_items (
            id INT AUTO_INCREMENT PRIMARY KEY,
            order_id INT NOT NULL,
            medicine_name VARCHAR(255) NOT NULL,
            quantity INT NOT NULL,
            price DECIMAL(10, 2) NOT NULL,
            FOREIGN KEY (order_id) REFERENCES orders(id)
        )`);

        console.log("Database tables verified.");
    } catch (err) {
        console.error("Error creating tables:", err.message);
    }
}

// --- AUTH MIDDLEWARE ---
const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    if (!token) return res.sendStatus(401);
    jwt.verify(token, SECRET_KEY, (err, user) => {
        if (err) return res.sendStatus(403);
        req.user = user;
        next();
    });
};

// --- FILE UPLOAD ---
const storage = multer.diskStorage({
    destination: (req, file, cb) => { cb(null, 'uploads/'); },
    filename: (req, file, cb) => { cb(null, Date.now() + '-' + file.originalname); }
});
const upload = multer({ storage: storage });

// --- ROUTES ---

// 1. ADMIN REGISTER (Optional, for creating the first admin)
app.post('/api/register', async (req, res) => {
    const { username, password } = req.body;
    const hashedPassword = await bcrypt.hash(password, 10);
    try {
        // Default role is 'customer', we force 'admin' here if needed, or do it in DB
        await pool.query("INSERT INTO users (username, password, role) VALUES (?, ?, 'admin')", [username, hashedPassword]);
        res.status(201).json({ message: 'Admin user created' });
    } catch (err) {
        res.status(400).json({ message: 'User already exists' });
    }
});

// 2. ADMIN LOGIN
app.post('/api/login', async (req, res) => {
    const { username, password } = req.body;
    try {
        const [rows] = await pool.query("SELECT * FROM users WHERE username = ?", [username]);
        if (rows.length === 0) return res.status(400).json({ message: 'User not found' });

        const user = rows[0];
        if (user.role !== 'admin') return res.status(403).json({ message: 'Not an admin account' });

        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) return res.status(401).json({ message: 'Invalid credentials' });

        const accessToken = jwt.sign({ id: user.id, username: user.username, role: user.role }, SECRET_KEY, { expiresIn: '8h' });
        res.json({ accessToken: accessToken, username: user.username });
    } catch (err) {
        res.status(500).json({ message: err.message });
    }
});

// ---------------------------------------------------------
// NEW: CUSTOMER AUTH ROUTES
// ---------------------------------------------------------

// 3. CUSTOMER REGISTER
app.post('/api/customer/register', async (req, res) => {
    const { username, password } = req.body;
    const hashedPassword = await bcrypt.hash(password, 10);
    try {
        // Role defaults to 'customer' in DB schema
        const [result] = await pool.query("INSERT INTO users (username, password) VALUES (?, ?)", [username, hashedPassword]);
        res.status(201).json({ message: 'Registration successful' });
    } catch (err) {
        res.status(400).json({ message: 'Username already taken' });
    }
});

// 4. CUSTOMER LOGIN
app.post('/api/customer/login', async (req, res) => {
    const { username, password } = req.body;
    try {
        const [rows] = await pool.query("SELECT * FROM users WHERE username = ?", [username]);
        if (rows.length === 0) return res.status(400).json({ message: 'User not found' });

        const user = rows[0];
        // Optional: Ensure they are not admin logging into customer portal
        // if (user.role === 'admin') return res.status(403).json({ message: 'Admins must use Admin Login' });

        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) return res.status(401).json({ message: 'Invalid password' });

        const accessToken = jwt.sign({ id: user.id, username: user.username, role: user.role }, SECRET_KEY, { expiresIn: '8h' });
        // Return token, username, and userId so frontend can save it
        res.json({ accessToken: accessToken, username: user.username, userId: user.id });
    } catch (err) {
        res.status(500).json({ message: err.message });
    }
});

// 5. GET MY ORDERS (Customer History)
app.get('/api/my-orders', authenticateToken, async (req, res) => {
    try {
        // Get orders for the logged-in user ID
        const [orders] = await pool.query("SELECT * FROM orders WHERE userId = ? ORDER BY createdAt DESC", [req.user.id]);

        const ordersWithItems = await Promise.all(orders.map(async (order) => {
            const [items] = await pool.query("SELECT medicine_name, quantity, price FROM order_items WHERE order_id = ?", [order.id]);
            return { ...order, items: items };
        }));

        res.json(ordersWithItems);
    } catch (err) {
        res.status(500).json({ message: err.message });
    }
});

// ---------------------------------------------------------
// EXISTING ROUTES (Updated)
// ---------------------------------------------------------

// Get Medicines (Public)
app.get('/api/medicines', async (req, res) => {
    try {
        const [rows] = await pool.query("SELECT * FROM medicines");
        res.json(rows);
    } catch (err) {
        res.status(500).json({ message: err.message });
    }
});

// Add Medicine (Admin Only)
app.post('/api/medicines', authenticateToken, async (req, res) => {
    // Check if admin
    if (req.user.role !== 'admin') return res.status(403).json({ message: 'Access denied' });

    const { name, genericName, price, description, requiresPrescription, stock } = req.body;
    const rxValue = requiresPrescription ? 1 : 0;
    try {
        const [result] = await pool.query(
            "INSERT INTO medicines (name, genericName, price, description, requiresPrescription, stock) VALUES (?, ?, ?, ?, ?, ?)",
            [name, genericName, price, description, rxValue, stock]
        );
        res.status(201).json({ id: result.insertId });
    } catch (err) {
        res.status(400).json({ message: err.message });
    }
});

// Place Order (Updated to link to User)
app.post('/api/orders', async (req, res) => {
    // Note: We accept userId in body IF they are logged in. 
    // Ideally, we should verify token here too, but keeping it flexible for guests.
    const { customerName, customerPhone, deliveryAddress, prescriptionImage, items, userId } = req.body;

    const conn = await pool.getConnection();
    try {
        await conn.beginTransaction();

        // NEW: Insert userId if provided
        const [orderResult] = await conn.query(
            "INSERT INTO orders (customerName, customerPhone, deliveryAddress, prescriptionImage, userId) VALUES (?, ?, ?, ?, ?)",
            [customerName, customerPhone, deliveryAddress, prescriptionImage, userId || null]
        );
        const orderId = orderResult.insertId;

        if (items && items.length > 0) {
            const itemSql = "INSERT INTO order_items (order_id, medicine_name, quantity, price) VALUES ?";
            const itemValues = items.map(item => [orderId, item.name, item.qty, item.price]);
            await conn.query(itemSql, [itemValues]);
        }

        await conn.commit();
        res.status(201).json({ id: orderId, message: "Order placed" });
    } catch (err) {
        await conn.rollback();
        console.error("Order Error:", err);
        res.status(400).json({ message: err.message });
    } finally {
        conn.release();
    }
});

// Get All Orders (Admin Only)
app.get('/api/orders', authenticateToken, async (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ message: 'Access denied' });

    try {
        const [orders] = await pool.query("SELECT * FROM orders ORDER BY createdAt DESC");

        const ordersWithItems = await Promise.all(orders.map(async (order) => {
            const [items] = await pool.query("SELECT medicine_name, quantity, price FROM order_items WHERE order_id = ?", [order.id]);
            return { ...order, items: items };
        }));

        res.json(ordersWithItems);
    } catch (err) {
        res.status(500).json({ message: err.message });
    }
});

// Verify Order & Deduct Stock (Admin Only)
app.patch('/api/orders/:id', authenticateToken, async (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ message: 'Access denied' });

    const { status } = req.body;
    const orderId = req.params.id;
    const conn = await pool.getConnection();

    try {
        await conn.beginTransaction();
        const [rows] = await conn.query("SELECT status FROM orders WHERE id = ?", [orderId]);
        if (rows.length === 0) throw new Error("Order not found");

        const currentStatus = rows[0].status;

        if (status === 'Verified' && currentStatus === 'Pending') {
            const [items] = await conn.query("SELECT medicine_name, quantity FROM order_items WHERE order_id = ?", [orderId]);

            if (items.length === 0) throw new Error("No items found in this order.");

            for (const item of items) {
                const [medRows] = await conn.query("SELECT id, stock FROM medicines WHERE name = ?", [item.medicine_name]);
                if (medRows.length === 0) throw new Error(`Medicine '${item.medicine_name}' not found.`);
                if (medRows[0].stock < item.quantity) throw new Error(`Not enough stock for '${item.medicine_name}'.`);

                await conn.query("UPDATE medicines SET stock = stock - ? WHERE name = ?", [item.quantity, item.medicine_name]);
            }
        }

        await conn.query("UPDATE orders SET status = ? WHERE id = ?", [status, orderId]);
        await conn.commit();
        res.json({ message: 'Order verified and stock deducted' });

    } catch (err) {
        await conn.rollback();
        res.status(400).json({ message: err.message });
    } finally {
        conn.release();
    }
});

// Upload Prescription
app.post('/api/upload-prescription', upload.single('prescription'), (req, res) => {
    if (!req.file) return res.status(400).json({ message: 'No file uploaded' });
    const fileUrl = `http://192.168.0.186:5000/uploads/${req.file.filename}`;
    res.status(200).json({ message: 'Uploaded', filePath: fileUrl });
});

app.listen(PORT, '0.0.0.0', () => {
    console.log(`Server running on port ${PORT}`);
});