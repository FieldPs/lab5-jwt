import express from "express";
import mongoose from "mongoose";
import cors from "cors";
import morgan from "morgan";
import cookieParser from "cookie-parser";
import rateLimit from "express-rate-limit";
import "dotenv/config";
import { register, login, logout, getUsers, updateUser, deleteUser } from "./controllers/authController.js";
import { protect, restrictTo } from "./middlewares/authMiddleware.js";

const app = express();
const PORT = process.env.PORT;
const MONGO_URI = process.env.MONGO_URI;

// Connect to MongoDB
mongoose
  .connect(MONGO_URI)
  .then(() => console.log("Connected to MongoDB"))
  .catch((err) => console.error("MongoDB connection error:", err));

// Middleware
app.use(cors());
app.use(morgan("dev"));
app.use(express.json());
app.use(cookieParser());

// Rate Limiting สำหรับ Login (5 ครั้งต่อ 15 นาทีต่อ IP)
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 นาที
  max: 5, // จำกัด 5 ครั้งต่อ IP
  message: {
    status: "error",
    message: "Too many login attempts, please try again after 15 minutes.",
  },
  standardHeaders: true,
  legacyHeaders: false,
});

// Routes
app.post("/api/register", register);
app.post("/api/login", loginLimiter, login); // ใช้ rate limiter
app.post("/api/logout", protect, logout); // Logout route
app.get("/api/users", getUsers);
app.patch("/api/users/:id", updateUser);

// Protected Routes (ต้อง login ก่อนถึงจะเข้าถึงได้)
app.get("/api/me", protect, (req, res) => {
  console.log("C4 Test - req.user:", req.user); // ทดสอบ Decoded Payload Injection
  res.json({
    status: "success",
    data: {
      user: req.user,
    },
  });
});

// ===== RBAC Test Routes =====

// C1. The Forbidden Test - เฉพาะ editor เท่านั้น
app.get("/api/editor-only", protect, restrictTo("editor"), (req, res) => {
  res.json({ status: "success", message: "Welcome, Editor!" });
});

// C2. The Hierarchy Test - เฉพาะ editor แต่ admin ต้องเข้าได้ด้วย
// (admin เข้าได้เพราะ hierarchy check ใน restrictTo)

// C3. Multiple Roles Test - ทั้ง editor และ manager เข้าได้
app.get("/api/editor-manager", protect, restrictTo("editor", "manager"), (req, res) => {
  res.json({ status: "success", message: "Welcome, Editor or Manager!" });
});

// Admin Only Routes (ต้องเป็น admin หรือ superadmin)
app.delete("/api/users/:id", protect, restrictTo("admin"), deleteUser);

// Start server
app.listen(PORT, () => {
  console.log(`Server is running on port ${PORT}`);
});
