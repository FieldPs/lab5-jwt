import User from "../models/User.js";
import jwt from "jsonwebtoken";

const JWT_SECRET = process.env.JWT_SECRET;
const JWT_EXPIRES_IN = "15m";

// Token Blacklist (ใช้เก็บ token ที่ logout แล้ว)
export const tokenBlacklist = new Set();

// Helper: หน่วงเวลา (Login Delay)
const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// POST /api/register - Register a new user
export const register = async (req, res) => {
  try {
    const { email, password, role } = req.body;

    // Validation
    if (!email || !password) {
      return res.status(400).json({
        status: "error",
        message: "Email and password are required",
      });
    }

    // Create user (password จะถูก hash อัตโนมัติใน pre-save middleware)
    const user = new User({ email, password, role });
    await user.save();

    // ส่ง response โดยไม่รวม password
    res.status(201).json({
      status: "success",
      message: "User registered successfully",
      data: {
        _id: user._id,
        email: user.email,
        role: user.role,
      },
    });
  } catch (err) {
    let message = "Something went wrong";

    if (err.code === 11000) {
      message = "Email already exists";
    } else if (err.name === "ValidationError") {
      message = Object.values(err.errors)
        .map((val) => val.message)
        .join(", ");
    } else {
      message = err.message;
    }

    res.status(400).json({ status: "error", message });
  }
};

// POST /api/login - Login and get JWT
export const login = async (req, res) => {
  try {
    const { email, password } = req.body;

    // Validation
    if (!email || !password) {
      return res.status(400).json({
        status: "error",
        message: "Email and password are required",
      });
    }

    // Find user and include password field
    const user = await User.findOne({ email }).select("+password");
    if (!user) {
      // Login Delay: หน่วงเวลา 2 วินาทีเมื่อ login ผิด
      await delay(2000);
      return res.status(401).json({
        status: "error",
        message: "Invalid email or password",
      });
    }

    // Check password using instance method
    const isPasswordCorrect = await user.correctPassword(password);
    if (!isPasswordCorrect) {
      // Login Delay: หน่วงเวลา 2 วินาทีเมื่อ login ผิด
      await delay(2000);
      return res.status(401).json({
        status: "error",
        message: "Invalid email or password",
      });
    }

    // Create JWT with user id in payload
    const token = jwt.sign({ id: user._id }, JWT_SECRET, {
      expiresIn: JWT_EXPIRES_IN,
    });

    // Send JWT as HttpOnly Cookie
    res.cookie("jwt", token, {
      httpOnly: true, // ป้องกัน JavaScript access (document.cookie)
      secure: process.env.NODE_ENV === "production", // HTTPS only in production
      sameSite: "strict",
      maxAge: 15 * 60 * 1000, // 15 นาที in milliseconds
    });

    res.json({
      status: "success",
      message: "Login successful",
    });
  } catch (err) {
    res.status(500).json({ status: "error", message: err.message });
  }
};

// POST /api/logout - Logout and invalidate token
export const logout = (req, res) => {
  try {
    // ดึง token จาก cookie หรือ header
    let token;
    if (req.headers.authorization?.startsWith("Bearer")) {
      token = req.headers.authorization.split(" ")[1];
    } else if (req.cookies.jwt) {
      token = req.cookies.jwt;
    }

    // เพิ่ม token เข้า blacklist
    if (token) {
      tokenBlacklist.add(token);
    }

    // ลบ cookie
    res.cookie("jwt", "", {
      httpOnly: true,
      expires: new Date(0), // หมดอายุทันที
    });

    res.json({
      status: "success",
      message: "Logged out successfully",
    });
  } catch (err) {
    res.status(500).json({ status: "error", message: err.message });
  }
};

// GET /api/users - Get all users
export const getUsers = async (req, res) => {
  try {
    const users = await User.find();
    res.json(users);
  } catch (err) {
    res.status(500).json({ status: "error", message: err.message });
  }
};

// PUT /api/users/:id - Update user (ใช้ save() เพื่อให้ pre-save middleware ทำงาน)
export const updateUser = async (req, res) => {
  try {
    const { id } = req.params;
    const { email, password } = req.body;

    // ใช้ findById แล้ว save เพื่อให้ pre-save middleware ทำงาน
    const user = await User.findById(id).select("+password"); // ต้อง select password เพื่อให้ isModified ทำงานถูกต้อง
    if (!user) {
      return res.status(404).json({ status: "error", message: "User not found" });
    }

    // อัปเดตฟิลด์ที่ส่งมา
    if (email) user.email = email;
    if (password) user.password = password; // ถ้ามี password ใหม่ถึงจะอัปเดต

    await user.save(); // pre-save middleware จะ hash password ใหม่เฉพาะเมื่อ password ถูกแก้ไข

    res.json({
      status: "success",
      message: "User updated successfully",
      data: {
        _id: user._id,
        email: user.email,
      },
    });
  } catch (err) {
    let message = "Something went wrong";
    if (err.code === 11000) {
      message = "Email already exists";
    } else {
      message = err.message;
    }
    res.status(400).json({ status: "error", message });
  }
};

// DELETE /api/users/:id - Delete user (Admin only)
export const deleteUser = async (req, res) => {
  try {
    const { id } = req.params;

    const user = await User.findByIdAndDelete(id);
    if (!user) {
      return res.status(404).json({ status: "error", message: "User not found" });
    }

    res.json({
      status: "success",
      message: "User deleted successfully",
    });
  } catch (err) {
    res.status(500).json({ status: "error", message: err.message });
  }
};
