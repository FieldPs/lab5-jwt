import jwt from "jsonwebtoken";
import User from "../models/User.js";
import { tokenBlacklist } from "../controllers/authController.js";

const JWT_SECRET = process.env.JWT_SECRET;

export const protect = async (req, res, next) => {
  try {
    let token;

    // 1. ดึง Token จาก Header หรือ Cookie
    if (req.headers.authorization?.startsWith("Bearer")) {
      token = req.headers.authorization.split(" ")[1];
    } else if (req.cookies.jwt) {
      token = req.cookies.jwt;
    }

    if (!token) {
      return res.status(401).json({
        status: "error",
        message: "You are not logged in. Please log in to get access.",
      });
    }

    // 1.5 ตรวจสอบว่า Token อยู่ใน Blacklist หรือไม่ (Replay Attack Prevention)
    if (tokenBlacklist.has(token)) {
      return res.status(401).json({
        status: "error",
        message: "This token has been invalidated. Please log in again.",
      });
    }

    // 2. ตรวจสอบว่า Token ยังไม่หมดอายุ
    let decoded;
    try {
      decoded = jwt.verify(token, JWT_SECRET);
    } catch (err) {
      if (err.name === "JsonWebTokenError") {
        return res.status(401).json({
          status: "error",
          message: "Invalid token. Please log in again.",
        });
      }
      if (err.name === "TokenExpiredError") {
        return res.status(401).json({
          status: "error",
          message: "Your token has expired. Please log in again.",
        });
      }
      throw err;
    }

    // 3. Check Physical Existence: ตรวจว่า User ยังมีตัวตนอยู่จริงหรือไม่
    const currentUser = await User.findById(decoded.id);
    if (!currentUser) {
      return res.status(401).json({
        status: "error",
        message: "The user belonging to this token no longer exists.",
      });
    }

    // 4. (Optional Advanced) Password Change Validation
    // ถ้ามี passwordChangedAt field ให้ตรวจสอบว่า token ออกก่อนเปลี่ยน password หรือไม่
    if (currentUser.passwordChangedAt) {
      const changedTimestamp = parseInt(currentUser.passwordChangedAt.getTime() / 1000, 10);
      
      // ถ้า token ออกก่อนเปลี่ยน password (iat < changedTimestamp) ให้ reject
      if (decoded.iat < changedTimestamp) {
        return res.status(401).json({
          status: "error",
          message: "User recently changed password. Please log in again.",
        });
      }
    }

    // Grant access - ส่ง user ไปใน req สำหรับ route ถัดไป
    req.user = currentUser;
    next();
  } catch (err) {
    res.status(500).json({ status: "error", message: err.message });
  }
};

// Role Hierarchy: superadmin > admin > editor > user
const ROLE_HIERARCHY = {
  superadmin: ["superadmin", "admin", "editor", "user"],
  admin: ["admin", "editor", "user"],
  editor: ["editor", "user"],
  user: ["user"],
};

// restrictTo Middleware Factory - รับ roles เป็น parameter
export const restrictTo = (...roles) => {
  return (req, res, next) => {
    const userRole = req.user.role;

    // C2: admin คือพระเจ้าของระบบ เข้าได้ทุกที่โดยไม่ต้องระบุชื่อในทุก Route
    if (userRole === "admin") {
      return next();
    }

    // superadmin สามารถเข้าถึงได้ทุก route โดยไม่ต้องใส่ชื่อใน restrictTo
    if (userRole === "superadmin") {
      return next();
    }

    // C3: ตรวจสอบว่า user มี role ที่อยู่ใน allowedRoles หรือไม่
    if (!roles.includes(userRole)) {
      return res.status(403).json({
        status: "error",
        message: "You do not have permission to perform this action.",
      });
    }

    next();
  };
};
