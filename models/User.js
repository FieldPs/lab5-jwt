import mongoose from "mongoose";
import bcrypt from "bcrypt";

const userSchema = new mongoose.Schema({
  email: { type: String, required: true, unique: true, lowercase: true },
  password: { type: String, required: true, select: false }, // select: false ทำให้ password ไม่ถูกส่งออกเวลา query
});

// Mongoose Middleware: Hash password ก่อน save
userSchema.pre("save", async function () {
  // ถ้า password ไม่ได้ถูกแก้ไข ก็ข้ามไป
  if (!this.isModified("password")) return;

  // Hash password ด้วย bcrypt (Salt Round = 12)
  this.password = await bcrypt.hash(this.password, 12);
});

// Instance Method: เปรียบเทียบ password ที่ส่งมากับ hash ใน database
userSchema.methods.correctPassword = async function (candidatePassword) {
  return await bcrypt.compare(candidatePassword, this.password);
};

const User = mongoose.model("User", userSchema);

export default User;
