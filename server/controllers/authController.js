const crypto = require("crypto");
const bcrypt = require("bcryptjs");
const nodemailer = require("nodemailer");

const User = require("../models/user");
const PendingSignup = require("../models/pendingSignup");
const { signJwt } = require("../services/jwt");

const OTP_EXPIRY_MINUTES = 10;
const JWT_EXPIRY = "7d";

// ─── helpers ─────────────────────────────────────────────────────────────────

const normalizeEmail = (email) => email.trim().toLowerCase();

const generateOtp = () => String(crypto.randomInt(100000, 1000000));

const signToken = (user) =>
  signJwt({ userId: user._id, email: user.email, role: user.role }, { expiresIn: JWT_EXPIRY });

const publicUser = (user) => ({
  id: user._id,
  name: user.name,
  email: user.email,
  phone: user.phone,
  role: user.role,
  profileImage: user.profileImage,
  city: user.city,
  organizerStatus: user.organizerStatus,
});

const getMailer = () => {
  const { SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS } = process.env;
  if (!SMTP_HOST || !SMTP_USER || !SMTP_PASS) return null;
  return nodemailer.createTransport({
    host: SMTP_HOST,
    port: Number(SMTP_PORT || 587),
    secure: String(SMTP_PORT || 587) === "465",
    auth: { user: SMTP_USER, pass: SMTP_PASS },
    connectionTimeout: 10000, // a blocked port should fail quickly, not hang the sign-up form
  });
};

const sendOtpEmail = async (email, name, otp) => {
  const transporter = getMailer();
  const fromAddress = process.env.SMTP_FROM || process.env.SMTP_USER || "WAHAP <no-reply@wahap.local>";

  if (!transporter) {
    // Codes must not end up in a public server's logs.
    if (process.env.RENDER) throw new Error("Email is not configured (SMTP_HOST, SMTP_USER, SMTP_PASS).");
    console.log(`[DEV] OTP for ${email}: ${otp}`);
    return { delivery: "console" };
  }

  await transporter.sendMail({
    from: fromAddress,
    to: email,
    subject: "Verify your WAHAP account",
    text: `Hi ${name},\n\nYour WAHAP verification code is ${otp}. It expires in ${OTP_EXPIRY_MINUTES} minutes.\n\nIf you did not request this, you can ignore this email.`,
    html: `
      <div style="font-family:Arial,sans-serif;line-height:1.6;color:#1f2937;">
        <h2 style="margin:0 0 12px;">Verify your WAHAP account</h2>
        <p>Hi ${name},</p>
        <p>Your verification code is:</p>
        <div style="display:inline-block;padding:14px 20px;border-radius:10px;background:#111827;color:#fff;font-size:22px;letter-spacing:4px;font-weight:700;">${otp}</div>
        <p style="margin:16px 0 0;">This code expires in ${OTP_EXPIRY_MINUTES} minutes.</p>
      </div>
    `,
  });

  return { delivery: "email" };
};

// ─── controllers ─────────────────────────────────────────────────────────────

/**
 * POST /api/auth/signup
 * Step 1: validate, store pending signup, send OTP
 */
exports.signup = async (req, res) => {
  try {
    const { name, email, phone, password } = req.body;

    if (!name || !email || !phone || !password) {
      return res.status(400).json({ success: false, message: "All fields are required." });
    }

    if (password.length < 6) {
      return res.status(400).json({ success: false, message: "Password must be at least 6 characters." });
    }

    const phoneClean = phone.trim().replace(/\s+/g, "");
    if (!/^\+?[0-9]{7,15}$/.test(phoneClean)) {
      return res.status(400).json({ success: false, message: "Enter a valid phone number." });
    }

    const normalizedEmail = normalizeEmail(email);

    const [existingEmail, existingPhone] = await Promise.all([
      User.findOne({ email: normalizedEmail }),
      User.findOne({ phone: phoneClean }),
    ]);

    if (existingEmail) {
      return res.status(409).json({ success: false, message: "Email already registered. Please sign in." });
    }
    if (existingPhone) {
      return res.status(409).json({ success: false, message: "Phone number already registered." });
    }

    const otp = generateOtp();
    const passwordHash = await bcrypt.hash(password, 12);
    const otpHash = await bcrypt.hash(otp, 10);
    const expiresAt = new Date(Date.now() + OTP_EXPIRY_MINUTES * 60 * 1000);

    await PendingSignup.findOneAndUpdate(
      { email: normalizedEmail },
      { name: name.trim(), email: normalizedEmail, phone: phoneClean, passwordHash, otpHash, expiresAt },
      { upsert: true, new: true, setDefaultsOnInsert: true }
    );

    const deliveryInfo = await sendOtpEmail(normalizedEmail, name.trim(), otp);

    return res.status(200).json({
      success: true,
      message: "Verification code sent to your email.",
      requiresVerification: true,
      email: normalizedEmail,
      delivery: deliveryInfo.delivery,
    });
  } catch (error) {
    console.error("Signup error:", error);
    return res.status(500).json({ success: false, message: "Server error during signup." });
  }
};

/**
 * POST /api/auth/signup/verify
 * Step 2: verify OTP, create user, return JWT
 */
exports.verifySignupOtp = async (req, res) => {
  try {
    const { name, email, phone, password, otp } = req.body;

    if (!name || !email || !phone || !password || !otp) {
      return res.status(400).json({ success: false, message: "All fields including OTP are required." });
    }

    const normalizedEmail = normalizeEmail(email);
    const phoneClean = phone.trim().replace(/\s+/g, "");

    // Guard against duplicate accounts
    const [existingEmail, existingPhone] = await Promise.all([
      User.findOne({ email: normalizedEmail }),
      User.findOne({ phone: phoneClean }),
    ]);
    if (existingEmail) {
      return res.status(409).json({ success: false, message: "Already registered. Please sign in." });
    }
    if (existingPhone) {
      return res.status(409).json({ success: false, message: "Phone number already registered." });
    }

    const pendingSignup = await PendingSignup.findOne({ email: normalizedEmail });
    if (!pendingSignup) {
      return res.status(400).json({ success: false, message: "Verification code expired. Please sign up again." });
    }
    if (pendingSignup.expiresAt.getTime() < Date.now()) {
      await PendingSignup.deleteOne({ _id: pendingSignup._id });
      return res.status(400).json({ success: false, message: "Verification code expired. Please sign up again." });
    }

    const otpMatches = await bcrypt.compare(String(otp).trim(), pendingSignup.otpHash);
    if (!otpMatches) {
      return res.status(400).json({ success: false, message: "Invalid verification code." });
    }

    const passwordMatches = await bcrypt.compare(password, pendingSignup.passwordHash);
    if (!passwordMatches) {
      return res.status(400).json({ success: false, message: "Password mismatch. Please sign up again." });
    }

    const user = new User({
      name: name.trim(),
      email: normalizedEmail,
      phone: phoneClean,
      password: pendingSignup.passwordHash,
      role: "user", // always start as user
    });

    await user.save();
    await PendingSignup.deleteOne({ _id: pendingSignup._id });

    const token = signToken(user);

    return res.status(201).json({
      success: true,
      message: "Account created successfully.",
      token,
      user: publicUser(user),
    });
  } catch (error) {
    console.error("Verify signup error:", error);
    return res.status(500).json({ success: false, message: "Server error during verification." });
  }
};

/**
 * POST /api/auth/signin
 */
exports.signin = async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ success: false, message: "Email and password are required." });
    }

    const normalizedEmail = normalizeEmail(email);
    const user = await User.findOne({ email: normalizedEmail });

    if (!user) {
      return res.status(401).json({ success: false, message: "Invalid email or password." });
    }

    const passwordMatches = await bcrypt.compare(password, user.password);
    if (!passwordMatches) {
      return res.status(401).json({ success: false, message: "Invalid email or password." });
    }

    const token = signToken(user);

    return res.status(200).json({
      success: true,
      message: "Login successful.",
      token,
      user: publicUser(user),
    });
  } catch (error) {
    console.error("Signin error:", error);
    return res.status(500).json({ success: false, message: "Server error during signin." });
  }
};

/**
 * GET /api/auth/me
 * Returns current user info from JWT (no DB hit — token is source of truth for role)
 * Falls back to DB for fresh data.
 */
exports.getMe = async (req, res) => {
  try {
    // req.user is already attached by authenticateUser middleware
    return res.status(200).json({ success: true, user: publicUser(req.user) });
  } catch (error) {
    console.error("Get me error:", error);
    return res.status(500).json({ success: false, message: "Server error." });
  }
};

/**
 * PUT /api/auth/profile
 * Update profile fields: name, phone, city, profileImage
 */
exports.updateProfile = async (req, res) => {
  try {
    const { name, phone, city, profileImage } = req.body;
    const updates = {};

    if (name) updates.name = name.trim();
    if (city !== undefined) updates.city = city.trim();
    if (profileImage !== undefined) updates.profileImage = profileImage.trim();

    if (phone) {
      const phoneClean = phone.trim().replace(/\s+/g, "");
      if (!/^\+?[0-9]{7,15}$/.test(phoneClean)) {
        return res.status(400).json({ success: false, message: "Enter a valid phone number." });
      }
      const existing = await User.findOne({ phone: phoneClean, _id: { $ne: req.user._id } });
      if (existing) {
        return res.status(409).json({ success: false, message: "Phone number already in use." });
      }
      updates.phone = phoneClean;
    }

    const user = await User.findByIdAndUpdate(req.user._id, updates, { new: true }).select("-password");

    return res.status(200).json({ success: true, user: publicUser(user) });
  } catch (error) {
    console.error("Update profile error:", error);
    return res.status(500).json({ success: false, message: "Server error updating profile." });
  }
};

/**
 * GET /api/auth/users  (admin only)
 */
exports.getAllUsers = async (req, res) => {
  try {
    const users = await User.find().select("-password").sort({ createdAt: -1 });
    return res.status(200).json({ success: true, users });
  } catch (error) {
    console.error("Get all users error:", error);
    return res.status(500).json({ success: false, message: "Server error." });
  }
};
