const express = require("express");
const app = express();
const jwt = require("jsonwebtoken");
const mongoose = require("mongoose");

const User = require("./models/User");
const bcrypt = require("bcryptjs");

app.use(express.json());

// DB connect
mongoose.connect("mongodb://127.0.0.1:27017/rbac")
.then(()=>console.log("DB connected"))
.catch(err => console.log(err));


// ================= REGISTER =================
app.post("/register", async (req, res) => {
  try {
    const { email, password, role = "user" } = req.body;

    const existingUser = await User.findOne({ email });
    if (existingUser) return res.send("User already exists");

    const hashedPassword = await bcrypt.hash(password, 10);

    const user = await User.create({
      email,
      password: hashedPassword,
      role
    });

    res.json({
      email: user.email,
      role: user.role
    });

  } catch (err) {
    res.send("Error in register");
  }
});


// ================= LOGIN =================
app.post("/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    const user = await User.findOne({ email });
    if (!user) return res.send("User not found");

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) return res.send("Wrong password");

    const token = jwt.sign(
      { id: user._id, role: user.role },
      "secretkey",
      { expiresIn: "1h" }
    );

    res.json({ token });

  } catch (err) {
    res.send("Error in login");
  }
});


// ================= MIDDLEWARE =================

// verify token
const auth = (req, res, next) => {
  const token = req.headers.authorization;
  if (!token) return res.send("No token");

  try {
    const decoded = jwt.verify(token, "secretkey");
    req.user = decoded;
    next();
  } catch {
    res.send("Invalid token");
  }
};

// check role
const checkRole = (role) => {
  return (req, res, next) => {
    if (req.user.role !== role) {
      return res.send("Access denied");
    }
    next();
  };
};


// ================= ROUTES =================

// public
app.get("/", (req, res) => {
  res.send("Server is running");
});

// protected (any logged-in user)
app.get("/profile", auth, (req, res) => {
  res.send("Profile accessed");
});

// admin only
app.get("/admin", auth, checkRole("admin"), (req, res) => {
  res.send("Admin access granted");
});


// ================= SERVER =================
app.listen(3000, () => {
  console.log("Server running on port 3000");
});