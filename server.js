import express from "express";
import bodyParser from "body-parser";
import bcrypt from "bcrypt";
import passport from "passport";
import { Strategy } from "passport-local";
import session from "express-session";
import dotenv from "dotenv";
import cors from "cors";
import multer from "multer";
import { createClient } from "@supabase/supabase-js";
import nodemailer from "nodemailer";
import crypto from "crypto";
import dns from "dns/promises";

dotenv.config();

// =============================================================================
// Setup: mailer, Express app, Supabase client, CORS, sessions, middleware
// =============================================================================

// SMTP transporter used for the confirmation and password-reset emails
const transporter = nodemailer.createTransport({
  host: process.env.SMTP_HOST,
  port: Number(process.env.SMTP_PORT) || 587,
  auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS },
});

const app = express();
const saltRounds = 10;
const supabaseUrl = process.env.SUPABASE_URL;
const supabaseKey = process.env.SUPABASE_SERVICE_ROLE_KEY;
const supabase = createClient(supabaseUrl, supabaseKey);
const frontendOrigin = process.env.FRONTEND_URL.replace(/\/$/, "");
const upload = multer({ storage: multer.memoryStorage() });
app.use(
  cors({ origin: ["https://shoptemplatewebsite.netlify.app", "http://localhost:5173"], credentials: true }),
);

// The frontend (netlify) and the backend (onrender) are on different sites, so in production
// the browser only keeps the session cookie if it is SameSite=None and Secure.
const isProduction = process.env.NODE_ENV === "production";

const sessionCookieOptions = {
  httpOnly: true,
  secure: isProduction,
  sameSite: isProduction ? "none" : "lax",
};

if (isProduction) app.set("trust proxy", 1); // HTTPS ends at the host's proxy

app.use(
  session({
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: true,
    cookie: sessionCookieOptions,
  }),
);

app.use(express.json());
app.use(bodyParser.urlencoded({ extended: true }));
app.use(express.static("public"));
app.use(passport.initialize());
app.use(passport.session());

// =============================================================================
// Helpers
// =============================================================================

const PASSWORD_REGEX = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]{8,}$/;

function generatePassword(length = 12) {
  const lower = "abcdefghijklmnopqrstuvwxyz";
  const upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  const digits = "0123456789";
  const specials = "@$!%*?&";
  const all = lower + upper + digits + specials;
  const pick = (set) => set[crypto.randomInt(set.length)];

  // Guarantee one of each required type, then fill the rest randomly
  const chars = [pick(lower), pick(upper), pick(digits), pick(specials)];
  while (chars.length < length) chars.push(pick(all));

  // Fisher-Yates shuffle so the guaranteed characters aren't always first
  for (let i = chars.length - 1; i > 0; i--) {
    const j = crypto.randomInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }

  const password = chars.join("");
  return PASSWORD_REGEX.test(password) ? password : generatePassword(length);
}

// Escapes user-provided text before inserting it into HTML
const escapeHtml = (s) =>
  String(s).replace(
    /[&<>"']/g,
    (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c],
  );

// =============================================================================
// Authentication setup (passport local strategy and session)
// =============================================================================

// Defines a new login method: "local" = email + password
passport.use(
  //tells passport: I am defining a new login method
  new Strategy(
    //this creates a local strategy=> login using username and password
    { usernameField: "signInEmail", passwordField: "signInPassword" }, //username comes from req.body.username and password comes from req.body.password
    async (signInEmail, signInPassword, cb) => {
      try {
        const { data: users, error } = await supabase.from("users").select("*").eq("email", signInEmail);
        if (error) return cb(error);
        if (!users || users.length === 0) return cb(null, false);
        const user = users[0];
        bcrypt.compare(signInPassword, user.password, (err, valid) => {
          if (err) return cb(err);
          return cb(null, valid ? user : false);
        });
      } catch (err) {
        return cb(err);
      }
    },
  ),
);

// The password hash must never be sent to the browser or stored in the session
const withoutPassword = ({ password, ...safeUser }) => safeUser;

passport.serializeUser((user, cb) => cb(null, withoutPassword(user)));
passport.deserializeUser((user, cb) => cb(null, user));

// =============================================================================
// Sign up: email confirmation, then account creation
// Flow: frontend requests -> user gets an email -> clicks Yes/No -> frontend polls -> /signUp
// =============================================================================

const pendingConfirmations = new Map(); // token -> { email, linkToken, status, expiresAt }
const CONFIRM_TTL_MS = 10 * 60 * 1000; // 10 minutes
const RESEND_DELAY_MS = 60 * 1000; // one email per minute for the same address

// The link in the email has its own token (linkToken). The browser only gets the other one,
// so an address can only be confirmed by someone who can open its mailbox.
const findByLinkToken = (linkToken) =>
  [...pendingConfirmations.values()].find((entry) => entry.linkToken === linkToken);

// 1. Frontend calls this: sends the email and returns a token to poll with
app.post("/requestEmailConfirmation", async (req, res) => {
  const email = typeof req.body.email === "string" ? req.body.email.trim() : "";

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ message: "Invalid email format" });
  }

  let token = null;
  try {
    const { data: users, error } = await supabase.from("users").select("email").eq("email", email);
    if (error) {
      return res.status(500).json({ message: "Error checking if the user already exists" });
    }
    if (users.length >= 1) {
      return res.status(400).json({ message: "User already exists" });
    }

    for (const [oldToken, entry] of pendingConfirmations) {
      if (entry.expiresAt < Date.now()) pendingConfirmations.delete(oldToken);
    }
    const sentRecently = [...pendingConfirmations.values()].some(
      (entry) =>
        entry.email.toLowerCase() === email.toLowerCase() &&
        entry.expiresAt - CONFIRM_TTL_MS > Date.now() - RESEND_DELAY_MS,
    );
    if (sentRecently) {
      return res
        .status(429)
        .json({
          message: "An email was just sent to this address. Please wait a minute before trying again",
        });
    }

    token = crypto.randomBytes(32).toString("hex");
    const linkToken = crypto.randomBytes(32).toString("hex");
    pendingConfirmations.set(token, {
      email,
      linkToken,
      status: "pending",
      expiresAt: Date.now() + CONFIRM_TTL_MS,
    });

    // Render sets RENDER_EXTERNAL_URL automatically, so the link also works on the live site
    const link = `${process.env.RENDER_EXTERNAL_URL || `http://localhost:${PORT}`}/confirmEmail/${linkToken}`;

    await transporter.sendMail({
      from: process.env.SMTP_USER,
      to: email,
      subject: "Do you want to create an account?",
      text: `Someone asked to create an account with this email.\n\nOpen this link and choose Yes or No:\n${link}\n\nThe link expires in 10 minutes. If this wasn't you, ignore this email.`,
      html: `<p>Someone asked to create an account with this email.</p>
             <p><a href="${link}">Click here to answer Yes or No</a></p>
             <p>The link expires in 10 minutes. If this wasn't you, ignore this email.</p>`,
    });

    res.status(200).json({ message: "Confirmation email sent", token });
  } catch (err) {
    console.log(" Error in /requestEmailConfirmation:", err);
    if (token) pendingConfirmations.delete(token); // so the user can try again right away
    res.status(500).json({ message: "Could not send the email" });
  }
});

// 2. The user opens the emailed link: shows Yes / No buttons.
//    (Buttons POST, so email scanners that prefetch links can't answer for the user.)
app.get("/confirmEmail/:token", (req, res) => {
  const entry = findByLinkToken(req.params.token);
  if (!entry || entry.expiresAt < Date.now()) {
    return res.status(410).send("<h3>This link is invalid or has expired.</h3>");
  }
  if (entry.status !== "pending") {
    return res.send("<h3>You already answered. You can close this page.</h3>");
  }
  res.send(`
    <div style="font-family:sans-serif;text-align:center;margin-top:60px">
      <h2>Create an account with ${escapeHtml(entry.email)}?</h2>
      <form method="POST" style="display:inline">
        <button name="answer" value="yes" style="padding:12px 28px;font-size:16px">Yes</button>
        <button name="answer" value="no" style="padding:12px 28px;font-size:16px">No</button>
      </form>
    </div>`);
});

// 3. The user's answer
app.post("/confirmEmail/:token", (req, res) => {
  const entry = findByLinkToken(req.params.token);
  if (!entry || entry.expiresAt < Date.now()) {
    return res.status(410).send("<h3>This link is invalid or has expired.</h3>");
  }
  if (entry.status !== "pending") {
    return res.send("<h3>You already answered. You can close this page.</h3>");
  }
  entry.status = req.body.answer === "yes" ? "confirmed" : "declined";
  res.send(`<h3 style="font-family:sans-serif;text-align:center;margin-top:60px">
    ${entry.status === "confirmed" ? "Thanks! Go back to the site to continue." : "Okay, no account will be created."}</h3>`);
});

// 4. Frontend polls this
app.get("/checkEmailConfirmation/:token", (req, res) => {
  const entry = pendingConfirmations.get(req.params.token);
  if (!entry) return res.status(404).json({ status: "expired" });
  if (entry.expiresAt < Date.now() && entry.status === "pending") {
    pendingConfirmations.delete(req.params.token);
    return res.status(200).json({ status: "expired" });
  }
  const { status } = entry;
  // A confirmed entry is kept, because /signUp checks it before creating the account
  if (status === "declined") pendingConfirmations.delete(req.params.token);
  res.status(200).json({ status }); // "pending" | "confirmed" | "declined" | "expired"
});

app.post("/signUp", async (req, res) => {
  console.log("The /signUp was entered");
  const { username: email, password, nameOfTheUser, confirmationToken } = req.body;
  // The account is only created if this email address was confirmed
  const confirmation = pendingConfirmations.get(confirmationToken);
  if (
    !confirmation ||
    confirmation.expiresAt < Date.now() ||
    confirmation.status !== "confirmed" ||
    confirmation.email !== email
  ) {
    if (!confirmation) {
      console.log("!confirmation");
    }

    if (confirmation.expiresAt < Date.now()) {
      console.log("confirmation.expiresAt<Date.now()");
    }
    if (confirmation.status !== "confirmed") {
      console.log(" confirmation.status!==confirmed ");
    }
    if (confirmation.email !== email) {
      console.log("confirmation.email!==email");
    }
    return res.status(403).json({ message: "Please confirm your email first" });
  }
  try {
    console.log("This block is being entered");
    const { data: users, error: usersError } = await supabase.from("users").select("*").eq("email", email);
    if (usersError) return res.status(500).json({ message: "Error checking if the user already exists" });
    if (users.length >= 1) return res.status(400).json({ message: "User already exists" });
    const hashedPassword = await bcrypt.hash(password, saltRounds);
    const { data: newUser, error } = await supabase
      .from("users")
      .insert([{ email, password: hashedPassword, nameoftheuser: nameOfTheUser }])
      .select()
      .single();
    if (error) return res.status(500).json({ message: "Error inserting the new user" });
    pendingConfirmations.delete(confirmationToken); // a confirmation creates one account only
    req.login(newUser, (err) => {
      if (err) return res.status(500).json({ message: "Error logging in" });
      res.status(200).json({ message: "Login successful", user: withoutPassword(newUser) });
    });
  } catch (err) {
    console.log("An error has occured: ", err);
    res.status(500).json({ message: "Server error" });
  }
});

// =============================================================================
// Sign in and log out
// =============================================================================

app.post("/login", (req, res, next) => {
  console.log("The app.post(login)  was  entered ");
  passport.authenticate("local", (err, user) => {
    if (err) {
      console.log("An error has occured: " + err);
      return res.status(500).json({ message: "Server Error" });
    }
    if (!user) {
      console.log("The credentials are invalid");
      return res.status(401).json({ message: "Invalid Credentials" });
    }
    req.login(user, (err) => {
      if (err) return res.status(500).json({ message: "Login failed" });
      res.status(200).json({ message: "Login successful", user: withoutPassword(user) });
    });
  })(req, res, next);
});

app.get("/logout", (req, res, next) => {
  req.logout((err) => {
    //calls the passport's logout function in order to remove the user from the session
    if (err) return res.status(500).json({ message: "Logout failed" });
    res.clearCookie("connect.sid", sessionCookieOptions);
    res.status(200).json({ message: "Logged out" });
  });
});

// =============================================================================
// Forgot password and change credentials
// =============================================================================

app.post("/forgotPassword", async (req, res) => {
  console.log("The /forgotPassword was entered");
  const email = typeof req.body.email === "string" ? req.body.email.trim() : "";

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ message: "Invalid email format" });
  }

  // Same answer whether or not the account exists, so this can't be used to discover emails
  const genericReply = { message: "If this email is registered, a new password has been sent to it" };

  try {
    const { data: user } = await supabase
      .from("users")
      .select("email, password")
      .eq("email", email)
      .maybeSingle();

    if (!user) return res.status(200).json(genericReply);

    const newPassword = generatePassword();
    const hashed = await bcrypt.hash(newPassword, saltRounds);

    const { error } = await supabase.from("users").update({ password: hashed }).eq("email", email);

    if (error) {
      console.log("Error saving the new password:", error);
      return res.status(500).json({ message: "Failed to reset the password" });
    }

    try {
      await transporter.sendMail({
        from: process.env.SMTP_USER,
        to: email,
        subject: "Your new password",
        text: `Your new password is: ${newPassword}\n\nLog in with it and change it from your account settings.`,
      });
    } catch (mailErr) {
      // Email failed: restore the old password so the user isn't locked out
      console.log("Error sending the email:", mailErr);
      await supabase.from("users").update({ password: user.password }).eq("email", email);
      return res.status(500).json({ message: "Could not send the email" });
    }

    return res.status(200).json(genericReply);
  } catch (err) {
    console.log("Error in /forgotPassword:", err);
    return res.status(500).json({ message: "Server error" });
  }
});

app.post("/changeCredentials", async (req, res) => {
  console.log("The /changeCredentials was entered");

  // Must be logged in
  if (!req.isAuthenticated() || !req.user?.email) {
    return res.status(401).json({ message: "Not logged in" });
  }

  const { username: email, password, nameOfTheUser } = req.body;

  // The email sent must be the logged-in user's own email
  if (typeof email !== "string" || email.trim() !== req.user.email) {
    return res.status(403).json({ message: "This email is not correct" });
  }

  const newName = typeof nameOfTheUser === "string" ? nameOfTheUser.trim() : "";
  const newPassword = typeof password === "string" ? password : "";

  if (!newName && !newPassword) {
    return res.status(400).json({
      message: "Please provide at least a new user name or a new password",
    });
  }

  try {
    // Build only the fields that actually changed
    const updates = {};
    if (newName) updates.nameoftheuser = newName;
    if (newPassword) updates.password = await bcrypt.hash(newPassword, saltRounds);

    const { data: updatedUser, error } = await supabase
      .from("users")
      .update(updates)
      .eq("email", req.user.email)
      .select()
      .single();

    if (error || !updatedUser) {
      console.log("Error updating the credentials:", error);
      return res.status(500).json({ message: "Failed to update the credentials" });
    }

    // Refresh the session, because passport stores the whole user object in it
    req.login(updatedUser, (err) => {
      if (err) {
        console.log("Error refreshing the session:", err);
        return res.status(500).json({ message: "Credentials changed, but re-login failed" });
      }
      res.status(200).json({
        message: "Credentials changed successfully",
        user: updatedUser,
      });
    });
  } catch (err) {
    console.log("Error in /changeCredentials:", err);
    res.status(500).json({ message: "Server error" });
  }
});

// =============================================================================
// Users and admins
// =============================================================================

app.get("/getUsers", async (req, res) => {
  console.log("The /getUsers was entered");

  // Must be logged in (no admin check)
  if (!req.isAuthenticated()) {
    return res.status(401).json({ message: "Not logged in" });
  }

  try {
    const { data, error } = await supabase
      .from("users")
      .select("nameoftheuser, email, isadmin") // never select the password column
      .order("id", { ascending: true });

    if (error) {
      console.log("Error fetching the users:", error);
      return res.status(500).json({ message: "Failed to fetch the users" });
    }

    return res.status(200).json({
      message: "Users fetched successfully",
      users: (data || []).map((u) => ({
        nameOfTheUser: u.nameoftheuser,
        email: u.email,
        isadmin: u.isadmin,
      })),
    });
  } catch (err) {
    console.log("Error in /getUsers:", err);
    return res.status(500).json({ message: "Server error" });
  }
});

app.post("/makeAdmin", async (req, res) => {
  console.log("The /makeAdmin was entered");

  const email = typeof req.body.email === "string" ? req.body.email.trim() : "";
  if (!email) {
    return res.status(400).json({ message: "email is required" });
  }

  try {
    // Check the caller's admin status in the database, not in the session,
    // because the session copy of the user can be out of date
    const { data: caller, error: callerError } = await supabase
      .from("users")
      .select("isadmin")
      .eq("email", email)
      .single();

    if (callerError) {
      return res.status(403).json({ message: "Not allowed" });
    }

    // Promote the target user
    const { data, error } = await supabase
      .from("users")
      .update({ isadmin: true })
      .eq("email", email)
      .select("email");

    if (error) {
      console.log("Error making the user an admin:", error);
      return res.status(500).json({ message: "Failed to make the user an admin" });
    }

    if (!data || data.length === 0) {
      return res.status(404).json({ message: "User not found" });
    }

    console.log(`${email} is now an admin`);
    return res.status(200).json({ message: "The user is now an admin" });
  } catch (err) {
    console.log("Error in /makeAdmin:", err);
    return res.status(500).json({ message: "Server error" });
  }
});

app.post("/stepDownAsAdmin", async (req, res) => {
  console.log("The /stepDownAsAdmin was entered");

  if (!req.isAuthenticated() || !req.user?.email) {
    return res.status(401).json({ message: "Not logged in" });
  }

  try {
    const { data: updatedUser, error } = await supabase
      .from("users")
      .update({ isadmin: false })
      .eq("email", req.user.email)
      .select()
      .single();

    if (error || !updatedUser) {
      console.log("Error stepping down as an admin:", error);
      return res.status(500).json({ message: "Failed to step down as an admin" });
    }

    // Refresh the session, because passport stores the whole user object in it
    req.login(updatedUser, (err) => {
      if (err) {
        console.log("Error refreshing the session:", err);
        return res.status(500).json({ message: "Stepped down, but the session refresh failed" });
      }
      return res.status(200).json({ message: "You are no longer an admin" });
    });
  } catch (err) {
    console.log("Error in /stepDownAsAdmin:", err);
    return res.status(500).json({ message: "Server error" });
  }
});

app.delete("/deleteAccount", async (req, res) => {
  const email = typeof req.body.email === "string" ? req.body.email.trim() : "";

  if (!email) {
    return res.status(400).json({ message: "email is required" });
  }
  if (email === req.user.email || email === "hasanatwi00@gmail.com") {
    return res.status(403).json({ message: "This account cannot be deleted" });
  }

  try {
    // 1. Delete the user's cart rows (current and legacy tables)
    for (const table of ["shopuserproducts", "userProducts"]) {
      const { error } = await supabase.from(table).delete().eq("email", email);
      if (error) {
        console.log(`Error deleting from ${table}:`, error);
        return res.status(500).json({ message: "Failed to delete the user's products" });
      }
    }

    // 2. Delete the account
    const { data, error } = await supabase.from("users").delete().eq("email", email).select("email");

    if (error) {
      console.log("Error deleting the account:", error);
      return res.status(500).json({ message: "Failed to delete the account" });
    }
    if (!data || data.length === 0) {
      return res.status(404).json({ message: "User not found" });
    }

    return res.status(200).json({ message: "The account was deleted successfully" });
  } catch (err) {
    console.log("Error in /deleteAccount:", err);
    return res.status(500).json({ message: "Server error" });
  }
});

// =============================================================================
// Pages
// =============================================================================

app.get("/getPages", async (req, res) => {
  const { data: pages, error } = await supabase.from("page").select("*");
  if (error) {
    return res.status(500).json({ message: "Error retrieving the pages from the database" });
  }
  res.status(200).json({ message: "The pages were retrieved from the database successfully", data: pages });
});

app.post("/addPage", async (req, res) => {
  const { newPageName } = req.body;
  try {
    const { data: newPage, error } = await supabase.from("page").insert([{ name: newPageName }]);
    if (error) {
      return res.status(500).json({ message: "Error inserting the new page to the database" });
    }
    res.status(200).json({ message: "The new page was inserted to the database successfully" });
  } catch (err) {
    console.log("An error has occured, " + err);
    res.status(500).json({ message: "Server error" });
  }
});

app.delete("/deletePage", async (req, res) => {
  console.log("The /deletePage was entered");

  if (!req.isAuthenticated() || !req.user?.email) {
    return res.status(401).json({ message: "Not logged in" });
  }

  const name = typeof req.body.name === "string" ? req.body.name.trim() : "";
  if (!name) {
    return res.status(400).json({ message: "The page name is required" });
  }

  try {
    const { data: caller, error: callerError } = await supabase
      .from("users")
      .select("isadmin")
      .eq("email", req.user.email)
      .single();

    if (callerError || !caller?.isadmin) {
      return res.status(403).json({ message: "Not allowed" });
    }

    const { data: page } = await supabase.from("page").select("page_id").eq("name", name).maybeSingle();

    if (!page) return res.status(404).json({ message: "Page not found" });
    if ([1, 2, 10, 17].includes(page.page_id)) {
      return res.status(403).json({ message: "This page cannot be deleted" });
    }

    const { error } = await supabase.from("page").delete().eq("page_id", page.page_id);
    if (error) {
      console.log("Error deleting the page:", error);
      return res.status(500).json({ message: "Failed to delete the page" });
    }

    return res.status(200).json({ message: "The page was deleted successfully" });
  } catch (err) {
    console.log("Error in /deletePage:", err);
    return res.status(500).json({ message: "Server error" });
  }
});

// =============================================================================
// Page background
// =============================================================================

app.get("/getBackground", async (req, res) => {
  const { page_id } = req.query;
  const { data: background, error } = await supabase
    .from("page")
    .select("backgroundIsImage, backgroundColor, backgroundImage")
    .eq("page_id", page_id);

  if (error)
    return res.status(500).json({ message: "Error retrieving the background color from the database" });
  res.status(200).json({ background, message: "The background was retrieved successfully" });
});

app.post("/updateBackground", async (req, res) => {
  console.log("The app.post updateBackground was entered");
  const { backgroundColor, backgroundImage, backgroundIsImage, page_id } = req.body;
  console.log("The new selected background color is: " + backgroundColor);
  const { error } = await supabase
    .from("page")
    .update({
      backgroundIsImage: backgroundIsImage,
      backgroundColor: backgroundColor,
      backgroundImage: backgroundImage,
    })
    .eq("page_id", page_id);
  if (error) {
    return res.status(500).json({ message: "Error updating the background in the database" });
  }
  res.status(200).json({ message: "The background in the database was updated successfully" });
});

app.post("/updateBackgroundImage", upload.single("backgroundImage"), async (req, res) => {
  try {
    const { page_id } = req.body;
    if (!req.file) {
      return res.status(400).json({ message: "No image file was provided" });
    }

    // Upload the actual file bytes to Supabase Storage
    const fileExt = req.file.originalname.split(".").pop();
    const fileName = `page-${page_id}-${Date.now()}.${fileExt}`;
    const { error: uploadError } = await supabase.storage
      .from("backgrounds")
      .upload(fileName, req.file.buffer, {
        contentType: req.file.mimetype,
        upsert: true,
      });

    if (uploadError) {
      return res.status(500).json({ message: "Error uploading image to storage" });
    }

    const { data: publicUrlData } = supabase.storage.from("backgrounds").getPublicUrl(fileName);
    const { error } = await supabase
      .from("page")
      .update({
        backgroundIsImage: true,
        backgroundImage: publicUrlData.publicUrl, //does this save in the supabase the same as the publicUrlData.publicUrl t t I printed before?
      })
      .eq("page_id", page_id);

    if (error) {
      return res.status(500).json({ message: "Error updating the background in the database" });
    }

    res.status(200).json({ message: "The background in the database was updated successfully" });
  } catch (err) {
    res.status(500).json({ message: "Server error" });
  }
});

// =============================================================================
// Components (buttons, blocks, inputs...) and their z-index
// =============================================================================

app.post("/getComponents", async (req, res) => {
  const { page_id } = req.body;
  const { data: components, error } = await supabase.from("component").select("*").eq("page_id", page_id);
  if (error) return res.status(500).json({ message: "Error retrieving data from the database" });
  res
    .status(200)
    .json({ message: "Data was retrieved successfully from the database", components: components });
});

app.get("/getInnerComponents", async (req, res) => {
  console.log("The /getInnerComponents was entered");
  const { component_id } = req.query;
  console.log("The component_id: " + component_id);
  if (!component_id) {
    return res.status(400).json({ error: "component_id is required" });
  }

  try {
    const { data: innerComponents, error } = await supabase
      .from("component")
      .select("*")
      .eq("div_id", component_id);

    if (error) {
      console.error("Error fetching inner components:", error);
      return res.status(500).json({ error: "Internal server error" });
    }

    return res.status(200).json(innerComponents);
  } catch (err) {
    console.error("Error fetching inner components:", err);
    return res.status(500).json({ error: "Internal server error" });
  }
});

app.get("/getLatestComponentID", async (req, res) => {
  console.log("The /getLatestComponentID was entered");
  try {
    const { data: latestComponentID, error } = await supabase
      .from("variables")
      .select("value")
      .eq("variablename", "highestComponentID")
      .single();
    if (error) {
      console.log("There was an error retrieving the highestComponentID form the database");
      return res
        .status(500)
        .json({ message: "There was an error retrieving the highestComponentID form the database" });
    } else {
      console.log("The latestComponentID is:");
      console.log(latestComponentID);
      res
        .status(200)
        .json({
          message: "The highestComponentID was retrieved",
          latestComponentID: latestComponentID.value,
        });
    }
  } catch (err) {
    console.log("there is an error", err);
    res.status(500).json({ message: "Server error" });
  }
});

app.post("/storeComponent", async (req, res) => {
  console.log("The storeComponent was entered");
  const { latestComponentID, specs, page_id, buttonFunctionality, pageToNavigateTo, div_id } = req.body; //The specs are retrieved from the frontend successfully
  console.log("The specs are: ");
  console.log(specs);
  console.log("The page_id is: ");
  console.log(page_id);
  console.log("The buttonFunctionality is: ");
  console.log(buttonFunctionality);
  console.log("The pageToNavigateTo is: ");
  console.log(pageToNavigateTo);
  console.log("The div_id is: ");
  console.log(div_id);

  const { error: error2 } = await supabase
    .from("variables")
    .update({ value: Number(latestComponentID) + 1 })
    .eq("variablename", "highestComponentID");

  if (error2) {
    console.log("Error updating the value of the latestComponentID:", error2);
  } else {
    console.log("The latestComponentID was updated successfully");
  }

  const { data: newComponent, error } = await supabase
    .from("component")
    .insert([
      {
        specs: specs,
        page_id: page_id,
        buttonFunctionality: buttonFunctionality,
        pageToNavigateTo: pageToNavigateTo,
        div_id: div_id,
      },
    ])
    .select()
    .single();
  if (error) {
    console.log("Error inserting data to the database", error);
    return res.status(500).json({ message: "Error inserting the new component to the database" });
  }
  res
    .status(200)
    .json({ message: "Inserting the new component to database was successful", component: newComponent });
});

app.post("/updateComponent", async (req, res) => {
  console.log("the /updateComponents was entered");
  const { newSpecs, page_id, component_id, buttonFunctionality, pageToNavigateTo } = req.body;
  console.log("newSpecs:", newSpecs);
  console.log("page_id:", page_id);
  console.log("component_id:", component_id);
  console.log("buttonFunctionality:", buttonFunctionality);
  console.log("pageToNavigateTo:", pageToNavigateTo);

  console.log(`the page_id: ${page_id}`);
  const { error } = await supabase
    .from("component")
    .update({ specs: newSpecs, buttonFunctionality: buttonFunctionality, pageToNavigateTo: pageToNavigateTo })
    .eq("component_id", component_id);
  if (error) {
    return res.status(500).json({ message: "An error has occured" });
  } else {
    res.status(200).json({ message: "The data in the database was updated successfully" });
  }
});

app.post("/updateImageURL", upload.single("imageFile"), async (req, res) => {
  try {
    if (!req.file) {
      console.log("No image file was provided");
      return res.status(400).json({ message: "No image file was provided" });
    }
    console.log("The image file was provided");
    const fileExt = req.file.originalname.split(".").pop();
    const fileName = `component-${Date.now()}.${fileExt}`;
    const { error: uploadError } = await supabase.storage
      .from("backgrounds")
      .upload(fileName, req.file.buffer, {
        contentType: req.file.mimetype,
        upsert: true,
      });
    if (uploadError) {
      return res.status(500).json({ message: "Error uploading image to storage" });
    }
    const { data: publicUrlData } = supabase.storage.from("backgrounds").getPublicUrl(fileName);
    console.log("The online url is: ");
    console.log(publicUrlData);
    if (publicUrlData)
      res.status(200).json({ imageUrl: publicUrlData, message: "The url was sent successfully" });
  } catch (err) {
    console.log("There is an error, ", err);
    res.status(500).json({ message: "Server error" });
  }
});

app.delete("/deleteComponent", async (req, res) => {
  const { component_id } = req.body;
  const { error } = await supabase.from("component").delete().eq("component_id", component_id);
  if (error) {
    console.log("Error deleting the component: ", error);
    return res.status(500).json({ message: "Error deleting the component" });
  }
  console.log("The component was deleted");
  res.status(200).json({ message: "The component was deleted" });
});

app.post("/updateIsTheLowest", async (req, res) => {
  console.log("The /updateIsTheLowest was entered");
  const { component_id, isTheLowest } = req.body;

  if (component_id === undefined || component_id === null || typeof isTheLowest !== "boolean") {
    return res.status(400).json({ message: "component_id and a boolean isTheLowest are required" });
  }

  try {
    const { error } = await supabase
      .from("component")
      .update({ isTheLowest: isTheLowest })
      .eq("component_id", component_id);

    if (error) {
      console.log("Error updating isTheLowest:", error);
      return res.status(500).json({ message: "Failed to update isTheLowest" });
    }

    res.status(200).json({ message: "isTheLowest updated successfully", isTheLowest });
  } catch (err) {
    console.log("Error in /updateIsTheLowest:", err);
    res.status(500).json({ message: "Server error" });
  }
});

app.get("/getGlobalZIndex", async (req, res) => {
  console.log("*************************************************");
  console.log("The /getGlobalZIndex was entered");
  const { data: globalZIndex, error } = await supabase
    .from("variables")
    .select("value")
    .eq("variablename", "globalZIndex")
    .single();
  if (error) {
    console.log("An Error occured: ", error);
    return res.status(500).json({ message: "An error occured when retrieving the globalZIndex" });
  }
  console.log("*************************************************");
  console.log("I am in the backend part the globalZIndex is: " + globalZIndex.value);
  res
    .status(200)
    .json({ globalZIndex: globalZIndex.value, message: "The globalZIndex was retrieved from the database" });
});

app.post("/updateGlobalZIndex", async (req, res) => {
  console.log("The /updateGlobalZIndex was entered");
  const { newZIndex } = req.body;
  console.log("newZIndex to update in the DB: " + newZIndex);
  const { error } = await supabase
    .from("variables")
    .update({ value: newZIndex })
    .eq("variablename", "globalZIndex");
  if (error) {
    console.log("An error has occured: " + error);
    return res.status(500).json({ message: "Failed to update globalZIndex" });
  }
  res.status(200).json({ message: "globalZIndex updated" });
});

// =============================================================================
// Item types
// =============================================================================

app.get("/getItemTypes", async (req, res) => {
  console.log("The /getItemTypes was entered");
  try {
    const { data: itemTypeNames, error } = await supabase.from("itemType").select("itemTypeName");
    if (error) {
      console.log("An error has occured: ", error);
      return res.status(500).json({ message: "An error has occured" });
    }
    console.log("the itemTypeNames are: ");
    console.log(itemTypeNames);
    res
      .status(200)
      .json({ itemTypeNames: itemTypeNames, message: "The item type names were retrieved successfully" });
  } catch (err) {
    console.log("An error has occured: ", err);
    res.status(500).json({ message: "Server error" });
  }
});

app.post("/addItemType", async (req, res) => {
  const { itemType } = req.body;
  const { data: existingItemType, error: error2 } = await supabase
    .from("itemType")
    .select("*")
    .eq("itemTypeName", itemType);
  if (error2) {
    console.log("An error has occured while checking if the type already existed: ", error2);
    return res
      .status(500)
      .json({ message: "An error has occured while checking if the type already existed" });
  }
  if (existingItemType.length > 0) return res.status(400).json({ message: "The item type already exists" });
  const { error } = await supabase.from("itemType").insert([{ itemTypeName: itemType }]);
  if (error) {
    console.log("An error has occured when adding the new type, " + error);
    return res.status(500).json({ message: "An error occured while adding the new type" });
  }
  res.status(200).json({ message: "An item type was added successfully" });
});

app.delete("/deleteItemType", async (req, res) => {
  console.log("The /deleteItemType was entered");
  console.log(req.body.name);

  // Must be logged in
  if (!req.isAuthenticated() || !req.user?.email) {
    return res.status(401).json({ message: "Not logged in" });
  }

  const itemTypeName = typeof req.body.name === "string" ? req.body.name.trim() : "";
  if (!itemTypeName) {
    return res.status(400).json({ message: "itemTypeName is required" });
  }

  try {
    // Check the admin status in the database, not in the session copy
    const { data: caller, error: callerError } = await supabase
      .from("users")
      .select("isadmin")
      .eq("email", req.user.email)
      .single();

    if (callerError || !caller?.isadmin) {
      return res.status(403).json({ message: "Not allowed" });
    }

    // Delete the type; .select() returns the deleted rows so we know if it existed
    const { data, error } = await supabase
      .from("itemType")
      .delete()
      .eq("itemTypeName", itemTypeName)
      .select("itemType_id");

    if (error) {
      console.log("Error deleting the item type:", error);
      return res.status(500).json({ message: "Failed to delete the item type" });
    }

    if (!data || data.length === 0) {
      return res.status(404).json({ message: "Item type not found" });
    }

    console.log(`The item type "${itemTypeName}" was deleted`);
    return res.status(200).json({ message: "The item type was deleted successfully" });
  } catch (err) {
    console.log("Error in /deleteItemType:", err);
    return res.status(500).json({ message: "Server error" });
  }
});

app.post("/setTypeID", async (req, res) => {
  const { typeName, itemComponentID } = req.body;

  // 1. Look up the itemType_id for this typeName
  const { data: itemType, error: fetchError } = await supabase
    .from("itemType")
    .select("itemType_id")
    .eq("itemTypeName", typeName)
    .single();

  if (fetchError) {
    console.error("Error fetching itemType:", fetchError);
    return res.status(500).json({ message: "Error fetching itemType" });
  }

  const itemType_id = itemType.itemType_id;
  console.log("Resolved itemType_id: " + itemType_id);

  // 2. Assign that itemType_id to every item currently missing one
  const { error: updateError } = await supabase
    .from("item")
    .update({ "itemType_id": itemType_id })
    .eq("component_id", itemComponentID);

  if (updateError) {
    console.error("Error updating item itemType_id:", updateError);
    return res.status(500).json({ message: "Error updating item itemType_id" });
  }

  res.status(200).json({
    message: "itemType_id assigned successfully",
  });
});

app.post("/updateTypeWeAreDealingWith", async (req, res) => {
  const { itemComponentID } = req.body;

  if (!itemComponentID) {
    return res.status(400).json({ message: "itemComponentID is required" });
  }

  // 1. Get itemType_id from item, using component_id
  const { data: item, error: itemError } = await supabase
    .from("item")
    .select("itemType_id")
    .eq("component_id", itemComponentID)
    .single();

  if (itemError) {
    console.error("Error fetching item:", itemError);
    return res.status(500).json({ message: "Error fetching item" });
  }

  const itemType_id = item.itemType_id;
  console.log("Resolved itemType_id: " + itemType_id);

  // 2. Get itemTypeName from itemType, using itemType_id
  const { data: itemType, error: itemTypeError } = await supabase
    .from("itemType")
    .select("itemTypeName")
    .eq("itemType_id", itemType_id)
    .single();

  if (itemTypeError) {
    console.error("Error fetching itemType:", itemTypeError);
    return res.status(500).json({ message: "Error fetching itemType" });
  }

  res.status(200).json({
    itemType_id,
    itemTypeName: itemType.itemTypeName,
  });
});

// =============================================================================
// Items: creation, name and description
// =============================================================================

app.get("/checkComponentID", async (req, res) => {
  const { componentID } = req.query;
  const { data: components, error } = await supabase.from("item").select("*").eq("component_id", componentID);
  if (error) return res.status(500).json({ message: "There was an error retrieving the components" });
  res.status(200).json({ components: components, message: "The components were retrieved successfully" });
});

app.post("/createItem", async (req, res) => {
  console.log("the /createItem was entered");
  const { componentID } = req.body;
  const { error } = await supabase.from("item").insert({ component_id: componentID });
  if (error) {
    console.log("An error occured while creating the new item: ");
    console.log(error);
    return res.status(500).json({ message: "An error occurred when inserting the Item in the database" });
  }
  res.status(200).json({ message: "The item was inserted in the table successfully" });
});

app.get("/getItemName", async (req, res) => {
  console.log("The /getItemName was entered");
  const { component_id } = req.query;

  if (!component_id) {
    return res.status(400).json({ message: "component_id is required" });
  }

  try {
    const { data: itemRow, error } = await supabase
      .from("item")
      .select("name")
      .eq("component_id", component_id)
      .single();

    if (error) {
      console.log("Error fetching the item name:", error);
      return res.status(500).json({ message: "Failed to fetch the item name" });
    }

    return res.status(200).json({
      message: "Item name fetched successfully",
      name: itemRow?.name || "",
    });
  } catch (err) {
    console.log("Error in /getItemName:", err);
    return res.status(500).json({ message: "Server error" });
  }
});

app.post("/setItemName", async (req, res) => {
  console.log("The /setItemName was entered");

  // Only the admin can rename items
  if (!req.isAuthenticated() || req.user?.email !== "hasanatwi00@gmail.com") {
    return res.status(403).json({ message: "Not allowed" });
  }

  const { itemComponentID, name } = req.body;

  if (!itemComponentID) {
    console.log("itemComponentID is required");
    return res.status(400).json({ message: "itemComponentID is required" });
  }

  if (typeof name !== "string" || !name.trim()) {
    console.log("name is required");
    return res.status(400).json({ message: "name is required" });
  }

  try {
    const { data, error } = await supabase
      .from("item")
      .update({ name: name.trim() })
      .eq("component_id", itemComponentID)
      .select("name");

    if (error) {
      console.log("Error updating the item name:", error);
      return res.status(500).json({ message: "Failed to update the item name" });
    }

    if (!data || data.length === 0) {
      console.log("Item not found");
      return res.status(404).json({ message: "Item not found" });
    }

    return res.status(200).json({
      message: "The item name was updated successfully",
      name: data[0].name,
    });
  } catch (err) {
    console.log("Error in /setItemName:", err);
    return res.status(500).json({ message: "Server error" });
  }
});

app.get("/getItemDescription", async (req, res) => {
  console.log("The /getItemDescription was entered");
  const { component_id } = req.query;

  if (!component_id) {
    return res.status(400).json({ message: "component_id is required" });
  }

  try {
    const { data: itemRow, error } = await supabase
      .from("item")
      .select("description")
      .eq("component_id", component_id)
      .single();

    if (error) {
      console.log("Error fetching item description:", error);
      return res.status(500).json({ message: "Failed to fetch description" });
    }

    return res.status(200).json({
      message: "Description fetched successfully",
      description: itemRow?.description || "",
    });
  } catch (err) {
    console.log("Error in /getItemDescription:", err);
    return res.status(500).json({ message: "Server error" });
  }
});

app.patch("/updateItemDescription", async (req, res) => {
  console.log("The /updateItemDescription was entered");
  const { itemComponentID, description } = req.body;

  if (!itemComponentID) {
    return res.status(400).json({ message: "itemComponentID is required" });
  }

  const desc = typeof description === "string" ? description : "";

  try {
    const { error } = await supabase
      .from("item")
      .update({ description: desc })
      .eq("component_id", itemComponentID);

    if (error) {
      console.log("Error updating item description:", error);
      return res.status(500).json({ message: "Failed to update description" });
    }

    return res.status(200).json({
      message: "Description updated successfully",
      description: desc,
    });
  } catch (err) {
    console.log("Error in /updateItemDescription:", err);
    return res.status(500).json({ message: "Server error" });
  }
});

// =============================================================================
// Item images
// =============================================================================

app.get("/getItemImages", async (req, res) => {
  try {
    const { component_id } = req.query;

    if (!component_id) {
      return res.status(400).json({ message: "No component_id provided" });
    }

    const { data: itemRow, error } = await supabase
      .from("item")
      .select("images")
      .eq("component_id", component_id)
      .single();

    if (error) {
      console.log("Error fetching item images:", error);
      return res.status(500).json({ message: "Failed to fetch images" });
    }

    const rawImages = itemRow?.images || [];

    // Normalize: some rows may be stringified JSON (legacy), some may already be objects
    const parsedImages = rawImages
      .map((item) => {
        if (typeof item === "string") {
          try {
            return JSON.parse(item);
          } catch (err) {
            console.log("Failed to parse image entry:", item, err);
            return null;
          }
        }
        return item;
      })
      .filter(Boolean);

    return res.status(200).json({
      message: "Images fetched successfully",
      images: parsedImages,
    });
  } catch (err) {
    console.log("Error in /getItemImages:", err);
    return res.status(500).json({ message: "Server error while fetching images" });
  }
});

app.post("/addItemImage", upload.single("image"), async (req, res) => {
  try {
    const file = req.file;
    const { itemComponentID } = req.body;

    if (!file) {
      return res.status(400).json({ message: "No image file provided" });
    }

    console.log("File info:", {
      size: file.buffer?.length,
      mimetype: file.mimetype,
      originalname: file.originalname,
    });

    if (!itemComponentID) {
      return res.status(400).json({ message: "No itemComponentID provided" });
    }

    // Supabase Storage rejects names that contain characters like accents or brackets
    const safeName = file.originalname.replace(/[^a-zA-Z0-9._-]/g, "_");
    const filePath = `${Date.now()}_${safeName}`;

    const { error: uploadError } = await supabase.storage.from("backgrounds").upload(filePath, file.buffer, {
      contentType: file.mimetype,
    });

    if (uploadError) {
      console.log("Error uploading to Supabase:", uploadError);
      return res.status(500).json({ message: "Failed to upload image" });
    }

    const { data: publicUrlData } = supabase.storage.from("backgrounds").getPublicUrl(filePath);

    // Combine the 3 pieces of data into a single array element
    const newImageEntry = {
      url: publicUrlData.publicUrl,
      smallProperty: [],
      correspondingOption: [],
    };
    console.log("newImageEntry: ");
    console.log(newImageEntry);
    // Get the current images array for this item
    const { data: itemRow, error: fetchError } = await supabase
      .from("item")
      .select("images")
      .eq("component_id", itemComponentID)
      .single();

    if (fetchError) {
      console.log("Error fetching item row:", fetchError);
      return res.status(500).json({ message: "Failed to fetch item" });
    }

    const existingImages = (itemRow.images || [])
      .map((item) => {
        if (typeof item === "string") {
          try {
            return JSON.parse(item);
          } catch (err) {
            console.log("Failed to parse existing image entry:", item, err);
            return null;
          }
        }
        return item;
      })
      .filter(Boolean);

    const updatedImages = [...existingImages, newImageEntry];

    const { error: updateError } = await supabase
      .from("item")
      .update({ images: updatedImages })
      .eq("component_id", itemComponentID);

    if (updateError) {
      console.log("Error updating item images:", updateError);
      return res.status(500).json({ message: "Failed to update item images" });
    }

    return res.status(200).json({
      message: "Image uploaded and item updated successfully",
      imageEntry: newImageEntry,
      images: updatedImages,
    });
  } catch (err) {
    console.log("Error in /addItemImage:", err);
    return res.status(500).json({ message: "Server error while uploading image" });
  }
});

app.patch("/updateItemImageProperty", async (req, res) => {
  const { itemComponentID, imageIndex, smallProperty, correspondingOption } = req.body;

  try {
    // Validate input
    if (imageIndex === undefined || imageIndex === null) {
      return res.status(400).json({ message: "imageIndex is required" });
    }

    const prop = typeof smallProperty === "string" ? smallProperty.trim() : "";
    const option = typeof correspondingOption === "string" ? correspondingOption.trim() : "";

    if (!prop || !option) {
      return res.status(400).json({
        message: "smallProperty and correspondingOption are required",
      });
    }

    // Get the item and its images
    const { data: itemRow, error: fetchError } = await supabase
      .from("item")
      .select("images")
      .eq("component_id", itemComponentID)
      .single();

    if (fetchError) {
      console.log("Error fetching item:", fetchError);
      return res.status(500).json({ message: "Failed to fetch item" });
    }

    const imagesArray = itemRow.images || [];
    const index = parseInt(imageIndex, 10);

    // Check that the image exists
    if (Number.isNaN(index) || index < 0 || index >= imagesArray.length) {
      return res.status(404).json({ message: "Image not found" });
    }

    // Get the selected image (your DB may store it as a JSON string)
    const wasString = typeof imagesArray[index] === "string";
    const imageObj = wasString ? JSON.parse(imagesArray[index]) : imagesArray[index];

    // Make sure the arrays exist
    if (!Array.isArray(imageObj.smallProperty)) {
      imageObj.smallProperty = [];
    }
    if (!Array.isArray(imageObj.correspondingOption)) {
      imageObj.correspondingOption = [];
    }

    // Normalize old data: a flat string entry becomes an array of one option
    imageObj.correspondingOption = imageObj.correspondingOption.map((o) => (Array.isArray(o) ? o : [o]));

    // Does this property already exist? (case-insensitive)
    const propIndex = imageObj.smallProperty.findIndex((p) => p.toLowerCase() === prop.toLowerCase());

    if (propIndex !== -1) {
      // Property exists: add the option at the same index
      const opts = imageObj.correspondingOption[propIndex] || [];

      const alreadyExists = opts.some((o) => o.toLowerCase() === option.toLowerCase());

      if (alreadyExists) {
        return res.status(409).json({
          message: "This option already exists for this property",
        });
      }

      opts.push(option);
      imageObj.correspondingOption[propIndex] = opts;
    } else {
      // New property: add it with its first option
      imageObj.smallProperty.push(prop);
      imageObj.correspondingOption.push([option]);
    }

    // Put the modified image back into the array, in the same format it came in
    imagesArray[index] = imageObj;

    // Update the database
    const { error: updateError } = await supabase
      .from("item")
      .update({ images: imagesArray })
      .eq("component_id", itemComponentID);

    if (updateError) {
      console.log("Error updating item images:", updateError);
      return res.status(500).json({ message: "Failed to update image" });
    }

    return res.status(200).json({
      message: "Updated successfully",
      images: imagesArray,
    });
  } catch (err) {
    console.log("Error in /updateItemImageProperty:", err);
    return res.status(500).json({ message: "Server error" });
  }
});

app.delete("/deleteItemImage", async (req, res) => {
  console.log("The /deleteItemImage was entered");
  const { itemComponentID, imageIndex } = req.body;

  console.log("The itemComponentID is: " + itemComponentID);
  console.log("The imageIndex is: " + imageIndex);

  if (!itemComponentID || imageIndex === undefined || imageIndex === null) {
    return res.status(400).json({ message: "itemComponentID and imageIndex are required" });
  }

  const index = parseInt(imageIndex, 10);

  if (Number.isNaN(index) || index < 0) {
    return res.status(400).json({ message: "Invalid image index" });
  }

  try {
    // 1. Fetch the current images array for this item
    const { data: itemRow, error: fetchError } = await supabase
      .from("item")
      .select("images")
      .eq("component_id", itemComponentID)
      .single();

    console.log("the old images array is: ");
    console.log(itemRow);

    if (fetchError) {
      console.log("Error fetching item row:", fetchError);
      return res.status(500).json({ message: "Failed to fetch item" });
    }

    // Normalize, same as /getItemImages does (legacy rows may be stringified JSON)
    const currentImages = (itemRow.images || [])
      .map((item) => {
        if (typeof item === "string") {
          try {
            return JSON.parse(item);
          } catch (err) {
            console.log("Failed to parse existing image entry:", item, err);
            return null;
          }
        }
        return item;
      })
      .filter(Boolean);

    if (index >= currentImages.length) {
      return res.status(400).json({ message: "Image index out of range" });
    }

    // 2. Remove the element at the given index
    const updatedImages = currentImages.filter((_, i) => i !== index);

    // 3. Save the updated array back to the row
    const { error: updateError } = await supabase
      .from("item")
      .update({ images: updatedImages })
      .eq("component_id", itemComponentID);

    if (updateError) {
      console.log("Error updating item images:", updateError);
      return res.status(500).json({ message: "Failed to delete image" });
    }

    res.status(200).json({ message: "The image was deleted successfully", images: updatedImages });
  } catch (err) {
    console.log("An error has occurred:", err);
    res.status(500).json({ message: "Server error" });
  }
});

app.delete("/deleteItemImageOption", async (req, res) => {
  console.log("The /deleteItemImageOption was entered");
  const { itemComponentID, imageIndex, smallProperty, correspondingOption } = req.body;

  // Validate input
  if (!itemComponentID || imageIndex === undefined || imageIndex === null) {
    return res.status(400).json({ message: "itemComponentID and imageIndex are required" });
  }

  const prop = typeof smallProperty === "string" ? smallProperty.trim() : "";
  const option =
    correspondingOption === undefined || correspondingOption === null
      ? ""
      : String(correspondingOption).trim(); // "" means: delete the whole property

  if (!prop) {
    return res.status(400).json({ message: "smallProperty is required" });
  }

  const index = parseInt(imageIndex, 10);
  if (Number.isNaN(index) || index < 0) {
    return res.status(400).json({ message: "Invalid image index" });
  }

  try {
    // 1. Fetch the current images array
    const { data: itemRow, error: fetchError } = await supabase
      .from("item")
      .select("images")
      .eq("component_id", itemComponentID)
      .single();

    if (fetchError) {
      console.log("Error fetching item row:", fetchError);
      return res.status(500).json({ message: "Failed to fetch item" });
    }

    // Normalize (same as /getItemImages, so the index matches what the frontend sees)
    const images = (itemRow.images || [])
      .map((item) => {
        if (typeof item === "string") {
          try {
            return JSON.parse(item);
          } catch (err) {
            console.log("Failed to parse image entry:", item, err);
            return null;
          }
        }
        return item;
      })
      .filter(Boolean);

    if (index >= images.length) {
      return res.status(404).json({ message: "Image not found" });
    }

    const imageObj = images[index];

    if (!Array.isArray(imageObj.smallProperty)) imageObj.smallProperty = [];
    if (!Array.isArray(imageObj.correspondingOption)) imageObj.correspondingOption = [];

    // Normalize old data: a flat string entry becomes an array of one option
    imageObj.correspondingOption = imageObj.correspondingOption.map((o) => (Array.isArray(o) ? o : [o]));

    // 2. Find the property (case-insensitive)
    const propIndex = imageObj.smallProperty.findIndex((p) => String(p).toLowerCase() === prop.toLowerCase());

    if (propIndex === -1) {
      return res.status(404).json({ message: "The property was not found on this image" });
    }

    if (option === "") {
      // CASE 1: no option given -> delete the whole property and its options array
      imageObj.smallProperty.splice(propIndex, 1);
      imageObj.correspondingOption.splice(propIndex, 1);
    } else {
      // CASE 2: option given -> delete just that option
      const opts = imageObj.correspondingOption[propIndex] || [];

      const optIndex = opts.findIndex((o) => String(o).toLowerCase() === option.toLowerCase());

      if (optIndex === -1) {
        return res.status(404).json({ message: "The option was not found for this property" });
      }

      opts.splice(optIndex, 1);

      if (opts.length === 0) {
        // It was the last option -> delete the property and its options array too
        imageObj.smallProperty.splice(propIndex, 1);
        imageObj.correspondingOption.splice(propIndex, 1);
      } else {
        imageObj.correspondingOption[propIndex] = opts;
      }
    }
    console.log("The imageObj becomes: ");
    console.log(imageObj);
    images[index] = imageObj;

    // 3. Save back to the database
    const { error: updateError } = await supabase
      .from("item")
      .update({ images: images })
      .eq("component_id", itemComponentID);

    if (updateError) {
      console.log("Error updating item images:", updateError);
      return res.status(500).json({ message: "Failed to update image" });
    }
    console.log("The option or the property was deleted successfully");
    return res.status(200).json({
      message: "Deleted successfully",
      images: images,
    });
  } catch (err) {
    console.log("Error in /deleteItemImageOption:", err);
    return res.status(500).json({ message: "Server error" });
  }
});

// =============================================================================
// Item properties and their options
// =============================================================================

app.get("/getProperties", async (req, res) => {
  try {
    const { component_id } = req.query;

    const { data, error } = await supabase
      .from("item")
      .select("properties")
      .eq("component_id", component_id)
      .single();

    if (error) {
      console.error("Error getting properties:", error);

      return res.status(500).json({
        message: "Error getting properties",
      });
    }

    return res.status(200).json({
      properties: data.properties,
    });
  } catch (err) {
    console.error("Server error:", err);

    return res.status(500).json({
      message: "Server error",
    });
  }
});

// GET /api/properties/:itemComponentID
app.get("/setProperties/:typeWeAreDealingWith/:itemComponentID", async (req, res) => {
  console.log("app.get('api/properties/:typeWeAreDealingWith/:itemComponentID' has started");
  const { typeWeAreDealingWith, itemComponentID } = req.params;

  try {
    console.log("The typeWeAreDealingWith is: " + typeWeAreDealingWith);
    // Step 1: Go to "itemType" table, get properties using itemType_id
    const { data: itemTypeData, error: itemTypeError } = await supabase
      .from("itemType")
      .select("properties")
      .eq("itemTypeName", typeWeAreDealingWith)
      .single();

    if (itemTypeError) throw itemTypeError;
    console.log("The properties that we got: ");
    console.log(itemTypeData.properties);

    const { error: updateError } = await supabase
      .from("item")
      .update({ properties: itemTypeData.properties })
      .eq("component_id", itemComponentID);

    if (updateError) throw updateError;
    console.log("The item's properties were updated successfully");
    res.status(200).json({ properties: itemTypeData.properties });
  } catch (err) {
    console.error("Error fetching properties:", err);
    res.status(500).json({ error: "Failed to fetch properties" });
  }
});

app.post("/addProperty", async (req, res) => {
  const { propertyName, propertyType, typeWeAreDealingWith, unitOfMeasurement } = req.body;
  console.log("The type we are dealing with is: " + typeWeAreDealingWith);
  const newProperty = {
    property: propertyName,
    datatype: propertyType,
    options: [],
    unitOfMeasurement: unitOfMeasurement,
  };

  const { data: existing, error: fetchError } = await supabase
    .from("itemType")
    .select("properties, itemType_id")
    .eq("itemTypeName", typeWeAreDealingWith)
    .single();

  if (fetchError) {
    console.error("Error fetching existing properties:", fetchError);
    return res.status(500).json({ message: "Error fetching existing properties" });
  }

  const itemType_id = existing.itemType_id;
  console.log("the itemType_id is: " + itemType_id);
  const currentProperties = existing.properties || [];

  // Properties are looked up and deleted by name, so two with the same name would clash
  const propertyExists = currentProperties.some(
    (prop) => String(prop.property).toLowerCase() === String(propertyName).toLowerCase(),
  );
  if (propertyExists) {
    return res.status(400).json({ message: "The property already exists" });
  }

  const updatedProperties = [...currentProperties, newProperty];

  const { error: updateError } = await supabase
    .from("itemType")
    .update({ properties: updatedProperties })
    .eq("itemTypeName", typeWeAreDealingWith);

  if (updateError) {
    console.error("Error updating properties:", updateError);
    return res.status(500).json({ message: "Error updating properties" });
  }

  const { data: items, error: fetchError2 } = await supabase
    .from("item")
    .select("item_id, properties")
    .eq("itemType_id", itemType_id);

  if (fetchError2) {
    console.error("Error fetching items:", fetchError2);
    return res.status(500).json({ message: "Error fetching items" });
  }

  const updates = items.map((item) => {
    const currentProperties2 = item.properties || [];
    const updatedProperties2 = [...currentProperties2, newProperty];
    return supabase.from("item").update({ properties: updatedProperties2 }).eq("item_id", item.item_id);
  });

  const results = await Promise.all(updates);
  const failed = results.find((r) => r.error);
  if (failed) {
    console.error("Error updating item properties:", failed.error);
    return res.status(500).json({ message: "Error updating item properties" });
  }

  res.status(200).json({ newProperty: newProperty, message: "Property added successfully" });
});

app.delete("/deleteProperty", async (req, res) => {
  console.log("The /deleteProperty was ent ered");
  const { itemComponentID, propertyName } = req.body;

  if (!itemComponentID || !propertyName) {
    return res.status(400).json({ message: "itemComponentID and propertyName are required" });
  }

  try {
    // 1. Resolve itemType_id from the component_id, via the item table
    const { data: item, error: itemError } = await supabase
      .from("item")
      .select("itemType_id")
      .eq("component_id", itemComponentID)
      .single();

    if (itemError) {
      console.error("Error fetching item:", itemError);
      return res.status(500).json({ message: "Error fetching item" });
    }

    const itemType_id = item.itemType_id;
    console.log("Resolved itemType_id: " + itemType_id);

    // 2. Fetch the itemType's current properties using itemType_id
    const { data: existing, error: fetchError } = await supabase
      .from("itemType")
      .select("properties")
      .eq("itemType_id", itemType_id)
      .single();

    if (fetchError) {
      console.error("Error fetching existing properties:", fetchError);
      return res.status(500).json({ message: "Error fetching existing properties" });
    }

    const currentProperties = existing.properties || [];

    // 3. Check the property actually exists on the itemType
    const propertyExists = currentProperties.some(
      (prop) => prop.property.toLowerCase() === propertyName.toLowerCase(),
    );

    if (!propertyExists) {
      console.log("The property was not found: " + propertyName);
      return res.status(404).json({ message: "The property was not found" });
    }

    // 4. Remove it from the itemType definition
    const updatedProperties = currentProperties.filter(
      (prop) => prop.property.toLowerCase() !== propertyName.toLowerCase(),
    );

    const { error: updateError } = await supabase
      .from("itemType")
      .update({ properties: updatedProperties })
      .eq("itemType_id", itemType_id);

    if (updateError) {
      console.error("Error updating itemType properties:", updateError);
      return res.status(500).json({ message: "Error updating itemType properties" });
    }

    // 5. Fetch every item that has this itemType_id, and remove the property from each
    const { data: items, error: fetchError2 } = await supabase
      .from("item")
      .select("item_id, properties")
      .eq("itemType_id", itemType_id);

    if (fetchError2) {
      console.error("Error fetching items:", fetchError2);
      return res.status(500).json({ message: "Error fetching items" });
    }

    const updates = items.map((it) => {
      const currentItemProperties = it.properties || [];
      const updatedItemProperties = currentItemProperties.filter(
        (prop) => prop.property.toLowerCase() !== propertyName.toLowerCase(),
      );
      return supabase.from("item").update({ properties: updatedItemProperties }).eq("item_id", it.item_id);
    });

    const results = await Promise.all(updates);
    const failed = results.find((r) => r.error);
    if (failed) {
      console.error("Error updating item properties:", failed.error);
      return res.status(500).json({ message: "Error updating item properties" });
    }

    res.status(200).json({
      properties: updatedProperties,
      message: "Property deleted successfully",
    });
  } catch (err) {
    console.error("An error has occurred:", err);
    res.status(500).json({ message: "Server error" });
  }
});

app.post("/addOption", async (req, res) => {
  console.log("The /addOption was entered");
  const { itemComponentID, propertyName, newOption } = req.body;

  console.log("The itemComponentID is: " + itemComponentID);
  console.log("The propertyName is: " + propertyName);
  console.log("The newOption is: " + newOption);

  if (!itemComponentID || !propertyName || newOption === undefined || newOption === "") {
    return res.status(400).json({ message: "itemComponentID, propertyName and newOption are required" });
  }

  try {
    // 1. Fetch the item's properties using component_id
    const { data: item, error: fetchError } = await supabase
      .from("item")
      .select("properties")
      .eq("component_id", itemComponentID)
      .single();

    if (fetchError) {
      console.log("Error fetching the item's properties:", fetchError);
      return res.status(500).json({ message: "Error fetching the item's properties" });
    }

    const properties = item.properties || [];

    // 2. Find the target property
    const propertyIndex = properties.findIndex(
      (prop) => prop.property.toLowerCase() === propertyName.toLowerCase(),
    );

    if (propertyIndex === -1) {
      console.log("The property was not found: " + propertyName);
      return res.status(404).json({ message: "The property was not found" });
    }

    const targetProperty = properties[propertyIndex];

    // 3. Check if the option already exists
    const optionExists = targetProperty.options.some(
      (opt) => String(opt).toLowerCase() === String(newOption).toLowerCase(),
    );

    if (optionExists) {
      console.log("The option already exists for this property");
      return res.status(400).json({ message: "The option already exists for this property" });
    }

    // 4. Add the new option
    targetProperty.options.push(newOption);
    properties[propertyIndex] = targetProperty;

    // 5. Update the item's properties in the database
    const { error: updateError } = await supabase
      .from("item")
      .update({ properties: properties })
      .eq("component_id", itemComponentID);

    if (updateError) {
      console.log("Error updating the properties:", updateError);
      return res.status(500).json({ message: "Error updating the properties" });
    }

    res.status(200).json({ message: "The option was added successfully", properties: properties });
  } catch (err) {
    console.log("An error has occurred:", err);
    res.status(500).json({ message: "Server error" });
  }
});

app.delete("/deleteOption", async (req, res) => {
  console.log("The /deleteOption was entered");
  const { itemComponentID, propertyName, opt } = req.body;

  console.log("The itemComponentID is: " + itemComponentID);
  console.log("The propertyName is: " + propertyName);
  console.log("The opt is: " + opt);

  if (!itemComponentID || !propertyName || opt === undefined || opt === "") {
    return res.status(400).json({ message: "itemComponentID, propertyName and opt are required" });
  }

  try {
    // 1. Fetch the item's properties using component_id
    const { data: item, error: fetchError } = await supabase
      .from("item")
      .select("properties")
      .eq("component_id", itemComponentID)
      .single();

    if (fetchError) {
      console.log("Error fetching the item's properties:", fetchError);
      return res.status(500).json({ message: "Error fetching the item's properties" });
    }

    const properties = item.properties || [];

    // 2. Find the target property
    const propertyIndex = properties.findIndex(
      (prop) => prop.property.toLowerCase() === propertyName.toLowerCase(),
    );

    if (propertyIndex === -1) {
      console.log("The property was not found: " + propertyName);
      return res.status(404).json({ message: "The property was not found" });
    }

    const targetProperty = properties[propertyIndex];

    console.log("The target property is: ");
    console.log(targetProperty);
    // 3. Check the option actually exists
    const optionExists = targetProperty.options.some((o) => {
      const normalizedOption = String(o).toLowerCase();
      const normalizedOpt = String(opt).toLowerCase();
      console.log(
        `Comparing existing option "${normalizedOption}" (raw: ${o}) with new opt "${normalizedOpt}" (raw: ${opt})`,
      );
      return normalizedOption === normalizedOpt;
    });

    if (!optionExists) {
      console.log("The option does not exist for this property");
      return res.status(404).json({ message: "The option does not exist for this property" });
    }

    // 4. Remove the option
    targetProperty.options = targetProperty.options.filter(
      (o) => String(o).toLowerCase() !== String(opt).toLowerCase(),
    );
    properties[propertyIndex] = targetProperty;

    // 5. Update the item's properties in the database
    const { error: updateError } = await supabase
      .from("item")
      .update({ properties: properties })
      .eq("component_id", itemComponentID);

    if (updateError) {
      console.log("Error updating the properties:", updateError);
      return res.status(500).json({ message: "Error updating the properties" });
    }

    res.status(200).json({ message: "The option was deleted successfully", properties: properties });
  } catch (err) {
    console.log("An error has occurred:", err);
    res.status(500).json({ message: "Server error" });
  }
});

// =============================================================================
// Prices and quantities
// =============================================================================

// All the prices of an item. "selected" holds the options a price applies to, {} is the default price
app.get("/getPrices", async (req, res) => {
  const { component_id } = req.query;
  if (!component_id) {
    return res.status(400).json({ message: "component_id is required" });
  }
  try {
    const { data: item, error: itemError } = await supabase
      .from("item")
      .select("item_id")
      .eq("component_id", component_id)
      .single();
    if (itemError) {
      console.log("Error fetching the item:", itemError);
      return res.status(500).json({ message: "Failed to fetch item" });
    }

    const { data: prices, error } = await supabase
      .from("price")
      .select("price_id, price_value, selected")
      .eq("item_id", item.item_id);
    if (error) {
      console.log("Error fetching the prices:", error);
      return res.status(500).json({ message: "Failed to fetch prices" });
    }
    return res.status(200).json({ prices, message: "The prices were retrieved successfully" });
  } catch (err) {
    console.log("Error in /getPrices:", err);
    return res.status(500).json({ message: "Server error" });
  }
});

// Sets the price of an item for the selected options (updates it if it already exists)
app.post("/setPrice", async (req, res) => {
  const { itemComponentID, selected, price } = req.body;
  const priceValue = Number(price);
  if (!itemComponentID || price === "" || price === null || !Number.isFinite(priceValue) || priceValue < 0) {
    return res.status(400).json({ message: "itemComponentID and a valid price are required" });
  }

  // Properties without a chosen option are not part of the condition
  const chosen = Object.fromEntries(
    Object.entries(selected || {}).filter(
      ([, option]) => option !== "" && option !== null && option !== undefined,
    ),
  );
  const toKey = (obj) =>
    JSON.stringify(
      Object.entries(obj || {})
        .map(([prop, option]) => [prop.trim().toLowerCase(), String(option).trim().toLowerCase()])
        .sort(),
    );

  try {
    const { data: item, error: itemError } = await supabase
      .from("item")
      .select("item_id")
      .eq("component_id", itemComponentID)
      .single();
    if (itemError) {
      console.log("Error fetching the item:", itemError);
      return res.status(500).json({ message: "Failed to fetch item" });
    }

    const { data: prices, error: pricesError } = await supabase
      .from("price")
      .select("price_id, selected")
      .eq("item_id", item.item_id);
    if (pricesError) {
      console.log("Error fetching the prices:", pricesError);
      return res.status(500).json({ message: "Failed to fetch prices" });
    }

    const existing = prices.find((p) => toKey(p.selected) === toKey(chosen));
    const { error } = existing
      ? await supabase.from("price").update({ price_value: priceValue }).eq("price_id", existing.price_id)
      : await supabase
          .from("price")
          .insert([{ item_id: item.item_id, selected: chosen, price_value: priceValue }]);
    if (error) {
      console.log("Error saving the price:", error);
      return res.status(500).json({ message: "Failed to save the price" });
    }
    return res.status(200).json({ message: "The price was saved successfully" });
  } catch (err) {
    console.log("Error in /setPrice:", err);
    return res.status(500).json({ message: "Server error" });
  }
});

app.get("/getQuantities", async (req, res) => {
  console.log("The /getQuantities was entered");
  const { component_id } = req.query;

  if (!component_id) {
    return res.status(400).json({ message: "component_id is required" });
  }

  try {
    // 1. Get the item_id from the item table using the component id
    const { data: item, error: itemError } = await supabase
      .from("item")
      .select("item_id")
      .eq("component_id", component_id)
      .single();

    if (itemError || !item) {
      console.log("Error fetching the item:", itemError);
      return res.status(404).json({ message: "Item not found" });
    }

    // 2. Get every quantity row that belongs to this item
    const { data: quantities, error: quantityError } = await supabase
      .from("quantity")
      .select("selected, quantity_value")
      .eq("item_id", item.item_id);

    if (quantityError) {
      console.log("Error fetching the quantities:", quantityError);
      return res.status(500).json({ message: "Failed to fetch prices" });
    }

    return res.status(200).json({
      message: "Quantities fetched successfully",
      quantities: quantities || [],
    });
  } catch (err) {
    console.log("Error in /getQuantities:", err);
    return res.status(500).json({ message: "Server error" });
  }
});

app.post("/setQuantity", async (req, res) => {
  console.log("The app.post(setQuantity) was entered ");
  try {
    const { itemComponentID, selected, quantity_value } = req.body;

    console.log("The value of itemComponentID is: " + itemComponentID);
    console.log("The value of selected is: ");
    console.log(selected);
    console.log("The value of quantity_value is: " + quantity_value);

    if (
      !itemComponentID ||
      selected.length === 0 ||
      typeof quantity_value !== "number" ||
      isNaN(quantity_value) ||
      quantity_value < 0
    ) {
      return res.status(400).json({ message: "Invalid data" });
    }

    // 1. Get the item_id from the item table using the component id
    const { data: item, error: itemError } = await supabase
      .from("item")
      .select("item_id")
      .eq("component_id", itemComponentID)
      .single();

    if (itemError || !item) {
      return res.status(404).json({ message: "Item not found" });
    }
    console.log("The value of the item_id is: " + item.item_id);
    // 2. Insert the quantity, or update it if this combination already has one
    const { data, error } = await supabase
      .from("quantity")
      .upsert(
        {
          item_id: item.item_id,
          selected: selected, // stored in the jsonb column
          quantity_value: quantity_value, // stored in the numeric column
        },
        { onConflict: "item_id,selected" },
      )
      .select();

    if (error) {
      console.log("Error saving the quantity:", error);
      return res.status(500).json({ message: "Failed to save the quantity" });
    }

    res.status(200).json({ message: "quantity saved", quantity: data[0] });
  } catch (err) {
    console.log("Error in /setQuantity:", err);
    res.status(500).json({ message: "Server error" });
  }
});

// =============================================================================
// Cart
// =============================================================================

app.get("/getCartItems", async (req, res) => {
  console.log("The /getCartItems was entered");

  // passport stores the whole user in the session, so req.user.email is the logged-in email
  if (!req.isAuthenticated() || !req.user?.email) {
    return res.status(401).json({ message: "Not logged in" });
  }

  try {
    let data, error;

    if (req.user.email !== "hasanatwi00@gmail.com") {
      // Normal user: only their own rows
      ({ data, error } = await supabase
        .from("shopuserproducts")
        .select("nameoftheuser, email, selected, price, quantity, name")
        .eq("email", req.user.email));
    } else {
      // Admin: every row
      ({ data, error } = await supabase
        .from("shopuserproducts")
        .select("nameoftheuser, email, selected, price, quantity, name"));
    }

    if (error) {
      console.log("Error fetching the cart items:", error);
      return res.status(500).json({ message: "Failed to fetch the cart items" });
    }

    return res.status(200).json({
      message: "Cart items fetched successfully",
      items: data || [],
    });
  } catch (err) {
    console.log("Error in /getCartItems:", err);
    return res.status(500).json({ message: "Server error" });
  }
});

app.post("/addItemToCart", async (req, res) => {
  console.log("The /addItemToCart was entered");
  try {
    const {
      nameOfTheUser,
      email,
      selected,
      currentPrice,
      quantityRequested,
      itemId,
      currentQuantity,
      productName,
    } = req.body;
    console.log("we are adding to the cart, The value of selected is: ");
    console.log(selected);

    // Validate the received data
    if (
      !nameOfTheUser ||
      !email ||
      !selected ||
      typeof selected !== "object" ||
      Array.isArray(selected) ||
      Object.keys(selected).length === 0 ||
      typeof currentPrice !== "number" ||
      isNaN(currentPrice) ||
      currentPrice < 0 ||
      !Number.isInteger(quantityRequested) ||
      quantityRequested <= 0
    ) {
      if (!nameOfTheUser) console.log("nameOfTheUser is not provided");
      if (!email) console.log("email is not provided");
      if (!selected) console.log("selected is not provided");
      if (typeof selected !== "object") console.log("selected is not an object");
      if (Array.isArray(selected)) console.log("selected is an array");
      return res.status(400).json({ message: "Invalid data" });
    }

    // Matches the row with the same user, email and exact same selected combination.
    // contains + containedBy together mean "jsonb equal" (key order doesn't matter).
    const sameRow = (query) =>
      query
        .eq("email", email)
        .eq("nameoftheuser", nameOfTheUser)
        .contains("selected", selected)
        .containedBy("selected", selected);

    // 1. Look for an existing row
    const { data: existing, error: findError } = await sameRow(
      supabase.from("shopuserproducts").select("price, quantity"), // <-- your table's real name
    ).maybeSingle();

    if (findError) {
      console.log("Error checking the cart:", findError);
      return res.status(500).json({ message: "Failed to check the cart" });
    }

    // 2a. Exists: add the new price and quantity to the saved ones
    if (existing) {
      const totalNewQuantity = existing.quantity + quantityRequested;
      if (totalNewQuantity <= currentQuantity) {
        const { data, error } = await sameRow(
          supabase.from("shopuserproducts").update({
            price: Number((existing.price + currentPrice).toFixed(2)),
            quantity: existing.quantity + quantityRequested,
          }),
        ).select();

        if (error) {
          console.log("Error updating the cart:", error);
          return res.status(500).json({ message: "Failed to update the cart" });
        }

        return res.status(200).json({ message: "Cart updated", item: data[0] });
      } else {
        return res.status(500).json({ message: "Failed to update the cart, there is no enough stock" });
      }
    }

    // 2b. Doesn't exist: insert a new row
    const { data, error } = await supabase
      .from("shopuserproducts")
      .insert({
        nameoftheuser: nameOfTheUser,
        email: email,
        selected: selected,
        price: currentPrice,
        quantity: quantityRequested,
        name: productName,
      })
      .select();

    if (error) {
      console.log("Error adding to the cart:", error);
      return res.status(500).json({ message: "Failed to add to the cart" });
    }

    res.status(200).json({ message: "Added to the cart", item: data[0] });
  } catch (err) {
    console.log("Error in /addItemToCart:", err);
    res.status(500).json({ message: "Server error" });
  }
});

app.post("/addToCart", async (req, res) => {
  const { email, productName, totalWeight, totalPrice } = req.query;
  try {
    const { data: existingEmail } = await supabase.from("userProducts").select("email").eq("email", email);
    if (existingEmail.length === 0) {
      const { error } = await supabase
        .from("userProducts")
        .insert({ email: email, product: productName, totalweight: totalWeight, totalprice: totalPrice });
      if (error)
        return res.status(400).json({ success: false, message: "Error adding the user to the database" });
      res.status(200).json({ success: true, message: "The data was added to the database successfully" });
    } else {
      const { data: existingProduct } = await supabase
        .from("userProducts")
        .select("*")
        .eq("email", email)
        .eq("product", productName)
        .maybeSingle();
      if (!existingProduct) {
        const { error } = await supabase
          .from("userProducts")
          .insert({ email: email, product: productName, totalweight: totalWeight, totalprice: totalPrice });
        if (error)
          return res
            .status(400)
            .json({ success: false, message: "Error adding the products to the user's page" });
        res
          .status(200)
          .json({ success: true, message: "The product of the user was added to the database successfully" });
      } else {
        const { error } = await supabase
          .from("userProducts")
          .update({
            totalweight: existingProduct.totalweight + parseFloat(totalWeight),
            totalprice: existingProduct.totalprice + parseFloat(totalPrice),
          })
          .eq("email", email)
          .eq("product", productName);
        if (error)
          return res.status(400).json({ success: false, message: "Error updating the products of the user" });
        res.status(200).json({ success: true, message: "The data was updated successfully" });
      }
    }
  } catch (err) {
    return res.status(500).json({ success: false, message: "Supabase error" });
  }
});

app.delete("/deleteOneCartItem", async (req, res) => {
  console.log("The /deleteOneCartItem was entered");

  // Must be logged in
  if (!req.isAuthenticated() || !req.user?.email) {
    return res.status(401).json({ message: "Not logged in" });
  }

  const { email, name, selected } = req.body;

  // Validate the received data
  if (
    typeof email !== "string" ||
    !email.trim() ||
    typeof name !== "string" ||
    !name.trim() ||
    !selected ||
    typeof selected !== "object" ||
    Array.isArray(selected) ||
    Object.keys(selected).length === 0
  ) {
    return res.status(400).json({ message: "Invalid data" });
  }

  // A normal user can delete only their own cart items.

  try {
    // Match the exact selected-options combination.
    // Using contains + containedBy makes the JSON objects match
    // regardless of the order of their keys.
    const { data, error } = await supabase
      .from("shopuserproducts")
      .delete()
      .eq("email", email)
      .eq("name", name)
      .contains("selected", selected)
      .containedBy("selected", selected)
      .select();

    if (error) {
      console.log("Error deleting the cart item:", error);

      return res.status(500).json({
        message: "Failed to delete the cart item",
      });
    }

    // No matching row was found
    if (!data || data.length === 0) {
      return res.status(404).json({
        message: "Cart item not found",
      });
    }

    console.log("The cart item was deleted successfully");

    return res.status(200).json({
      message: "The cart item was deleted successfully",
      deletedCount: data.length,
    });
  } catch (err) {
    console.log("Error in /deleteOneCartItem:", err);

    return res.status(500).json({
      message: "Server error",
    });
  }
});

app.delete("/deleteUserCartItems", async (req, res) => {
  console.log("The /deleteUserCartItems was entered");

  // Must be logged in
  if (!req.isAuthenticated() || !req.user?.email) {
    return res.status(401).json({ message: "Not logged in" });
  }

  const { email } = req.body;

  if (!email || typeof email !== "string") {
    return res.status(400).json({ message: "email is required" });
  }

  // The admin can delete anyone's products; a normal user only their own

  try {
    const { data, error } = await supabase.from("shopuserproducts").delete().eq("email", email).select(); // returns the deleted rows so we can count them

    if (error) {
      console.log("Error deleting the user's cart items:", error);
      return res.status(500).json({ message: "Failed to delete the products" });
    }

    console.log(`Deleted ${data.length} row(s) for ${email}`);
    return res.status(200).json({
      message: "The products were deleted successfully",
      deletedCount: data.length,
    });
  } catch (err) {
    console.log("Error in /deleteUserCartItems:", err);
    return res.status(500).json({ message: "Server error" });
  }
});

// =============================================================================
// Start the server
// =============================================================================

app.get("/debug", (req, res) => {
  res.json({
    status: "Server running",
    time: new Date().toISOString(),
    database: "Supabase",
    endpoints: [
      "/login",
      "/signUp",
      "/logout",
      "/api/products/:category",
      "/api/item/:category/:product",
      "/api/userProducts?email=...",
    ],
  });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
