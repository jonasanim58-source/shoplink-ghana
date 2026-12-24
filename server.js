const express = require("express");
const crypto = require("crypto");
const path = require("path");
const { createClient } = require("@supabase/supabase-js");

const app = express();

const PORT = process.env.PORT || 10000;

const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_SERVICE_ROLE_KEY =
  process.env.SUPABASE_SERVICE_ROLE_KEY;

const AUTH_SECRET = process.env.AUTH_SECRET;
const ADMIN_PASSWORD =
  process.env.SHOPLINK_ADMIN_PASSWORD;

/* =========================================================
   CHECK ENVIRONMENT VARIABLES
========================================================= */

if (
  !SUPABASE_URL ||
  !SUPABASE_SERVICE_ROLE_KEY ||
  !AUTH_SECRET ||
  !ADMIN_PASSWORD
) {
  console.error(
    "Missing required environment variables."
  );

  console.error(
    "Required:"
  );

  console.error(
    "SUPABASE_URL"
  );

  console.error(
    "SUPABASE_SERVICE_ROLE_KEY"
  );

  console.error(
    "AUTH_SECRET"
  );

  console.error(
    "SHOPLINK_ADMIN_PASSWORD"
  );

  process.exit(1);
}

/* =========================================================
   SUPABASE
========================================================= */

const DATA_STORE = process.env.DATA_STORE || "supabase";

let supabase;
let b2Store = null;

/* =========================================================
   EXPRESS
========================================================= */

app.use(express.json({
  verify: (req, res, buffer) => {
    req.rawBody = Buffer.from(buffer);
  }
}));

app.use(
  express.static(
    path.join(__dirname, "public")
  )
);

/* =========================================================
   HELPERS
========================================================= */

function slugify(text) {
  return String(text)
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 60);
}

/* =========================================================
   PASSWORD HASHING
========================================================= */

function hashPassword(password) {
  const salt =
    crypto.randomBytes(16).toString("hex");

  const hash =
    crypto.scryptSync(
      String(password),
      salt,
      64
    ).toString("hex");

  return `${salt}:${hash}`;
}

function verifyPassword(
  password,
  storedHash
) {
  try {
    if (!storedHash) {
      return false;
    }

    const parts =
      String(storedHash).split(":");

    if (parts.length !== 2) {
      return false;
    }

    const salt = parts[0];

    const originalHash =
      Buffer.from(
        parts[1],
        "hex"
      );

    const testHash =
      crypto.scryptSync(
        String(password),
        salt,
        64
      );

    if (
      originalHash.length !==
      testHash.length
    ) {
      return false;
    }

    return crypto.timingSafeEqual(
      originalHash,
      testHash
    );
  } catch (error) {
    console.error(
      "Password verification error:",
      error
    );

    return false;
  }
}

/* =========================================================
   ADMIN PASSWORD CHECK
========================================================= */

function checkAdminPassword(password) {
  if (
    password === undefined ||
    password === null
  ) {
    return false;
  }

  const supplied =
    Buffer.from(
      String(password),
      "utf8"
    );

  const actual =
    Buffer.from(
      String(ADMIN_PASSWORD),
      "utf8"
    );

  if (
    supplied.length !==
    actual.length
  ) {
    return false;
  }

  return crypto.timingSafeEqual(
    supplied,
    actual
  );
}

/* =========================================================
   LOGIN TOKEN
========================================================= */

function createToken(businessId) {
  const expires =
    Date.now() +
    24 * 60 * 60 * 1000;

  const payload =
    `${businessId}.${expires}`;

  const signature =
    crypto
      .createHmac(
        "sha256",
        AUTH_SECRET
      )
      .update(payload)
      .digest("hex");

  return `${payload}.${signature}`;
}

function verifyToken(token) {
  try {
    if (!token) {
      return null;
    }

    const parts =
      String(token).split(".");

    if (parts.length !== 3) {
      return null;
    }

    const businessId =
      parts[0];

    const expires =
      Number(parts[1]);

    const signature =
      parts[2];

    if (
      !businessId ||
      !expires ||
      !signature
    ) {
      return null;
    }

    if (
      Date.now() > expires
    ) {
      return null;
    }

    const payload =
      `${businessId}.${expires}`;

    const expectedSignature =
      crypto
        .createHmac(
          "sha256",
          AUTH_SECRET
        )
        .update(payload)
        .digest("hex");

    const suppliedBuffer =
      Buffer.from(
        signature,
        "utf8"
      );

    const expectedBuffer =
      Buffer.from(
        expectedSignature,
        "utf8"
      );

    if (
      suppliedBuffer.length !==
      expectedBuffer.length
    ) {
      return null;
    }

    if (
      !crypto.timingSafeEqual(
        suppliedBuffer,
        expectedBuffer
      )
    ) {
      return null;
    }

    return businessId;
  } catch (error) {
    console.error(
      "Token verification error:",
      error
    );

    return null;
  }
}

/* =========================================================
   GET TOKEN
========================================================= */

function getTokenFromRequest(req) {
  const header =
    req.headers.authorization || "";

  if (
    !header.startsWith(
      "Bearer "
    )
  ) {
    return null;
  }

  return header.slice(7);
}

/* =========================================================
   AUTH MIDDLEWARE
========================================================= */

async function requireAuth(
  req,
  res,
  next
) {
  try {
    const token =
      getTokenFromRequest(req);

    if (!token) {
      return res.status(401).json({
        error:
          "You must be logged in."
      });
    }

    const businessId =
      verifyToken(token);

    if (!businessId) {
      return res.status(401).json({
        error:
          "Your session has expired. Please log in again."
      });
    }

    const {
      data: business,
      error
    } =
      await supabase
        .from("businesses")
        .select("*")
        .eq(
          "id",
          businessId
        )
        .maybeSingle();

    if (error) {
      console.error(error);

      return res.status(500).json({
        error:
          "Could not verify your shop."
      });
    }

    if (!business) {
      return res.status(401).json({
        error:
          "Shop not found."
      });
    }

    req.businessId =
      business.id;

    req.business =
      business;

    next();
  } catch (error) {
    console.error(error);

    return res.status(500).json({
      error:
        "Authentication error."
    });
  }
}

/* =========================================================
   PUBLIC SHOP
========================================================= */

app.get("/api/businesses", async (req, res) => {
  try {
    const { data, error } = await supabase
      .from("businesses")
      .select(
        "id,name,slug,whatsapp,location,hours,description,created_at"
      )
      .order("created_at", { ascending: false })
      .limit(200);

    if (error) {
      console.error("Load businesses error:", error);

      return res.status(500).json({
        error: "Could not load shops."
      });
    }

    return res.json({
      businesses: data || []
    });

  } catch (error) {
    console.error(error);

    return res.status(500).json({
      error: "Server error while loading shops."
    });
  }
});





app.get(
  "/api/business/:slug",
  async (req, res) => {
    try {
      const slug =
        String(
          req.params.slug
        )
          .toLowerCase()
          .trim();

      const {
        data: business,
        error: businessError
      } =
        await supabase
          .from("businesses")
          .select(
            "id,name,slug,whatsapp,location,hours,description,created_at"
          )
          .eq(
            "slug",
            slug
          )
          .maybeSingle();

      if (businessError) {
        console.error(
          businessError
        );

        return res.status(500).json({
          error:
            "Could not load shop."
        });
      }

      if (!business) {
        return res.status(404).json({
          error:
            "Shop not found."
        });
      }

      const {
        data: products,
        error: productsError
      } =
        await supabase
          .from("products")
          .select(
            "id,name,price,image,description,created_at"
          )
          .eq(
            "business_id",
            business.id
          )
          .order(
            "created_at",
            {
              ascending: false
            }
          );

      if (productsError) {
        console.error(
          productsError
        );

        return res.status(500).json({
          error:
            "Could not load products."
        });
      }

      return res.json({
        business,
        products:
          products || []
      });
    } catch (error) {
      console.error(error);

      return res.status(500).json({
        error:
          "Server error."
      });
    }
  }
);

/* =========================================================
   ADMIN CREATE SHOP
========================================================= */

app.post(
  "/api/admin/businesses",
  async (req, res) => {
    try {
      const {
        adminPassword,
        name,
        whatsapp,
        location,
        hours,
        description,
        password
      } = req.body;

      /* -----------------------------------------------
         ADMIN PASSWORD
      ------------------------------------------------ */

      if (
        !checkAdminPassword(
          adminPassword
        )
      ) {
        return res.status(403).json({
          error:
            "Incorrect admin password."
        });
      }

      /* -----------------------------------------------
         REQUIRED FIELDS
      ------------------------------------------------ */

      if (
        !name ||
        !whatsapp ||
        !password
      ) {
        return res.status(400).json({
          error:
            "Shop name, WhatsApp number and seller password are required."
        });
      }

      if (
        String(password).length < 6
      ) {
        return res.status(400).json({
          error:
            "Seller password must be at least 6 characters."
        });
      }

      /* -----------------------------------------------
         CREATE SLUG
      ------------------------------------------------ */

      const slug =
        slugify(name);

      if (!slug) {
        return res.status(400).json({
          error:
            "Please enter a valid shop name."
        });
      }

      /* -----------------------------------------------
         CHECK EXISTING SHOP
      ------------------------------------------------ */

      const {
        data: existing,
        error: existingError
      } =
        await supabase
          .from("businesses")
          .select(
            "id,slug"
          )
          .eq(
            "slug",
            slug
          )
          .maybeSingle();

      if (existingError) {
        console.error(
          existingError
        );

        return res.status(500).json({
          error:
            "Could not check existing shops."
        });
      }

      if (existing) {
        return res.status(409).json({
          error:
            "A shop with this name already exists. Please use a different name."
        });
      }

      /* -----------------------------------------------
         HASH SELLER PASSWORD
      ------------------------------------------------ */

      const passwordHash =
        hashPassword(
          password
        );

      /* -----------------------------------------------
         CREATE SHOP
      ------------------------------------------------ */

      const {
        data: business,
        error
      } =
        await supabase
          .from("businesses")
          .insert({
            name:
              String(name).trim(),

            slug,

            whatsapp:
              String(
                whatsapp
              ).trim(),

            location:
              String(
                location ||
                  "Ghana"
              ).trim(),

            hours:
              String(
                hours ||
                  "Contact seller"
              ).trim(),

            description:
              String(
                description ||
                  ""
              ).trim(),

            password_hash:
              passwordHash
          })
          .select(
            "id,name,slug,whatsapp,location,hours,description,created_at"
          )
          .single();

      if (error) {
        console.error(
          "Create shop error:",
          error
        );

        return res.status(500).json({
          error:
            "Could not create shop."
        });
      }

      return res.status(201).json({
        ok: true,

        business,

        shopUrl:
          `/shop/${business.slug}`
      });
    } catch (error) {
      console.error(error);

      return res.status(500).json({
        error:
          "Server error while creating shop."
      });
    }
  }
);

/* =========================================================
   SELLER LOGIN
========================================================= */

app.post(
  "/api/login",
  async (req, res) => {
    try {
      const {
        slug,
        password
      } = req.body;

      if (
        !slug ||
        !password
      ) {
        return res.status(400).json({
          error:
            "Shop name/slug and password are required."
        });
      }

      const cleanSlug =
        slugify(slug);

      const {
        data: business,
        error
      } =
        await supabase
          .from("businesses")
          .select("*")
          .eq(
            "slug",
            cleanSlug
          )
          .maybeSingle();

      if (error) {
        console.error(error);

        return res.status(500).json({
          error:
            "Could not log in."
        });
      }

      if (!business) {
        return res.status(401).json({
          error:
            "Shop not found or incorrect password."
        });
      }

      const sellerPasswordCorrect =
        verifyPassword(
          password,
          business.password_hash
        );

      if (
        !sellerPasswordCorrect
      ) {
        return res.status(401).json({
          error:
            "Incorrect password."
        });
      }

      const token =
        createToken(
          business.id
        );

      return res.json({
        ok: true,

        token,

        business: {
          id:
            business.id,

          name:
            business.name,

          slug:
            business.slug,

          whatsapp:
            business.whatsapp,

          location:
            business.location,

          hours:
            business.hours,

          description:
            business.description,

          created_at:
            business.created_at
        }
      });
    } catch (error) {
      console.error(error);

      return res.status(500).json({
        error:
          "Server error while logging in."
      });
    }
  }
);

/* =========================================================
   SELLER DASHBOARD
========================================================= */

app.get(
  "/api/me",
  requireAuth,
  async (req, res) => {
    try {
      const {
        data: products,
        error
      } =
        await supabase
          .from("products")
          .select("*")
          .eq(
            "business_id",
            req.businessId
          )
          .order(
            "created_at",
            {
              ascending: false
            }
          );

      if (error) {
        console.error(error);

        return res.status(500).json({
          error:
            "Could not load products."
        });
      }

      return res.json({
        business: {
          id:
            req.business.id,

          name:
            req.business.name,

          slug:
            req.business.slug,

          whatsapp:
            req.business.whatsapp,

          location:
            req.business.location,

          hours:
            req.business.hours,

          description:
            req.business.description,

          created_at:
            req.business.created_at
        },

        products:
          products || []
      });
    } catch (error) {
      console.error(error);

      return res.status(500).json({
        error:
          "Server error."
      });
    }
  }
);

/* =========================================================
   SERVE PRODUCT IMAGE FROM PRIVATE BACKBLAZE B2
========================================================= */

app.get(
  "/api/product-image",
  async (req, res) => {
    try {
      if (DATA_STORE !== "b2" || !b2Store) {
        return res.status(404).end();
      }

      const key = String(req.query.key || "");

      if (
        !key.startsWith("product-images/") ||
        key.includes("..") ||
        key.includes("\\\\")
      ) {
        return res.status(400).json({
          error: "Invalid image request."
        });
      }

      const image = await b2Store.getProductImage(key);

      res.set({
        "Content-Type": image.contentType,
        "Content-Length": String(image.body.length),
        "Cache-Control": "public, max-age=86400",
        "X-Content-Type-Options": "nosniff"
      });

      return res.status(200).send(image.body);
    } catch (error) {
      if (
        error.name === "NoSuchKey" ||
        error.name === "NotFound" ||
        error.$metadata?.httpStatusCode === 404
      ) {
        return res.status(404).end();
      }

      console.error("Product image read failed:", error);
      return res.status(500).end();
    }
  }
);

/* =========================================================
   UPLOAD PRODUCT IMAGE TO BACKBLAZE B2
========================================================= */

app.put(
  "/api/products/image",
  requireAuth,
  express.raw({
    type: "image/*",
    limit: "8mb"
  }),
  async (req, res) => {
    try {
      if (DATA_STORE !== "b2" || !b2Store) {
        return res.status(503).json({
          error: "Product image uploads are not configured for this data store."
        });
      }

      const contentType = String(req.headers["content-type"] || "")
        .split(";")[0]
        .trim()
        .toLowerCase();

      const allowedTypes = [
        "image/jpeg",
        "image/png",
        "image/webp",
        "image/gif"
      ];

      if (!allowedTypes.includes(contentType)) {
        return res.status(400).json({
          error: "Please upload a JPG, PNG, WEBP or GIF image."
        });
      }

      if (!Buffer.isBuffer(req.body) || req.body.length === 0) {
        return res.status(400).json({
          error: "Please choose an image to upload."
        });
      }

      if (req.body.length > 8 * 1024 * 1024) {
        return res.status(413).json({
          error: "Image is too large. Maximum size is 8 MB."
        });
      }

      const uploaded = await b2Store.uploadProductImage({
        businessId: req.businessId,
        body: req.body,
        contentType
      });

      return res.status(201).json({
        ok: true,
        imageUrl: uploaded.imageUrl
      });
    } catch (error) {
      console.error("Product image upload failed:", error);
      return res.status(500).json({
        error: "Could not upload the product image. Please try again."
      });
    }
  }
);

/* =========================================================
   ADD PRODUCT
========================================================= */

app.post(
  "/api/products",
  requireAuth,
  async (req, res) => {
    try {
      const {
        name,
        price,
        image,
        description
      } = req.body;

      if (
        !name ||
        price === undefined ||
        price === ""
      ) {
        return res.status(400).json({
          error:
            "Product name and price are required."
        });
      }

      const numericPrice =
        Number(price);

      if (
        !Number.isFinite(
          numericPrice
        ) ||
        numericPrice < 0
      ) {
        return res.status(400).json({
          error:
            "Please enter a valid price."
        });
      }

      const {
        data: product,
        error
      } =
        await supabase
          .from("products")
          .insert({
            business_id:
              req.businessId,

            name:
              String(name).trim(),

            price:
              numericPrice,

            image:
              String(
                image || ""
              ).trim(),

            description:
              String(
                description || ""
              ).trim()
          })
          .select("*")
          .single();

      if (error) {
        console.error(error);

        return res.status(500).json({
          error:
            "Could not add product."
        });
      }

      return res.status(201).json({
        ok: true,
        product
      });
    } catch (error) {
      console.error(error);

      return res.status(500).json({
        error:
          "Server error while adding product."
      });
    }
  }
);

/* =========================================================
   EDIT PRODUCT
========================================================= */

app.put(
  "/api/products/:id",
  requireAuth,
  async (req, res) => {
    try {
      const productId =
        req.params.id;

      const {
        name,
        price,
        image,
        description
      } = req.body;

      if (
        !name ||
        price === undefined ||
        price === ""
      ) {
        return res.status(400).json({
          error:
            "Product name and price are required."
        });
      }

      const numericPrice =
        Number(price);

      if (
        !Number.isFinite(
          numericPrice
        ) ||
        numericPrice < 0
      ) {
        return res.status(400).json({
          error:
            "Please enter a valid price."
        });
      }

      const {
        data: product,
        error
      } =
        await supabase
          .from("products")
          .update({
            name:
              String(name).trim(),

            price:
              numericPrice,

            image:
              String(
                image || ""
              ).trim(),

            description:
              String(
                description || ""
              ).trim()
          })
          .eq(
            "id",
            productId
          )
          .eq(
            "business_id",
            req.businessId
          )
          .select("*")
          .maybeSingle();

      if (error) {
        console.error(error);

        return res.status(500).json({
          error:
            "Could not update product."
        });
      }

      if (!product) {
        return res.status(404).json({
          error:
            "Product not found."
        });
      }

      return res.json({
        ok: true,
        product
      });
    } catch (error) {
      console.error(error);

      return res.status(500).json({
        error:
          "Server error while updating product."
      });
    }
  }
);

/* =========================================================
   DELETE PRODUCT
========================================================= */

app.delete(
  "/api/products/:id",
  requireAuth,
  async (req, res) => {
    try {
      const productId =
        req.params.id;

      const {
        data: deletedProduct,
        error
      } =
        await supabase
          .from("products")
          .delete()
          .eq(
            "id",
            productId
          )
          .eq(
            "business_id",
            req.businessId
          )
          .select("id")
          .maybeSingle();

      if (error) {
        console.error(error);

        return res.status(500).json({
          error:
            "Could not delete product."
        });
      }

      if (!deletedProduct) {
        return res.status(404).json({
          error:
            "Product not found."
        });
      }

      return res.json({
        ok: true,

        message:
          "Product deleted successfully."
      });
    } catch (error) {
      console.error(error);

      return res.status(500).json({
        error:
          "Server error while deleting product."
      });
    }
  }
);

/* =========================================================
   DELETE SHOP
========================================================= */

app.delete(
  "/api/business/me",
  requireAuth,
  async (req, res) => {
    try {
      if (DATA_STORE === "b2") {
        const deleted =
          await supabase.deleteBusinessAndProducts(
            req.businessId
          );

        if (!deleted) {
          return res.status(500).json({
            error: "Could not delete shop."
          });
        }

        return res.json({
          ok: true,
          message:
            "Shop and all products deleted successfully."
        });
      }

      /*
        Supabase deletion: delete products first,
        then delete the business.
      */

      const {
        error: productsError
      } =
        await supabase
          .from("products")
          .delete()
          .eq(
            "business_id",
            req.businessId
          );

      if (productsError) {
        console.error(
          "Delete products error:",
          productsError
        );

        return res.status(500).json({
          error:
            "Could not delete the shop products."
        });
      }

      const {
        error: businessError
      } =
        await supabase
          .from("businesses")
          .delete()
          .eq(
            "id",
            req.businessId
          );

      if (businessError) {
        console.error(
          "Delete shop error:",
          businessError
        );

        return res.status(500).json({
          error:
            "Could not delete shop."
        });
      }

      return res.json({
        ok: true,

        message:
          "Shop and all products deleted successfully."
      });
    } catch (error) {
      console.error(error);

      return res.status(500).json({
        error:
          "Server error while deleting shop."
      });
    }
  }
);

/* =========================================================
   ADMIN RESET SELLER PASSWORD
========================================================= */

app.post(
  "/api/admin/reset-password",
  async (req, res) => {
    try {
      const {
        adminPassword,
        slug,
        newPassword
      } = req.body;

      if (
        !checkAdminPassword(
          adminPassword
        )
      ) {
        return res.status(403).json({
          error:
            "Incorrect admin password."
        });
      }

      if (
        !slug ||
        !newPassword
      ) {
        return res.status(400).json({
          error:
            "Shop slug and new password are required."
        });
      }

      if (
        String(newPassword).length < 6
      ) {
        return res.status(400).json({
          error:
            "New password must be at least 6 characters."
        });
      }

      const cleanSlug =
        slugify(slug);

      const passwordHash =
        hashPassword(
          newPassword
        );

      const {
        data: business,
        error
      } =
        await supabase
          .from("businesses")
          .update({
            password_hash:
              passwordHash
          })
          .eq(
            "slug",
            cleanSlug
          )
          .select(
            "id,name,slug"
          )
          .maybeSingle();

      if (error) {
        console.error(error);

        return res.status(500).json({
          error:
            "Could not reset password."
        });
      }

      if (!business) {
        return res.status(404).json({
          error:
            "Shop not found."
        });
      }

      return res.json({
        ok: true,

        message:
          "Seller password reset successfully.",

        business
      });
    } catch (error) {
      console.error(error);

      return res.status(500).json({
        error:
          "Server error while resetting password."
      });
    }
  }
);

/* =========================================================
   SHOPLINK REGISTRATION + CUSTOMER COMMUNICATIONS
========================================================= */

const registrationAttempts = new Map();

function cleanText(value, max = 200) {
  return String(value || "").trim().slice(0, max);
}

function isValidEmail(value) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(value || "").trim());
}

function normalizePhone(value) {
  let phone = String(value || "").replace(/[^0-9+]/g, "");
  if (phone.startsWith("00")) phone = "+" + phone.slice(2);
  if (phone.startsWith("0")) phone = "+233" + phone.slice(1);
  if (/^233/.test(phone)) phone = "+" + phone;
  if (!phone.startsWith("+")) phone = "+" + phone;
  return /^\+[1-9][0-9]{7,14}$/.test(phone) ? phone : "";
}

function requestIp(req) {
  return String(req.headers["x-forwarded-for"] || req.socket.remoteAddress || "")
    .split(",")[0].trim();
}

function checkRegistrationRate(req) {
  const key = requestIp(req);
  const now = Date.now();
  const previous = registrationAttempts.get(key) || [];
  const recent = previous.filter(time => now - time < 60 * 60 * 1000);
  if (recent.length >= 8) return false;
  recent.push(now);
  registrationAttempts.set(key, recent);
  return true;
}

function adminPasswordFrom(req) {
  return req.body?.adminPassword || req.headers["x-shoplink-admin-password"] || "";
}

function requireAdmin(req, res, next) {
  if (!checkAdminPassword(adminPasswordFrom(req))) {
    return res.status(403).json({ error: "Incorrect admin password." });
  }
  next();
}

function publicMember(member) {
  const { unsubscribe_token, ...safe } = member;
  return safe;
}

app.post("/api/register", async (req, res) => {
  try {
    if (!checkRegistrationRate(req)) {
      return res.status(429).json({ error: "Too many registration attempts. Please try again later." });
    }

    // Honeypot field for basic automated-spam protection.
    if (cleanText(req.body?.website, 200)) {
      return res.status(201).json({ ok: true, message: "Registration received." });
    }

    const name = cleanText(req.body?.name, 100);
    const email = cleanText(req.body?.email, 180).toLowerCase();
    const phone = normalizePhone(req.body?.phone);
    const accountType = req.body?.accountType === "business_owner" ? "business_owner" : "community";
    const businessName = cleanText(req.body?.businessName, 120);
    const businessDescription = cleanText(req.body?.businessDescription, 500);
    const emailOptIn = req.body?.emailOptIn === true;
    const whatsappOptIn = req.body?.whatsappOptIn === true;

    if (!name || (!email && !phone)) {
      return res.status(400).json({ error: "Enter your name and at least one contact method: email or phone." });
    }
    if (email && !isValidEmail(email)) {
      return res.status(400).json({ error: "Please enter a valid email address." });
    }
    if (req.body?.phone && !phone) {
      return res.status(400).json({ error: "Please enter a valid phone number with country code or Ghana local format." });
    }
    if (emailOptIn && !email) {
      return res.status(400).json({ error: "Enter an email address to opt in to email updates." });
    }
    if (whatsappOptIn && !phone) {
      return res.status(400).json({ error: "Enter a valid phone number to opt in to WhatsApp updates." });
    }
    if (accountType === "business_owner" && !businessName) {
      return res.status(400).json({ error: "Business owners must enter their business name." });
    }

    const { data: existingByEmail, error: emailLookupError } = email
      ? await supabase.from("members").select("id,email").eq("email", email).maybeSingle()
      : { data: null, error: null };
    if (emailLookupError) throw new Error(emailLookupError.message);
    if (existingByEmail) {
      return res.status(409).json({ error: "This email is already registered. You can contact ShopLink if you need help." });
    }

    const unsubscribeToken = crypto.randomBytes(24).toString("hex");
    const now = new Date().toISOString();
    const { data: member, error: insertError } = await supabase.from("members").insert({
      name,
      email: email || null,
      phone: phone || null,
      account_type: accountType,
      business_name: businessName || null,
      business_description: businessDescription || null,
      email_marketing_opt_in: emailOptIn,
      whatsapp_marketing_opt_in: whatsappOptIn,
      email_opt_in_at: emailOptIn ? now : null,
      whatsapp_opt_in_at: whatsappOptIn ? now : null,
      unsubscribe_token: unsubscribeToken,
      status: "active"
    }).select("id,name,email,phone,account_type,business_name,email_marketing_opt_in,whatsapp_marketing_opt_in,created_at").single();
    if (insertError) throw new Error(insertError.message);

    if (accountType === "business_owner") {
      const { error: applicationError } = await supabase.from("seller_applications").insert({
        member_id: member.id,
        applicant_name: name,
        email: email || null,
        phone: phone || null,
        business_name: businessName,
        business_description: businessDescription || "",
        status: "pending"
      });
      if (applicationError) {
        await supabase.from("members").delete().eq("id", member.id);
        throw new Error(applicationError.message);
      }
    }

    return res.status(201).json({
      ok: true,
      message: accountType === "business_owner"
        ? "Registration received. Your business-owner request has been submitted for review."
        : "Welcome to ShopLink Ghana. Your registration has been received.",
      member
    });
  } catch (error) {
    console.error("ShopLink registration error:", error);
    return res.status(500).json({ error: "Registration could not be completed. Please try again." });
  }
});

app.get("/api/unsubscribe", async (req, res) => {
  try {
    const token = cleanText(req.query.token, 100);
    const channel = req.query.channel === "whatsapp" ? "whatsapp" : "email";
    if (!token) return res.status(400).send("Invalid unsubscribe link.");
    const { data: member, error } = await supabase.from("members").select("id,email_marketing_opt_in,whatsapp_marketing_opt_in").eq("unsubscribe_token", token).maybeSingle();
    if (error || !member) return res.status(404).send("This unsubscribe link is invalid or has expired.");
    const changes = channel === "whatsapp"
      ? { whatsapp_marketing_opt_in: false, whatsapp_unsubscribed_at: new Date().toISOString() }
      : { email_marketing_opt_in: false, email_unsubscribed_at: new Date().toISOString() };
    const { error: updateError } = await supabase.from("members").update(changes).eq("id", member.id);
    if (updateError) throw new Error(updateError.message);
    return res.status(200).send(`You have been unsubscribed from ShopLink ${channel} marketing messages.`);
  } catch (error) {
    console.error("Unsubscribe error:", error);
    return res.status(500).send("We could not process your request. Please try again.");
  }
});

app.get("/api/admin/communications/summary", requireAdmin, async (req, res) => {
  try {
    const [members, applications, campaigns, templates] = await Promise.all([
      supabase.from("members").select("*"),
      supabase.from("seller_applications").select("*"),
      supabase.from("campaigns").select("*"),
      supabase.from("message_templates").select("*")
    ]);
    for (const result of [members, applications, campaigns, templates]) {
      if (result.error) throw new Error(result.error.message);
    }
    const list = members.data || [];
    return res.json({
      totalMembers: list.length,
      communityMembers: list.filter(item => item.account_type === "community").length,
      businessOwners: list.filter(item => item.account_type === "business_owner").length,
      emailOptIns: list.filter(item => item.email_marketing_opt_in && item.email).length,
      whatsappOptIns: list.filter(item => item.whatsapp_marketing_opt_in && item.phone).length,
      pendingApplications: (applications.data || []).filter(item => item.status === "pending").length,
      recentMembers: list.sort((a,b) => String(b.created_at || "").localeCompare(String(a.created_at || ""))).slice(0, 8).map(publicMember),
      campaigns: (campaigns.data || []).sort((a,b) => String(b.created_at || "").localeCompare(String(a.created_at || ""))).slice(0, 10),
      templates: templates.data || [],
      providers: {
        email: Boolean(process.env.RESEND_API_KEY && process.env.SHOPLINK_EMAIL_FROM),
        whatsapp: Boolean(process.env.WHATSAPP_ACCESS_TOKEN && process.env.WHATSAPP_PHONE_NUMBER_ID)
      }
    });
  } catch (error) {
    console.error("Communications summary error:", error);
    return res.status(500).json({ error: "Could not load communications dashboard." });
  }
});

app.get("/api/admin/communications/members", requireAdmin, async (req, res) => {
  try {
    const { data, error } = await supabase.from("members").select("*").order("created_at", { ascending: false }).limit(5000);
    if (error) throw new Error(error.message);
    return res.json({ members: (data || []).map(publicMember) });
  } catch (error) {
    console.error(error);
    return res.status(500).json({ error: "Could not load members." });
  }
});

app.get("/api/admin/communications/applications", requireAdmin, async (req, res) => {
  try {
    const { data, error } = await supabase.from("seller_applications").select("*").order("created_at", { ascending: false }).limit(2000);
    if (error) throw new Error(error.message);
    return res.json({ applications: data || [] });
  } catch (error) {
    console.error(error);
    return res.status(500).json({ error: "Could not load business-owner applications." });
  }
});

app.post("/api/admin/communications/templates", requireAdmin, async (req, res) => {
  try {
    const name = cleanText(req.body?.name, 100);
    const channel = ["email", "whatsapp"].includes(req.body?.channel) ? req.body.channel : "email";
    const subject = cleanText(req.body?.subject, 180);
    const body = cleanText(req.body?.body, 5000);
    const whatsappTemplateName = cleanText(req.body?.whatsappTemplateName, 100);
    const whatsappLanguage = cleanText(req.body?.whatsappLanguage || "en", 20);
    if (!name || (!body && !whatsappTemplateName)) return res.status(400).json({ error: "Template name and message content are required." });
    const { data, error } = await supabase.from("message_templates").insert({
      name, channel, subject, body, whatsapp_template_name: whatsappTemplateName,
      whatsapp_language: whatsappLanguage, created_at: new Date().toISOString()
    }).select("*").single();
    if (error) throw new Error(error.message);
    return res.status(201).json({ ok: true, template: data });
  } catch (error) {
    console.error("Save template error:", error);
    return res.status(500).json({ error: "Could not save message template." });
  }
});

async function sendShopLinkEmail(member, subject, message) {
  const apiKey = process.env.RESEND_API_KEY;
  const from = process.env.SHOPLINK_EMAIL_FROM;
  if (!apiKey || !from) throw new Error("Email is not configured. Add RESEND_API_KEY and SHOPLINK_EMAIL_FROM to Render.");
  const unsubscribeUrl = `${process.env.PUBLIC_BASE_URL || "https://shoplink-ghana.onrender.com"}/api/unsubscribe?channel=email&token=${encodeURIComponent(member.unsubscribe_token)}`;
  const htmlMessage = String(message).split("\n").map(line => line.replace(/[&<>"']/g, ch => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[ch]))).join("<br>");
  const response = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: { "Authorization": `Bearer ${apiKey}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      from,
      to: [member.email],
      subject,
      html: `<div style="font-family:Arial,sans-serif;line-height:1.6">${htmlMessage}<hr><p style="font-size:12px;color:#666">You receive ShopLink updates because you opted in. <a href="${unsubscribeUrl}">Unsubscribe</a>.</p></div>`
    })
  });
  const result = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(result.message || result.error || `Email provider returned ${response.status}.`);
  return result.id || "sent";
}

async function sendShopLinkWhatsApp(member, templateName, language, bodyParameters) {
  const token = process.env.WHATSAPP_ACCESS_TOKEN;
  const phoneNumberId = process.env.WHATSAPP_PHONE_NUMBER_ID;
  if (!token || !phoneNumberId) throw new Error("WhatsApp is not configured. Add WHATSAPP_ACCESS_TOKEN and WHATSAPP_PHONE_NUMBER_ID to Render.");
  const version = process.env.WHATSAPP_API_VERSION || "v27.0";
  const components = Array.isArray(bodyParameters) && bodyParameters.length
    ? [{ type: "body", parameters: bodyParameters.map(text => ({ type: "text", text: String(text).slice(0, 1024) })) }]
    : undefined;
  const template = { name: templateName, language: { code: language || "en" } };
  if (components) template.components = components;
  const response = await fetch(`https://graph.facebook.com/${version}/${phoneNumberId}/messages`, {
    method: "POST",
    headers: { "Authorization": `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ messaging_product: "whatsapp", recipient_type: "individual", to: member.phone.replace(/^\+/, ""), type: "template", template })
  });
  const result = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(result.error?.message || `WhatsApp provider returned ${response.status}.`);
  return result.messages?.[0]?.id || "sent";
}

async function processShopLinkCampaign(campaignId, selected, settings) {
  let sent = 0;
  let failed = 0;
  const errors = [];

  try {
    await supabase.from("campaigns").update({ status: "sending" }).eq("id", campaignId);

    // Small concurrent batches keep provider calls controlled while the
    // HTTP request returns immediately to the admin dashboard.
    for (let index = 0; index < selected.length; index += 5) {
      const batch = selected.slice(index, index + 5);
      await Promise.all(batch.map(async member => {
        const tasks = [];
        if ((settings.channel === "email" || settings.channel === "both") && member.email && member.email_marketing_opt_in) {
          tasks.push(sendShopLinkEmail(member, settings.subject, settings.emailBody));
        }
        if ((settings.channel === "whatsapp" || settings.channel === "both") && member.phone && member.whatsapp_marketing_opt_in) {
          const unsubscribeUrl = `${process.env.PUBLIC_BASE_URL || "https://shoplink-ghana.onrender.com"}/api/unsubscribe?channel=whatsapp&token=${encodeURIComponent(member.unsubscribe_token)}`;
          tasks.push(sendShopLinkWhatsApp(member, settings.whatsappTemplateName, settings.whatsappLanguage, [...settings.whatsappBodyParameters, unsubscribeUrl]));
        }
        const results = await Promise.allSettled(tasks);
        const recipientSucceeded = results.some(result => result.status === "fulfilled");
        const recipientFailed = results.some(result => result.status === "rejected");
        if (recipientSucceeded) sent++;
        if (recipientFailed || !recipientSucceeded) {
          failed++;
          for (const result of results) {
            if (result.status === "rejected" && errors.length < 10) {
              errors.push(result.reason?.message || "Delivery failed.");
            }
          }
        }
      }));
    }

    const status = failed === 0 ? "completed" : (sent === 0 ? "failed" : "completed_with_errors");
    const { error: updateError } = await supabase.from("campaigns").update({
      status,
      sent_count: sent,
      failed_count: failed,
      completed_at: new Date().toISOString(),
      error_summary: errors.join(" | ").slice(0, 1500)
    }).eq("id", campaignId);
    if (updateError) throw new Error(updateError.message);
    console.log(`ShopLink campaign ${campaignId} finished: ${sent} sent, ${failed} failed.`);
  } catch (error) {
    console.error("Background campaign error:", error);
    await supabase.from("campaigns").update({
      status: "failed",
      sent_count: sent,
      failed_count: Math.max(failed, selected.length - sent),
      completed_at: new Date().toISOString(),
      error_summary: String(error.message || error).slice(0, 1500)
    }).eq("id", campaignId);
  }
}

app.post("/api/admin/communications/campaigns", requireAdmin, async (req, res) => {
  try {
    const channel = ["email", "whatsapp", "both"].includes(req.body?.channel) ? req.body.channel : "email";
    const audience = ["all", "community", "business_owners"].includes(req.body?.audience) ? req.body.audience : "all";
    const subject = cleanText(req.body?.subject, 180);
    const emailBody = cleanText(req.body?.emailBody, 5000);
    const whatsappTemplateName = cleanText(req.body?.whatsappTemplateName, 100);
    const whatsappLanguage = cleanText(req.body?.whatsappLanguage || "en", 20);
    const whatsappBodyParameters = Array.isArray(req.body?.whatsappBodyParameters) ? req.body.whatsappBodyParameters.slice(0, 9) : [];
    if ((channel === "email" || channel === "both") && (!subject || !emailBody)) return res.status(400).json({ error: "Email subject and message are required." });
    if ((channel === "whatsapp" || channel === "both") && !whatsappTemplateName) return res.status(400).json({ error: "Enter an approved WhatsApp template name." });
    if ((channel === "email" || channel === "both") && (!process.env.RESEND_API_KEY || !process.env.SHOPLINK_EMAIL_FROM)) return res.status(400).json({ error: "Email is not configured yet. Add RESEND_API_KEY and SHOPLINK_EMAIL_FROM to Render." });
    if ((channel === "whatsapp" || channel === "both") && (!process.env.WHATSAPP_ACCESS_TOKEN || !process.env.WHATSAPP_PHONE_NUMBER_ID)) return res.status(400).json({ error: "WhatsApp is not configured yet. Add WHATSAPP_ACCESS_TOKEN and WHATSAPP_PHONE_NUMBER_ID to Render." });

    const { data: allMembers, error: membersError } = await supabase.from("members").select("*");
    if (membersError) throw new Error(membersError.message);
    const wantsEmail = channel === "email" || channel === "both";
    const wantsWhatsApp = channel === "whatsapp" || channel === "both";
    const selected = (allMembers || []).filter(member => {
      if (member.status === "deleted") return false;
      if (audience !== "all" && member.account_type !== audience) return false;
      const emailEligible = wantsEmail && Boolean(member.email && member.email_marketing_opt_in);
      const whatsappEligible = wantsWhatsApp && Boolean(member.phone && member.whatsapp_marketing_opt_in);
      return emailEligible || whatsappEligible;
    });
    if (!selected.length) return res.status(400).json({ error: "No opted-in contacts match this audience and channel." });
    if (selected.length > 500) return res.status(400).json({ error: "This campaign has more than 500 recipients. Please reduce the audience or split the campaign." });

    const campaign = {
      channel, audience, subject: subject || null,
      whatsapp_template_name: whatsappTemplateName || null,
      recipient_count: selected.length,
      status: "queued",
      sent_count: 0,
      failed_count: 0,
      created_at: new Date().toISOString()
    };
    const { data: savedCampaign, error: campaignError } = await supabase.from("campaigns").insert(campaign).select("*").single();
    if (campaignError) throw new Error(campaignError.message);

    const settings = { channel, subject, emailBody, whatsappTemplateName, whatsappLanguage, whatsappBodyParameters };
    setImmediate(() => processShopLinkCampaign(savedCampaign.id, selected, settings));

    return res.status(202).json({
      ok: true,
      campaignId: savedCampaign.id,
      recipientCount: selected.length,
      status: "queued",
      message: "Campaign queued. ShopLink is sending to eligible contacts in the background. Refresh the dashboard to see the final report."
    });
  } catch (error) {
    console.error("Campaign send error:", error);
    return res.status(500).json({ error: error.message || "Campaign could not be started." });
  }
});

/* =========================================================
   WHATSAPP OPT-OUT WEBHOOK (OPTIONAL)
========================================================= */

app.get("/api/whatsapp/webhook", (req, res) => {
  const verifyToken = process.env.WHATSAPP_WEBHOOK_VERIFY_TOKEN;
  if (!verifyToken) return res.sendStatus(404);
  const valid = req.query["hub.mode"] === "subscribe" &&
    req.query["hub.verify_token"] === verifyToken;
  if (!valid) return res.sendStatus(403);
  return res.status(200).send(String(req.query["hub.challenge"] || ""));
});

app.post("/api/whatsapp/webhook", async (req, res) => {
  try {
    const appSecret = process.env.WHATSAPP_APP_SECRET;
    const signature = String(req.headers["x-hub-signature-256"] || "");
    if (!appSecret || !signature.startsWith("sha256=")) return res.sendStatus(403);
    const expected = "sha256=" + crypto.createHmac("sha256", appSecret).update(req.rawBody || Buffer.alloc(0)).digest("hex");
    const suppliedBuffer = Buffer.from(signature);
    const expectedBuffer = Buffer.from(expected);
    if (suppliedBuffer.length !== expectedBuffer.length || !crypto.timingSafeEqual(suppliedBuffer, expectedBuffer)) return res.sendStatus(403);

    const entries = req.body?.entry || [];
    for (const entry of entries) {
      for (const change of (entry.changes || [])) {
        for (const message of (change.value?.messages || [])) {
          const text = String(message.text?.body || "").trim().toLowerCase();
          if (!["stop", "unsubscribe", "cancel", "end", "quit"].includes(text)) continue;
          const phone = normalizePhone(message.from || "");
          if (!phone) continue;
          const { data: members, error } = await supabase.from("members").select("id").eq("phone", phone);
          if (error) throw new Error(error.message);
          for (const member of (members || [])) {
            await supabase.from("members").update({ whatsapp_marketing_opt_in: false, whatsapp_unsubscribed_at: new Date().toISOString() }).eq("id", member.id);
          }
        }
      }
    }
    return res.sendStatus(200);
  } catch (error) {
    console.error("WhatsApp webhook error:", error);
    return res.sendStatus(200);
  }
});

/* =========================================================
   PAGES
========================================================= */


app.get("/register", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "register.html"));
});

app.get("/admin-communications", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "admin-communications.html"));
});

app.get("/shops", (req, res) => {
  res.sendFile(
    path.join(__dirname, "public", "marketplace.html")
  );
});



/*
  Public shop page
*/

app.get(
  "/shop/:slug",
  (req, res) => {
    res.sendFile(
      path.join(
        __dirname,
        "public",
        "shop.html"
      )
    );
  }
);

/*
  Seller dashboard
*/

app.get(
  "/seller",
  (req, res) => {
    res.sendFile(
      path.join(
        __dirname,
        "public",
        "seller.html"
      )
    );
  }
);

/* B2 MIGRATION ROUTE */
require("./b2-migration")(app);

/* =========================================================
   DEFAULT PAGE
========================================================= */

/*
  IMPORTANT:
  Do NOT use app.get("*") here.

  Newer Express versions reject "*".
  This middleware handles all remaining
  browser requests instead.
*/

app.use(
  (req, res) => {
    res.sendFile(
      path.join(
        __dirname,
        "public",
        "index.html"
      )
    );
  }
);

/* =========================================================
   START SERVER
========================================================= */

async function startServer() {
  if (DATA_STORE === "b2") {
    const createB2Store = require("./b2-store");
    const createB2SupabaseAdapter =
      require("./b2-supabase-adapter");

    b2Store = createB2Store();

    await b2Store.initialize();

    supabase = createB2SupabaseAdapter(b2Store);

    console.log(
      "ShopLink database: Backblaze B2"
    );
  } else if (DATA_STORE === "supabase") {
    supabase = createClient(
      SUPABASE_URL,
      SUPABASE_SERVICE_ROLE_KEY
    );

    console.log(
      "ShopLink database: Supabase"
    );
  } else {
    throw new Error(
      "Invalid DATA_STORE. Use supabase or b2."
    );
  }

  app.listen(PORT, () => {
    console.log(
      `ShopLink Ghana running on port ${PORT}`
    );
  });
}

startServer().catch(error => {
  console.error(
    "ShopLink startup failed:",
    error
  );

  process.exit(1);
});
