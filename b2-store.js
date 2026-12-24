const crypto = require("crypto");

const {
  S3Client,
  GetObjectCommand,
  PutObjectCommand
} = require("@aws-sdk/client-s3");

const BACKUP_KEY =
  "backups/shoplink-migration-1795580432255-504690a9-4592-4a30-aa6f-51eaff0bea19.json";

const EXPECTED_BACKUP_SHA256 =
  "b5c0dc9058258e92c1290e9bb7b600e5d26211cdcfbc230959b564fd3e478a9c";

const DATABASE_KEY =
  "data/shoplink-ghana-database.json";

function checksum(buffer) {
  return crypto
    .createHash("sha256")
    .update(buffer)
    .digest("hex");
}

function validateDatabase(database) {
  if (
    !database ||
    database.format !== "shoplink-ghana-database-v1" ||
    !Array.isArray(database.businesses) ||
    !Array.isArray(database.products)
  ) {
    throw new Error(
      "Invalid ShopLink database structure."
    );
  }

  // Add new CRM collections when loading older databases. Existing
  // businesses and products are never replaced or re-created.
  for (const collection of [
    "members",
    "seller_applications",
    "campaigns",
    "message_templates"
  ]) {
    if (database[collection] === undefined) {
      database[collection] = [];
    } else if (!Array.isArray(database[collection])) {
      throw new Error(`Invalid ShopLink ${collection} collection.`);
    }
  }

  const businessIds = new Set(
    database.businesses.map(
      item => String(item.id)
    )
  );

  if (
    database.businesses.some(
      item => !item.id || !item.slug || !item.password_hash
    )
  ) {
    throw new Error(
      "A business record is missing essential fields."
    );
  }

  if (
    database.products.some(
      item =>
        !item.id ||
        !businessIds.has(String(item.business_id))
    )
  ) {
    throw new Error(
      "A product has an invalid ID or business reference."
    );
  }

  return database;
}

async function getObjectBuffer(s3, bucket, key) {
  const result = await s3.send(
    new GetObjectCommand({
      Bucket: bucket,
      Key: key
    })
  );

  return Buffer.from(
    await result.Body.transformToByteArray()
  );
}

function isMissingObject(error) {
  return (
    error.name === "NoSuchKey" ||
    error.name === "NotFound" ||
    error.$metadata?.httpStatusCode === 404
  );
}

function clone(value) {
  return structuredClone(value);
}

function createB2Store() {
  const required = [
    "B2_KEY_ID",
    "B2_APPLICATION_KEY",
    "B2_BUCKET_NAME",
    "B2_REGION",
    "B2_ENDPOINT"
  ];

  const missing = required.filter(
    name => !process.env[name]
  );

  if (missing.length) {
    throw new Error(
      `Missing B2 configuration: ${missing.join(", ")}`
    );
  }

  const bucket = process.env.B2_BUCKET_NAME;

  const s3 = new S3Client({
    region: process.env.B2_REGION,
    endpoint: process.env.B2_ENDPOINT,
    forcePathStyle: true,
    credentials: {
      accessKeyId: process.env.B2_KEY_ID,
      secretAccessKey: process.env.B2_APPLICATION_KEY
    }
  });

  let database = null;
  let writeQueue = Promise.resolve();
  let needsSchemaMigrationBackup = false;

  async function initialize() {
    if (database) {
      return clone(database);
    }

    console.log("Checking ShopLink B2 database...");

    let existing;

    try {
      existing = await getObjectBuffer(
        s3,
        bucket,
        DATABASE_KEY
      );
    } catch (error) {
      if (!isMissingObject(error)) {
        throw error;
      }
    }

    if (existing) {
      const parsed = JSON.parse(
        existing.toString("utf8")
      );

      needsSchemaMigrationBackup = [
        "members",
        "seller_applications",
        "campaigns",
        "message_templates"
      ].some(collection => parsed[collection] === undefined);

      database = validateDatabase(parsed);

      console.log(
        "Existing ShopLink B2 database loaded."
      );

      return clone(database);
    }

    console.log(
      "Permanent database not found. Checking verified backup..."
    );

    const backup = await getObjectBuffer(
      s3,
      bucket,
      BACKUP_KEY
    );

    const actualChecksum = checksum(backup);

    if (actualChecksum !== EXPECTED_BACKUP_SHA256) {
      throw new Error(
        "Backup checksum mismatch. Database initialization stopped."
      );
    }

    const parsedBackup = validateDatabase(
      JSON.parse(backup.toString("utf8"))
    );

    const initialDatabase = {
      ...parsedBackup,
      updatedAt: new Date().toISOString()
    };

    const body = Buffer.from(
      JSON.stringify(initialDatabase),
      "utf8"
    );

    await s3.send(
      new PutObjectCommand({
        Bucket: bucket,
        Key: DATABASE_KEY,
        Body: body,
        ContentType: "application/json"
      })
    );

    const verification = await getObjectBuffer(
      s3,
      bucket,
      DATABASE_KEY
    );

    if (
      checksum(body) !== checksum(verification)
    ) {
      throw new Error(
        "Permanent database verification failed."
      );
    }

    database = validateDatabase(
      JSON.parse(verification.toString("utf8"))
    );

    console.log(
      "ShopLink B2 database initialized and verified."
    );

    console.log(
      `Businesses: ${database.businesses.length}`
    );

    console.log(
      `Products: ${database.products.length}`
    );

    return clone(database);
  }

  function read() {
    if (!database) {
      throw new Error(
        "B2 database has not been initialized."
      );
    }

    return clone(database);
  }

  function update(mutator) {
    const operation = writeQueue.then(async () => {
      if (!database) {
        throw new Error(
          "B2 database has not been initialized."
        );
      }

      const draft = clone(database);

      const result = await mutator(draft);

      validateDatabase(draft);

      draft.updatedAt = new Date().toISOString();

      const body = Buffer.from(
        JSON.stringify(draft),
        "utf8"
      );

      if (needsSchemaMigrationBackup) {
        const previousBody = await getObjectBuffer(s3, bucket, DATABASE_KEY);
        const backupKey =
          "backups/shoplink-before-communications-schema-" +
          Date.now() + "-" + crypto.randomUUID() + ".json";
        await s3.send(new PutObjectCommand({
          Bucket: bucket,
          Key: backupKey,
          Body: previousBody,
          ContentType: "application/json"
        }));
        const verifiedBackup = await getObjectBuffer(s3, bucket, backupKey);
        if (checksum(previousBody) !== checksum(verifiedBackup)) {
          throw new Error("Pre-migration B2 backup verification failed. Database update stopped.");
        }
        console.log("Existing ShopLink database backed up before adding communications collections:", backupKey);
      }

      await s3.send(
        new PutObjectCommand({
          Bucket: bucket,
          Key: DATABASE_KEY,
          Body: body,
          ContentType: "application/json"
        })
      );

      database = draft;
      needsSchemaMigrationBackup = false;

      return result === undefined ? undefined : clone(result);
    });

    writeQueue = operation.catch(error => {
      console.error(
        "ShopLink B2 database write failed:",
        error
      );
    });

    return operation;
  }


  function replace(snapshot) {
    const operation = writeQueue.then(async () => {
      if (!database) {
        throw new Error(
          "B2 database has not been initialized."
        );
      }

      const nextDatabase = validateDatabase(
        clone(snapshot)
      );

      nextDatabase.updatedAt = new Date().toISOString();

      const newBody = Buffer.from(
        JSON.stringify(nextDatabase),
        "utf8"
      );

      const previousBody = await getObjectBuffer(
        s3,
        bucket,
        DATABASE_KEY
      );

      validateDatabase(
        JSON.parse(previousBody.toString("utf8"))
      );

      const backupKey =
        "backups/shoplink-before-refresh-" +
        Date.now() + "-" +
        crypto.randomUUID() + ".json";

      await s3.send(
        new PutObjectCommand({
          Bucket: bucket,
          Key: backupKey,
          Body: previousBody,
          ContentType: "application/json"
        })
      );

      const backupVerification = await getObjectBuffer(
        s3,
        bucket,
        backupKey
      );

      if (
        checksum(previousBody) !==
        checksum(backupVerification)
      ) {
        throw new Error(
          "Existing B2 database backup verification failed."
        );
      }

      let replacementAttempted = false;

      try {
        replacementAttempted = true;

        await s3.send(
          new PutObjectCommand({
            Bucket: bucket,
            Key: DATABASE_KEY,
            Body: newBody,
            ContentType: "application/json"
          })
        );

        const newVerification = await getObjectBuffer(
          s3,
          bucket,
          DATABASE_KEY
        );

        if (checksum(newBody) !== checksum(newVerification)) {
          throw new Error(
            "New B2 database checksum verification failed."
          );
        }

        const verifiedDatabase = validateDatabase(
          JSON.parse(newVerification.toString("utf8"))
        );

        database = verifiedDatabase;
        needsSchemaMigrationBackup = false;

        console.log(
          "ShopLink B2 database refreshed and verified."
        );

        return {
          businesses: database.businesses.length,
          products: database.products.length,
          backupFile: backupKey,
          sha256: checksum(newBody)
        };

      } catch (error) {
        if (replacementAttempted) {
          try {
            await s3.send(
              new PutObjectCommand({
                Bucket: bucket,
                Key: DATABASE_KEY,
                Body: previousBody,
                ContentType: "application/json"
              })
            );

            const restoredBody = await getObjectBuffer(
              s3,
              bucket,
              DATABASE_KEY
            );

            if (
              checksum(previousBody) !==
              checksum(restoredBody)
            ) {
              throw new Error(
                "Restored database checksum does not match."
              );
            }

            console.log(
              "Previous B2 database successfully restored."
            );

          } catch (restoreError) {
            throw new Error(
              "Refresh failed and automatic restoration failed. " +
              "The previous database backup is at " +
              backupKey + ". Original error: " +
              error.message + ". Restoration error: " +
              restoreError.message
            );
          }
        }

        throw error;
      }
    });

    writeQueue = operation.catch(error => {
      console.error(
        "ShopLink B2 database replacement failed:",
        error
      );
    });

    return operation;
  }

  async function uploadProductImage({ businessId, body, contentType }) {
    if (!Buffer.isBuffer(body) || body.length === 0) {
      throw new Error("Product image is empty.");
    }

    const extensionByType = {
      "image/jpeg": "jpg",
      "image/png": "png",
      "image/webp": "webp",
      "image/gif": "gif"
    };

    const extension = extensionByType[contentType];

    if (!extension) {
      throw new Error("Unsupported product image type.");
    }

    const safeBusinessId = String(businessId).replace(/[^a-zA-Z0-9_-]/g, "");
    if (!safeBusinessId) {
      throw new Error("Invalid business ID for product image.");
    }

    const key =
      "product-images/" +
      safeBusinessId + "/" +
      Date.now() + "-" +
      crypto.randomUUID() + "." +
      extension;

    await s3.send(
      new PutObjectCommand({
        Bucket: bucket,
        Key: key,
        Body: body,
        ContentType: contentType,
        CacheControl: "public, max-age=31536000, immutable"
      })
    );

    // Serve images through the ShopLink server so the B2 bucket can remain private.
    const imageUrl =
      "/api/product-image?key=" +
      encodeURIComponent(key);

    return { key, imageUrl };
  }

  async function getProductImage(key) {
    if (
      typeof key !== "string" ||
      !key.startsWith("product-images/") ||
      key.includes("..") ||
      key.includes("\\\\")
    ) {
      throw new Error("Invalid product image key.");
    }

    const result = await s3.send(
      new GetObjectCommand({
        Bucket: bucket,
        Key: key
      })
    );

    const body = Buffer.from(
      await result.Body.transformToByteArray()
    );

    return {
      body,
      contentType: result.ContentType || "application/octet-stream"
    };
  }

  return {
    initialize,
    read,
    update,
    replace,
    uploadProductImage,
    getProductImage
  };
}

module.exports = createB2Store;
