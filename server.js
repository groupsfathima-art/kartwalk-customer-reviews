import express from "express";
import crypto from "crypto";
import multer from "multer";
import pg from "pg";


const app = express();
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 50 * 1024 * 1024, files: 6 }
});

const { Pool } = pg;

const pool = process.env.DATABASE_URL
  ? new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: { rejectUnauthorized: false }
    })
  : null;

const PORT = process.env.PORT || 10000;

const SHOP = process.env.SHOPIFY_SHOP_DOMAIN;
const TOKEN = process.env.SHOPIFY_ADMIN_ACCESS_TOKEN;
const SECRET = process.env.SHOPIFY_API_SECRET;
const API_VERSION = process.env.SHOPIFY_API_VERSION || "2026-07";

/* =========================================================
   RAZORPAY
========================================================= */

const RAZORPAY_KEY_ID = process.env.RAZORPAY_KEY_ID;
const RAZORPAY_KEY_SECRET = process.env.RAZORPAY_KEY_SECRET;
const RAZORPAY_WEBHOOK_SECRET = process.env.RAZORPAY_WEBHOOK_SECRET;

const RAZORPAY_PLANS = {
  month1: process.env.RAZORPAY_PLAN_1_MONTH,
  month6: process.env.RAZORPAY_PLAN_6_MONTH,
  month12: process.env.RAZORPAY_PLAN_12_MONTH
};

const PLAN_MONTHS = {
  month1: 1,
  month6: 6,
  month12: 12
};

const PLAN_NAMES = {
  month1: "KartWalk PDF Tools - 1 Month",
  month6: "KartWalk PDF Tools - 6 Months",
  month12: "KartWalk PDF Tools - 12 Months"
};

const FREE_LIMIT = 5;


/* =========================================================
   RAZORPAY WEBHOOK
   IMPORTANT: Must be BEFORE express.json()
========================================================= */

app.post(
  "/api/razorpay/subscription-webhook",
  express.raw({ type: "application/json", limit: "1mb" }),
  async (req, res) => {
    try {
      if (!RAZORPAY_WEBHOOK_SECRET) {
        return res.status(500).send("Webhook secret not configured");
      }

      const signature = String(
        req.headers["x-razorpay-signature"] || ""
      );

      const expected = crypto
        .createHmac("sha256", RAZORPAY_WEBHOOK_SECRET)
        .update(req.body)
        .digest("hex");

      if (
        !signature ||
        signature.length !== expected.length ||
        !crypto.timingSafeEqual(
          Buffer.from(signature),
          Buffer.from(expected)
        )
      ) {
        return res.status(401).send("Invalid webhook signature");
      }

      const event = JSON.parse(req.body.toString("utf8"));

      const subscription =
        event?.payload?.subscription?.entity || null;

      const payment =
        event?.payload?.payment?.entity || null;

      const subscriptionId =
        subscription?.id ||
        payment?.subscription_id ||
        "";

      if (!pool || !subscriptionId) {
        return res.json({ ok: true });
      }

      /*
       * A successful captured/charged payment grants access.
       * The payment ID table prevents duplicate webhook
       * deliveries from extending access more than once.
       */
      if (
        event.event === "subscription.charged" ||
        event.event === "payment.captured"
      ) {
        const paymentId = String(payment?.id || "");

        if (paymentId) {
          await grantPaidAccess(subscriptionId, paymentId);
        }
      }

      if (
        event.event === "subscription.authenticated" ||
        event.event === "subscription.activated"
      ) {
        await pool.query(
          `
          UPDATE kartwalk_pdf_subscriptions
          SET status=$2,
              updated_at=NOW()
          WHERE subscription_id=$1
          `,
          [subscriptionId, String(subscription?.status || "active")]
        );
      }

      if (
        event.event === "subscription.paused" ||
        event.event === "subscription.halted" ||
        event.event === "subscription.cancelled" ||
        event.event === "subscription.completed"
      ) {
        await pool.query(
          `
          UPDATE kartwalk_pdf_subscriptions
          SET status=$2,
              updated_at=NOW()
          WHERE subscription_id=$1
          `,
          [
            subscriptionId,
            String(
              subscription?.status ||
                event.event.replace("subscription.", "")
            )
          ]
        );
      }

      return res.json({ ok: true });
    } catch (e) {
      console.error("Razorpay webhook error:", e);

      return res.status(500).send("Webhook error");
    }
  }
);

/* =========================================================
   NORMAL JSON
========================================================= */

app.use(express.json({ limit: "1mb" }));

/* =========================================================
   DATABASE
========================================================= */

async function init() {
  if (!pool) return;

  /* Existing reviews table */

  await pool.query(`
    CREATE TABLE IF NOT EXISTS reviews(
      id BIGSERIAL PRIMARY KEY,
      product_id TEXT NOT NULL,
      customer_id TEXT NOT NULL,
      order_id TEXT NOT NULL,
      rating INT NOT NULL CHECK(rating BETWEEN 1 AND 5),
      title TEXT NOT NULL,
      review TEXT NOT NULL,
      customer_name TEXT,
      images JSONB DEFAULT '[]'::jsonb,
      video TEXT,
      approved BOOLEAN DEFAULT FALSE,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      UNIQUE(product_id,customer_id,order_id)
    )
  `);


  await pool.query(`
    ALTER TABLE reviews ADD COLUMN IF NOT EXISTS rejected_at TIMESTAMPTZ,
      ADD COLUMN IF NOT EXISTS delivery_time TIMESTAMPTZ`);
  await pool.query(`CREATE TABLE IF NOT EXISTS kw_review_media(
      key TEXT PRIMARY KEY, review_id BIGINT REFERENCES reviews(id) ON DELETE CASCADE,
      mime TEXT NOT NULL, payload BYTEA NOT NULL
    )`);
  /* Free weekly usage */

  await pool.query(`
    CREATE TABLE IF NOT EXISTS kartwalk_pdf_usage(
      customer_id TEXT NOT NULL,
      week_key TEXT NOT NULL,
      used INT NOT NULL DEFAULT 0,
      updated_at TIMESTAMPTZ DEFAULT NOW(),
      PRIMARY KEY(customer_id,week_key)
    )
  `);

  /* Paid subscriptions */

  await pool.query(`
    CREATE TABLE IF NOT EXISTS kartwalk_pdf_subscriptions(
      subscription_id TEXT PRIMARY KEY,
      customer_id TEXT NOT NULL,
      plan_code TEXT NOT NULL,
      plan_id TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'created',
      paid_until TIMESTAMPTZ,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      updated_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);

  /* Processed Razorpay payments */

  await pool.query(`
    CREATE TABLE IF NOT EXISTS kartwalk_pdf_payments(
      payment_id TEXT PRIMARY KEY,
      subscription_id TEXT NOT NULL,
      customer_id TEXT NOT NULL,
      plan_code TEXT NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);

  await pool.query(`
    CREATE INDEX IF NOT EXISTS
    kartwalk_pdf_subscriptions_customer_idx
    ON kartwalk_pdf_subscriptions(customer_id)
  `);
}

let initialization;
function initializeReviews(){
  if(!initialization) initialization=init().then(()=>{
    if(pool)console.log("Review database ready");
    return Boolean(pool);
  }).catch(err=>{
    console.error("Review initialization failed",String(err.code||err.name).slice(0,25));
    initialization=null;
    return false;
  });
  return initialization;
}
initializeReviews();

/* =========================================================
   SHOPIFY APP PROXY
========================================================= */

function validProxy(req) {
  const rawQuery = String(req.originalUrl || "").split("?")[1] || "";
  const params = new URLSearchParams(rawQuery);
  const signature = String(params.get("signature") || "");

  if (!SECRET || !/^[a-f0-9]{64}$/i.test(signature)) {
    console.warn("App proxy auth rejected", {
      secretConfigured: Boolean(SECRET),
      signaturePresent: Boolean(signature),
      signatureFormatValid: /^[a-f0-9]{64}$/i.test(signature)
    });
    return false;
  }

  params.delete("signature");

  const grouped = new Map();
  for (const [key, value] of params.entries()) {
    if (!grouped.has(key)) grouped.set(key, []);
    grouped.get(key).push(value);
  }

  const msg = [...grouped.entries()]
    .map(([key, values]) => `${key}=${values.join(",")}`)
    .sort()
    .join("");

  const digest = crypto
    .createHmac("sha256", SECRET)
    .update(msg)
    .digest("hex");

  const signatureBuffer = Buffer.from(signature, "hex");
  const digestBuffer = Buffer.from(digest, "hex");
  const valid =
    signatureBuffer.length === digestBuffer.length &&
    crypto.timingSafeEqual(signatureBuffer, digestBuffer);

  if (!valid) {
    console.warn("App proxy signature mismatch", {
      queryKeys: [...grouped.keys()].sort(),
      shopPresent: grouped.has("shop"),
      customerParamPresent: grouped.has("logged_in_customer_id"),
      pathPrefixPresent: grouped.has("path_prefix"),
      timestampPresent: grouped.has("timestamp"),
      secretConfigured: Boolean(SECRET)
    });
  }

  return valid;
}

function customerId(req) {
  return String(
    req.query.logged_in_customer_id || ""
  ).trim();
}

/* =========================================================
   SHOPIFY GRAPHQL
========================================================= */

let cachedToken, expiry = 0;
async function accessToken(){
  if (SHOP !== '93ce53.myshopify.com') throw Error('Check KartWalk shop domain');
  if(TOKEN) return TOKEN;
  if(cachedToken && Date.now()<expiry) return cachedToken;
  if(!SECRET || !process.env.SHOPIFY_API_KEY) throw Error('Missing app credentials');
  const response=await fetch('https://'+SHOP+'/admin/oauth/access_token',{
    method:'POST',redirect:'error',body:new URLSearchParams({
      grant_type:'client_credentials',client_id:process.env.SHOPIFY_API_KEY,client_secret:SECRET
    })});
  const data=await response.json();
  if(!response.ok||!data.access_token) throw Error('Shopify app authorization failed');
  expiry=Date.now()+1000*(Number(data.expires_in||600)-120);
  return cachedToken=data.access_token;
}
async function gql(query, variables = {}) {
  if (!SHOP) {
    throw new Error("Shopify backend not configured");
  }

  const r = await fetch(
    `https://${SHOP}/admin/api/${API_VERSION}/graphql.json`,
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Shopify-Access-Token": await accessToken()
      },
      body: JSON.stringify({
        query,
        variables
      })
    }
  );

  const j = await r.json();

  if (!r.ok || j.errors) {
    throw new Error(
      JSON.stringify(j.errors || j)
    );
  }

  return j.data;
}

/* =========================================================
   CUSTOMER REVIEW ELIGIBILITY
========================================================= */

async function eligible(cid,pid,oid='',line=''){
  const no={eligible:false,message:'A matching delivered purchase is required.'};
  if(!/^\d+$/.test(cid)||!/^\d+$/.test(pid)||(oid&&!/^\d+$/.test(oid))||(line&&!/^\d+$/.test(line))) return no;
  const fields=`id name cancelledAt displayFulfillmentStatus customer{id firstName lastName}
    fulfillments{status displayStatus deliveredAt fulfillmentLineItems(first:50){
      nodes{lineItem{id product{id}}} pageInfo{hasNextPage endCursor}
    }}`;
  let after=null;
  do{
    const data=oid ? await gql(`query($id:ID!){order(id:$id){${fields}}}`,{id:'gid://shopify/Order/'+oid})
      :await gql(`query($q:String!,$after:String){orders(first:3,after:$after,query:$q,sortKey:CREATED_AT,reverse:true){nodes{${fields}} pageInfo{hasNextPage endCursor}}}`,{q:'customer_id:'+cid,after});
    for(const o of oid?[data.order]:data.orders.nodes){
      if(!o||o.customer?.id!=='gid://shopify/Customer/'+cid||o.cancelledAt!==null||o.displayFulfillmentStatus!=='FULFILLED') continue;
      const live=o.fulfillments.filter(f=>f.status!=='CANCELLED');
      if(!live.length||!live.every(f=>f.displayStatus==='DELIVERED')) continue;
      const matches=live.filter(f=>f.fulfillmentLineItems.nodes.some(n=>n.lineItem.product?.id==='gid://shopify/Product/'+pid&&(!line||n.lineItem.id==='gid://shopify/LineItem/'+line)));
      if(!matches.length) continue;
      const dates=matches.map(f=>f.deliveredAt).filter(Boolean).sort();
      return {eligible:true,orderId:o.id.split('/').pop(),orderName:o.name,
        customerName:[o.customer.firstName,o.customer.lastName].filter(Boolean).join(' '),
        delivery:dates.length===matches.length?dates.at(-1):null};
    }
    after=!oid&&data.orders.pageInfo.hasNextPage?data.orders.pageInfo.endCursor:null;
  }while(after);
  return no;
}
function weekKey() {
  /*
   * Weekly free allowance resets Monday.
   * Uses UTC consistently on the server.
   */

  const now = new Date();

  const d = new Date(
    Date.UTC(
      now.getUTCFullYear(),
      now.getUTCMonth(),
      now.getUTCDate()
    )
  );

  let day = d.getUTCDay();

  if (day === 0) day = 7;

  d.setUTCDate(
    d.getUTCDate() + 4 - day
  );

  const yearStart = new Date(
    Date.UTC(d.getUTCFullYear(), 0, 1)
  );

  const week = Math.ceil(
    ((d - yearStart) / 86400000 + 1) / 7
  );

  return (
    d.getUTCFullYear() +
    "-W" +
    String(week).padStart(2, "0")
  );
}

async function getPaidAccess(cid) {
  const result = await pool.query(
    `
    SELECT
      subscription_id,
      plan_code,
      status,
      paid_until
    FROM kartwalk_pdf_subscriptions
    WHERE customer_id=$1
      AND paid_until IS NOT NULL
      AND paid_until > NOW()
    ORDER BY paid_until DESC
    LIMIT 1
    `,
    [cid]
  );

  if (!result.rowCount) {
    return {
      paid: false,
      paidUntil: null
    };
  }

  return {
    paid: true,
    paidUntil:
      result.rows[0].paid_until
  };
}

async function getUsage(cid) {
  const wk = weekKey();

  const result = await pool.query(
    `
    SELECT used
    FROM kartwalk_pdf_usage
    WHERE customer_id=$1
      AND week_key=$2
    `,
    [cid, wk]
  );

  const used = result.rowCount
    ? Number(result.rows[0].used || 0)
    : 0;

  return {
    used,
    remaining: Math.max(
      0,
      FREE_LIMIT - used
    )
  };
}

async function consumeFreeUse(cid) {
  const wk = weekKey();

  /*
   * Atomic query prevents two browser
   * requests from bypassing the 5-use limit.
   */

  const result = await pool.query(
    `
    INSERT INTO kartwalk_pdf_usage(
      customer_id,
      week_key,
      used
    )
    VALUES($1,$2,1)

    ON CONFLICT(customer_id,week_key)

    DO UPDATE SET
      used=kartwalk_pdf_usage.used+1,
      updated_at=NOW()

    WHERE kartwalk_pdf_usage.used < $3

    RETURNING used
    `,
    [
      cid,
      wk,
      FREE_LIMIT
    ]
  );

  if (!result.rowCount) {
    return {
      allowed: false,
      used: FREE_LIMIT,
      remaining: 0
    };
  }

  const used =
    Number(result.rows[0].used);

  return {
    allowed: true,
    used,
    remaining: Math.max(
      0,
      FREE_LIMIT - used
    )
  };
}

/* =========================================================
   RAZORPAY API
========================================================= */

async function razorpayRequest(
  path,
  options = {}
) {
  if (
    !RAZORPAY_KEY_ID ||
    !RAZORPAY_KEY_SECRET
  ) {
    throw new Error(
      "Razorpay API keys are not configured"
    );
  }

  const auth = Buffer.from(
    `${RAZORPAY_KEY_ID}:${RAZORPAY_KEY_SECRET}`
  ).toString("base64");

  const response = await fetch(
    `https://api.razorpay.com/v1${path}`,
    {
      ...options,

      headers: {
        Authorization: `Basic ${auth}`,
        "Content-Type": "application/json",
        ...(options.headers || {})
      }
    }
  );

  const data = await response.json();

  if (!response.ok) {
    throw new Error(
      data?.error?.description ||
        "Razorpay request failed"
    );
  }

  return data;
}

/* =========================================================
   GRANT PAID ACCESS
========================================================= */

async function grantPaidAccess(
  subscriptionId,
  paymentId
) {
  const client =
    await pool.connect();

  try {
    await client.query("BEGIN");

    const subResult =
      await client.query(
        `
        SELECT *
        FROM kartwalk_pdf_subscriptions
        WHERE subscription_id=$1
        FOR UPDATE
        `,
        [subscriptionId]
      );

    if (!subResult.rowCount) {
      await client.query("ROLLBACK");
      return false;
    }

    const sub = subResult.rows[0];

    const months =
      PLAN_MONTHS[sub.plan_code];

    if (!months) {
      throw new Error(
        "Unknown subscription plan"
      );
    }

    /*
     * Prevent duplicate webhook/callback
     * from granting the same payment twice.
     */

    const paymentInsert =
      await client.query(
        `
        INSERT INTO kartwalk_pdf_payments(
          payment_id,
          subscription_id,
          customer_id,
          plan_code
        )
        VALUES($1,$2,$3,$4)

        ON CONFLICT(payment_id)
        DO NOTHING

        RETURNING payment_id
        `,
        [
          paymentId,
          subscriptionId,
          sub.customer_id,
          sub.plan_code
        ]
      );

    if (!paymentInsert.rowCount) {
      await client.query("COMMIT");
      return true;
    }

    await client.query(
      `
      UPDATE kartwalk_pdf_subscriptions

      SET
        status='active',

        paid_until=
          (
            CASE
              WHEN paid_until IS NOT NULL
               AND paid_until > NOW()
              THEN paid_until
              ELSE NOW()
            END
          )
          +
          make_interval(months => $2),

        updated_at=NOW()

      WHERE subscription_id=$1
      `,
      [
        subscriptionId,
        months
      ]
    );

    await client.query("COMMIT");

    return true;
  } catch (e) {
    await client.query("ROLLBACK");
    throw e;
  } finally {
    client.release();
  }
}

/* =========================================================
   PDF ACCESS STATUS
========================================================= */

async function pdfStatus(
  req,
  res
) {
  try {
    if (!validProxy(req)) {
      return res.status(401).json({
        allowed: false,
        message:
          "Invalid storefront request."
      });
    }

    const cid = customerId(req);

    if (!cid) {
      return res.status(401).json({
        allowed: false,
        loginRequired: true,
        message:
          "Please sign in to your KartWalk account."
      });
    }

    if (!pool) {
      return res.status(503).json({
        allowed: false,
        message:
          "Access database is unavailable."
      });
    }

    const paid =
      await getPaidAccess(cid);

    const usage =
      await getUsage(cid);

    if (paid.paid) {
      return res.json({
        allowed: true,
        paid: true,
        paidUntil:
          paid.paidUntil,
        used: usage.used,
        limit: FREE_LIMIT,
        remaining:
          usage.remaining
      });
    }

    return res.json({
      allowed:
        usage.used < FREE_LIMIT,
      paid: false,
      used: usage.used,
      limit: FREE_LIMIT,
      remaining:
        usage.remaining
    });
  } catch (e) {
    console.error(
      "PDF status error:",
      e
    );

    return res.status(500).json({
      allowed: false,
      message:
        "Could not check PDF access."
    });
  }
}

/* =========================================================
   PDF CONSUME FREE USE
========================================================= */

async function pdfConsume(
  req,
  res
) {
  try {
    if (!validProxy(req)) {
      return res.status(401).json({
        allowed: false,
        message:
          "Invalid storefront request."
      });
    }

    const cid = customerId(req);

    if (!cid) {
      return res.status(401).json({
        allowed: false,
        loginRequired: true,
        message:
          "Please sign in first."
      });
    }

    if (!pool) {
      return res.status(503).json({
        allowed: false
      });
    }

    const paid =
      await getPaidAccess(cid);

    if (paid.paid) {
      return res.json({
        allowed: true,
        paid: true,
        paidUntil:
          paid.paidUntil
      });
    }

    const result =
      await consumeFreeUse(cid);

    if (!result.allowed) {
      return res.status(403).json({
        allowed: false,
        paid: false,
        used: FREE_LIMIT,
        limit: FREE_LIMIT,
        remaining: 0,
        upgradeRequired: true
      });
    }

    return res.json({
      allowed: true,
      paid: false,
      used: result.used,
      limit: FREE_LIMIT,
      remaining:
        result.remaining
    });
  } catch (e) {
    console.error(
      "PDF consume error:",
      e
    );

    return res.status(500).json({
      allowed: false,
      message:
        "Could not update free usage."
    });
  }
}

/* =========================================================
   CREATE RAZORPAY SUBSCRIPTION
========================================================= */

async function createSubscription(
  req,
  res
) {
  try {
    if (!validProxy(req)) {
      return res.status(401).json({
        success: false,
        message:
          "Invalid storefront request."
      });
    }

    const cid = customerId(req);

    if (!cid) {
      return res.status(401).json({
        success: false,
        loginRequired: true,
        message:
          "Please sign in first."
      });
    }

    if (!pool) {
      return res.status(503).json({
        success: false,
        message:
          "Database unavailable."
      });
    }

    const planCode =
      String(req.body?.plan || "");

    const planId =
      RAZORPAY_PLANS[planCode];

    if (
      !planId ||
      !PLAN_MONTHS[planCode]
    ) {
      return res.status(400).json({
        success: false,
        message:
          "Invalid subscription plan."
      });
    }

    /*
     * total_count: 1
     *
     * This makes each option a fixed-duration
     * purchase instead of silently charging
     * the customer forever.
     */

    const subscription =
      await razorpayRequest(
        "/subscriptions",
        {
          method: "POST",

          body: JSON.stringify({
            plan_id: planId,
            total_count: 1,
            quantity: 1,
            customer_notify: 1,

            notes: {
              customer_id: cid,
              kartwalk_plan:
                planCode
            }
          })
        }
      );

    await pool.query(
      `
      INSERT INTO kartwalk_pdf_subscriptions(
        subscription_id,
        customer_id,
        plan_code,
        plan_id,
        status
      )

      VALUES($1,$2,$3,$4,$5)

      ON CONFLICT(subscription_id)

      DO UPDATE SET
        customer_id=EXCLUDED.customer_id,
        plan_code=EXCLUDED.plan_code,
        plan_id=EXCLUDED.plan_id,
        status=EXCLUDED.status,
        updated_at=NOW()
      `,
      [
        subscription.id,
        cid,
        planCode,
        planId,
        subscription.status ||
          "created"
      ]
    );

    return res.json({
      success: true,
      keyId:
        RAZORPAY_KEY_ID,
      subscriptionId:
        subscription.id,
      description:
        PLAN_NAMES[planCode]
    });
  } catch (e) {
    console.error(
      "Create subscription error:",
      e
    );

    return res.status(500).json({
      success: false,
      message:
        e.message ||
        "Could not create subscription."
    });
  }
}

/* =========================================================
   VERIFY RAZORPAY CHECKOUT
========================================================= */

async function verifySubscription(
  req,
  res
) {
  try {
    if (!validProxy(req)) {
      return res.status(401).json({
        success: false,
        message:
          "Invalid storefront request."
      });
    }

    const cid = customerId(req);

    if (!cid) {
      return res.status(401).json({
        success: false,
        message:
          "Please sign in first."
      });
    }

    const paymentId =
      String(
        req.body
          ?.razorpay_payment_id ||
          ""
      );

    const subscriptionId =
      String(
        req.body
          ?.razorpay_subscription_id ||
          ""
      );

    const signature =
      String(
        req.body
          ?.razorpay_signature ||
          ""
      );

    if (
      !paymentId ||
      !subscriptionId ||
      !signature
    ) {
      return res.status(400).json({
        success: false,
        message:
          "Missing Razorpay payment details."
      });
    }

    const expected =
      crypto
        .createHmac(
          "sha256",
          RAZORPAY_KEY_SECRET
        )
        .update(
          `${paymentId}|${subscriptionId}`
        )
        .digest("hex");

    if (
      signature.length !==
        expected.length ||
      !crypto.timingSafeEqual(
        Buffer.from(signature),
        Buffer.from(expected)
      )
    ) {
      return res.status(401).json({
        success: false,
        message:
          "Payment verification failed."
      });
    }

    /*
     * Make sure this subscription
     * belongs to the signed-in
     * Shopify customer.
     */

    const own =
      await pool.query(
        `
        SELECT customer_id
        FROM kartwalk_pdf_subscriptions
        WHERE subscription_id=$1
          AND customer_id=$2
        `,
        [
          subscriptionId,
          cid
        ]
      );

    if (!own.rowCount) {
      return res.status(403).json({
        success: false,
        message:
          "Subscription does not belong to this customer."
      });
    }

    /*
     * Verify payment with Razorpay server.
     */

    const payment =
      await razorpayRequest(
        `/payments/${encodeURIComponent(
          paymentId
        )}`
      );

    if (
      payment.subscription_id !==
      subscriptionId
    ) {
      return res.status(400).json({
        success: false,
        message:
          "Payment subscription mismatch."
      });
    }

    if (
      payment.status !==
        "captured" &&
      payment.status !==
        "authorized"
    ) {
      return res.status(400).json({
        success: false,
        message:
          "Payment is not successful yet."
      });
    }

    await grantPaidAccess(
      subscriptionId,
      paymentId
    );

    const access =
      await getPaidAccess(cid);

    return res.json({
      success: true,
      paid: true,
      paidUntil:
        access.paidUntil
    });
  } catch (e) {
    console.error(
      "Verify subscription error:",
      e
    );

    return res.status(500).json({
      success: false,
      message:
        e.message ||
        "Payment verification failed."
    });
  }
}

/* =========================================================
   PDF ACCESS ROUTES
========================================================= */

app.get(
  "/pdf-access",
  async (req, res) => {
    const action =
      String(
        req.query.action ||
        "status"
      );

    if (action === "status") {
      return pdfStatus(req, res);
    }

    return res.status(400).json({
      success: false,
      message:
        "Unknown action."
    });
  }
);

app.post(
  "/pdf-access",
  async (req, res) => {
    const action =
      String(req.query.action || "");

    if (action === "consume") {
      return pdfConsume(req, res);
    }

    if (
      action ===
      "create-subscription"
    ) {
      return createSubscription(
        req,
        res
      );
    }

    if (
      action ===
      "verify-subscription"
    ) {
      return verifySubscription(
        req,
        res
      );
    }

    return res.status(400).json({
      success: false,
      message:
        "Unknown action."
    });
  }
);

/* =========================================================
   HEALTH
========================================================= */

app.get(
  "/health",
  (req, res) =>
    res.json({
      ok: true,
      service:
        "kartwalk-customer-reviews",
      pdfAccess: true,
      razorpay:
        !!(
          RAZORPAY_KEY_ID &&
          RAZORPAY_KEY_SECRET
        )
    })
);

/* =========================================================
   EXISTING CUSTOMER REVIEWS
========================================================= */
gql('{shop{id}}').then(d=>console.log(d.shop.id==='gid://shopify/Shop/84790837564'?'Review shop verified':'Review shop mismatch')).catch(e=>console.error('Review shop check failed',e.message.startsWith('Check KartWalk')?'domain':'authorization'));
const reviewHost='https://kartwalk-customer-reviews.onrender.com';
const mediaPath='/review-media/';
const types=['image/jpeg','image/png','image/webp','video/mp4','video/webm','video/quicktime'];
function moderator(req){
  const password=process.env.REVIEW_ADMIN_PASSWORD;
  if(!password||password.length<20) return false;
  const expected='Basic '+Buffer.from('admin:'+password).toString('base64');
  const header=req.get('authorization')||'';
  const hash=s=>crypto.createHash('sha256').update(s).digest();
  return crypto.timingSafeEqual(hash(expected),hash(header));
}
app.get('/review-media/:key',async(req,res)=>{
  res.set({'Cache-Control':'private, no-store','X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'none'; media-src 'self'; sandbox"});
  if(!/^[a-f0-9-]{36}$/.test(req.params.key))return res.sendStatus(404);
  const {rows:[file]}=await pool.query('SELECT m.mime,m.payload FROM kw_review_media m JOIN reviews r ON r.id=m.review_id WHERE m.key=$1 AND (r.approved IS TRUE OR $2)',[req.params.key,moderator(req)]);
  if(!file||!types.includes(file.mime))return res.sendStatus(404);
  const n=file.payload.length, range=req.range(n);
  res.set('Accept-Ranges','bytes').type(file.mime);
  if(range===-1)return res.set('Content-Range','bytes */'+n).sendStatus(416);
  if(Array.isArray(range)&&range.type==='bytes'){
    const {start,end}=range[0];
    return res.status(206).set('Content-Range','bytes '+start+'-'+end+'/'+n).send(file.payload.subarray(start,end+1));
  }
  res.send(file.payload);
});
app.use('/moderate',(req,res,next)=>{
  res.set({'Cache-Control':'no-store','X-Frame-Options':'DENY','Referrer-Policy':'no-referrer','Content-Security-Policy':"default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' https://res.cloudinary.com; media-src 'self' https://res.cloudinary.com; frame-ancestors 'none'; base-uri 'none'"});
  if(!moderator(req))return res.set('WWW-Authenticate','Basic realm="KartWalk reviews"').sendStatus(401);
  next();
});
app.get('/moderate/list',async(req,res)=>{
  if(!await initializeReviews())return res.sendStatus(503);
  const {rows}=await pool.query('SELECT id,product_id,customer_name,rating,title,review,images,video,delivery_time FROM reviews WHERE approved IS NOT TRUE AND rejected_at IS NULL ORDER BY id DESC');
  res.json(rows);
});
app.post('/moderate/:id',async(req,res)=>{
  if(req.get('origin')!==reviewHost||req.get('X-Review-Action')!=='1'||!/^\d+$/.test(req.params.id)||typeof req.body?.approve!=='boolean')return res.sendStatus(403);
  let delivery=null;
  if(req.body.approve){
    const {rows:[row]}=await pool.query('SELECT customer_id,product_id,order_id FROM reviews WHERE id=$1 AND approved IS NOT TRUE AND rejected_at IS NULL',[req.params.id]);
    if(!row)return res.sendStatus(409);
    const proof=await eligible(row.customer_id,row.product_id,row.order_id);
    if(!proof.eligible||proof.orderId!==row.order_id)return res.sendStatus(422);
    delivery=proof.delivery;
  }
  const {rowCount}=await pool.query('UPDATE reviews SET approved=$2,delivery_time=COALESCE($3,delivery_time),rejected_at=CASE WHEN $2 THEN NULL ELSE NOW() END WHERE id=$1 AND approved IS NOT TRUE AND rejected_at IS NULL',[req.params.id,req.body.approve,delivery]);
  res.sendStatus(rowCount?200:409);
});
app.get('/moderate',(_,res)=>res.send(`<!doctype html><meta name="viewport" content="width=device-width,initial-scale=1"><title>KartWalk reviews</title>
<style>body{max-width:760px;margin:32px auto;padding:0 16px;font:16px/1.5 system-ui;color:#152036;background:#f5f6fa}article{background:white;padding:20px;margin:16px 0;border-radius:16px;box-shadow:0 3px 14px #1622450a;overflow-wrap:anywhere}button{background:#174ad2;color:white;padding:13px 18px;border:0;border-radius:10px;font-weight:bold;margin:5px;cursor:pointer}button:last-of-type:not(:first-of-type){background:#861936}img,video{max-width:100%;max-height:300px}p{white-space:pre-wrap}</style>
<h1>KartWalk · Pending reviews</h1><button id="alerts">Enable browser alerts</button><p id="status"></p><main></main>
<script>
const main=document.querySelector('main'),msg=document.querySelector('#status');
let last=null,busy=false;
document.querySelector('#alerts').onclick=async e=>{
 e.target.textContent=('Notification' in window && await Notification.requestPermission()==='granted')?'Alerts enabled while open':'Allow notifications in browser settings';
};
async function refresh(){
 if(busy)return;
 busy=true;
 try{
 const response=await fetch('/moderate/list');if(!response.ok)throw Error();
 const rows=await response.json(),ids=rows.map(r=>r.id);
 msg.textContent=rows.length+' awaiting your decision';
 if(JSON.stringify(ids)===JSON.stringify(last))return;
 if(last&&ids.some(id=>!last.includes(id))&&window.Notification?.permission==='granted'){
 try{new Notification('KartWalk · New review awaiting approval')}catch{}
 }
 last=ids;main.replaceChildren();
 for(const r of rows){
 const card=document.createElement('article');main.append(card);
 function add(tag,t){const el=document.createElement(tag);el.textContent=t;card.append(el);return el}
 add('strong',r.customer_name+' · '+'★'.repeat(r.rating));
 const a=add('p','Product '+r.product_id+(r.delivery_time?' · Delivered '+new Date(r.delivery_time).toLocaleDateString('en-IN',{timeZone:'Asia/Kolkata'}):''));
 const link=add('a','Open product in Shopify');link.href='https://admin.shopify.com/store/93ce53/products/'+encodeURIComponent(r.product_id);link.target='_blank';link.rel='noopener';
 add('h3',r.title);add('p',r.review);
 for(const url of r.images||[])add('img','').src=url;
 if(r.video){const video=add('video','');video.controls=true;video.src=r.video}
 add('hr','');
 for(const approve of [true,false]){
 const label=approve?'Approve':'Disapprove';
 add('button',label).onclick=async()=>{
 if(!confirm(label+' this review?'))return;
 try{const result=await fetch('/moderate/'+r.id,{method:'POST',headers:{'Content-Type':'application/json','X-Review-Action':'1'},body:JSON.stringify({approve})});if(!result.ok)throw Error();card.remove();await refresh()}catch{alert('Decision not confirmed. Refresh to check.')}
 };
 }
 }
 }catch{msg.textContent='Unable to load reviews. Retrying…'}finally{busy=false}
}
refresh();setInterval(refresh,30000);
</script>`));


app.get(
  "/eligibility",
  async (req, res) => {
    try {
      if (!validProxy(req)) {
        return res
          .status(401)
          .json({
            eligible: false,
            message:
              "Invalid storefront request."
          });
      }

      const cid =
        customerId(req);

      if (!cid) {
        return res
          .status(401)
          .json({
            eligible: false,
            message:
              "Please sign in to your KartWalk account."
          });
      }

      const pid =
        String(
          req.query.product_id ||
            ""
        );

      if (!pid) {
        return res
          .status(400)
          .json({
            eligible: false,
            message:
              "Missing product."
          });
      }

      res.json(
        await eligible(cid, pid)
      );
    } catch (e) {
      console.error(e);

      res.status(500).json({
        eligible: false,
        message:
          "Could not verify delivery right now."
      });
    }
  }
);

app.get(
  "/reviews",
  async (req, res) => {
    res.set("Cache-Control","no-store");
    try {
      if (!pool) {
        return res.json({
          reviews: []
        });
      }

      const pid =
        String(
          req.query.product_id ||
            ""
        );

      const r =
        await pool.query(
          `
          SELECT
            rating,
            title,
            review,
            customer_name,
            images,
            video,
            delivery_time,created_at
          FROM reviews
          WHERE product_id=$1
            AND approved=TRUE
          ORDER BY created_at DESC
          `,
          [pid]
        );

      res.json({
        reviews: r.rows.map(
          x => ({
            ...x,
            date:x.delivery_time?'Delivered '+new Date(x.delivery_time).toLocaleDateString('en-IN',{timeZone:'Asia/Kolkata',day:'numeric',month:'short',year:'numeric'}):'',
            delivery_label:x.delivery_time?'Delivered '+new Date(x.delivery_time).toLocaleDateString('en-IN',{timeZone:'Asia/Kolkata',day:'numeric',month:'short',year:'numeric'}):''
          })
        )
      });
    } catch (e) {
      console.error(e);

      res.status(500).json({
        reviews: []
      });
    }
  }
);

app.post(
  "/submit",
  async (req,res,next)=>{
    if(!validProxy(req)||req.query.shop!==SHOP||!/^\d+$/.test(customerId(req))||!(Math.abs(Date.now()/1000-Number(req.query.timestamp))<300))return res.status(401).json({success:false});
    if(!pool||!await initializeReviews())return res.status(503).json({success:false});
    next();
  },

  upload.fields([
    {
      name: "images",
      maxCount: 5
    },
    {
      name: "video",
      maxCount: 1
    }
  ]),

  async (req, res) => {
    try {
      if (!validProxy(req)) {
        return res
          .status(401)
          .json({
            success: false,
            message:
              "Invalid storefront request."
          });
      }

      const cid =
        customerId(req);

      if (!cid) {
        return res
          .status(401)
          .json({
            success: false,
            message:
              "Please sign in first."
          });
      }

      if (!pool) {
        return res
          .status(503)
          .json({
            success: false,
            message:
              "Review database is not configured yet."
          });
      }

      const pid =
        String(
          req.body.product_id ||
            ""
        );

      const check =
        await eligible(cid,pid,String(req.body.order_id||''),String(req.body.line_item_id||''));

      if (!check.eligible) {
        return res
          .status(403)
          .json({
            success: false,
            message:
              check.message
          });
      }

      const rating =
        Number(
          req.body.rating
        );

      const title =
        String(
          req.body.title || ""
        ).trim();

      const review =
        String(
          req.body.review || ""
        ).trim();

      if (
        !Number.isInteger(
          rating
        ) ||
        rating < 1 ||
        rating > 5 ||
        !title ||
        !review
      ) {
        return res
          .status(400)
          .json({
            success: false,
            message:
              "Please complete rating, title and review."
          });
      }

      const files=[...(req.files?.images||[]),...(req.files?.video||[])];
      if(files.reduce((n,f)=>n+f.size,0)>50*1024*1024||files.some(f=>!types.includes(f.mimetype)||!f.size||f.mimetype.split('/')[0]!== (f.fieldname==='images'?'image':'video')))return res.status(400).json({success:false,message:'Use JPEG, PNG, WebP, MP4, MOV or WebM up to 50 MB total.'});
      for(const f of files){
        const h=f.buffer.subarray(0,12);
        const ok={'image/jpeg':h.toString('hex').startsWith('ffd8ff'),'image/png':h.toString('hex').startsWith('89504e470d0a1a0a'),'image/webp':h.toString('ascii',0,4)==='RIFF'&&h.toString('ascii',8)==='WEBP','video/webm':h.toString('hex').startsWith('1a45dfa3'),'video/mp4':h.toString('ascii',4,8)==='ftyp','video/quicktime':h.toString('ascii',4,8)==='ftyp'};
        if(!ok[f.mimetype])return res.status(400).json({success:false,message:'Invalid file type.'});
      }
      const media=files.map(f=>({...f,key:crypto.randomUUID()}));
      const urls=media.map(f=>reviewHost+mediaPath+f.key);
      const video=req.files?.video?.length?urls.pop():null;
      const images=urls;
      const client=await pool.connect();
      try{
      await client.query('BEGIN');
      const result=await client.query(
        `
        INSERT INTO reviews(
          product_id,
          customer_id,
          order_id,
          rating,
          title,
          review,
          customer_name,
          images,
          video,delivery_time,approved
        )

        VALUES(
          $1,$2,$3,$4,$5,
          $6,$7,$8,$9,$10,FALSE
        ) RETURNING id
        `,
        [
          pid,
          cid,
          check.orderId,
          rating,
          title.slice(0, 100),
          review.slice(0, 2000),
          check.customerName ||
            "KartWalk Customer",
          JSON.stringify(images),
          video,check.delivery
        ]
      );
      for(const file of media)await client.query('INSERT INTO kw_review_media(key,review_id,mime,payload) VALUES($1,$2,$3,$4)',[file.key,result.rows[0].id,file.mimetype,file.buffer]);
      await client.query('COMMIT');
      }catch(err){await client.query('ROLLBACK');throw err}finally{client.release()}

      res.json({
        success: true,
        pending_approval: true
      });
    } catch (e) {
      console.error(e);

      if (
        e.code === "23505"
      ) {
        return res
          .status(409)
          .json({
            success: false,
            message:
              "You already reviewed this delivered order."
          });
      }

      res.status(500).json({
        success: false,
        message:
          "Review could not be submitted."
      });
    }
  }
);

/* =========================================================
   START SERVER
========================================================= */

app.listen(
  PORT,
  () =>
    console.log(
      `KartWalk Reviews + PDF Access running on ${PORT}`
    )
);

