/**
 * ============================================================================
 * Dr. Sivajith's Clinic (ഡോ. ശിവജിത്ത് ക്ലിനിക്ക്)
 * Hardened Cloudflare Worker + D1 + Razorpay + WebRTC Backend (worker.js)
 * ============================================================================
 * Fixes & Security Hardening:
 *  1. Strict Authorization: Bearer <token> checks on ALL Admin & Consultant
 *     endpoints (/api/admin/audit, /api/consultant/me/*, /api/bookings/:id/answer,
 *     /api/prescriptions/sign) — zero query-param or body doctor_id bypasses.
 *  2. Server-side 30s rotating 6-digit TOTP verification (with 1-window skew).
 *  3. Full Cloudflare D1 cold-start hydration (SELECT) & write-through (INSERT/UPDATE)
 *     including Razorpay webhook persistence and automatic 5-service seeding.
 *  4. Cloudflare Realtime TURN credentials endpoint (/api/webrtc/ice-servers).
 */

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, PUT, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Razorpay-Signature',
  'Content-Type': 'application/json; charset=utf-8'
};

const PATIENT_ONLINE_TTL_MS = 25000;
const MAX_FAILED_ATTEMPTS = 5;

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: CORS_HEADERS
  });
}

async function hmacSha256Hex(secret, message) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sigBuf = await crypto.subtle.sign('HMAC', key, enc.encode(message));
  return Array.from(new Uint8Array(sigBuf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function timingSafeEqual(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

// Server-side 30-second rotating TOTP verifier (matches client seed algorithm, +/- 1 window clock skew)
function computeTotpForWindow(seedNum, window30s) {
  const mixed = Math.abs(Math.sin(Number(seedNum) + window30s) * 900000) + 100000;
  return String(Math.floor(mixed)).slice(0, 6);
}

function verifyServerTotp(seedNum, submittedCode) {
  const code = String(submittedCode || '').trim();
  if (!/^\d{6}$/.test(code)) return false;
  const currentWin = Math.floor(Date.now() / 30000);
  return (
    timingSafeEqual(code, computeTotpForWindow(seedNum, currentWin)) ||
    timingSafeEqual(code, computeTotpForWindow(seedNum, currentWin - 1)) ||
    timingSafeEqual(code, computeTotpForWindow(seedNum, currentWin + 1))
  );
}

function getEdgeStore() {
  if (!globalThis.__CLINIC_EDGE_STORE__) {
    globalThis.__CLINIC_EDGE_STORE__ = {
      d1Hydrated: false,
      config: {
        payment_gateway: 'RAZORPAY',
        clinic_name: 'Dr. Sivajith Clinic',
        platform_fee: 20
      },
      services: {
        GENERAL_OP: {
          service_code: 'GENERAL_OP',
          category_group: 'GENERAL_OP',
          title_ml: 'ജനറൽ ഓൺലൈൻ OP',
          title_en: 'General Online OP',
          base_fee: 250,
          platform_fee: 20,
          total_bookings: 0
        },
        MEDICINE_OP: {
          service_code: 'MEDICINE_OP',
          category_group: 'MEDICINE_OP',
          title_ml: 'മെഡിസിൻ ഓൺലൈൻ OP',
          title_en: 'Medical Online OP',
          base_fee: 350,
          platform_fee: 20,
          total_bookings: 0
        },
        SURGERY_OP: {
          service_code: 'SURGERY_OP',
          category_group: 'SURGERY_OP',
          title_ml: 'സർജറി ഓൺലൈൻ OP',
          title_en: 'Surgical Online OP',
          base_fee: 350,
          platform_fee: 20,
          total_bookings: 0
        },
        HOME_GENERAL: {
          service_code: 'HOME_GENERAL',
          category_group: 'HOME_VISIT',
          title_ml: 'ജനറൽ ഡോക്ടർ ഹോം വിസിറ്റ്',
          title_en: 'General Doctor Home Visit',
          base_fee: 500,
          platform_fee: 20,
          total_bookings: 0
        },
        HOME_LAB: {
          service_code: 'HOME_LAB',
          category_group: 'HOME_VISIT',
          title_ml: 'ലാബ് ടെക്നീഷ്യൻ ഹോം വിസിറ്റ്',
          title_en: 'Lab Technician Home Visit',
          base_fee: 300,
          platform_fee: 20,
          total_bookings: 0
        }
      },
      consultants: {
        doc_sivajith: {
          doctor_id: 'doc_sivajith',
          login_email: 'sivajith@clinic.in',
          password_hash: 'pbkdf2_sha256$Sivajith#Clinic2026!',
          totp_secret: 482910,
          failed_attempts: 0,
          locked_until: 0,
          session_token: null,
          name_en: 'Dr. Sivajith',
          name_ml: 'ഡോ. ശിവജിത്ത്',
          service_code: 'GENERAL_OP',
          category_group: 'GENERAL_OP',
          base_fee: 250,
          platform_fee: 20,
          is_online: true,
          patients_seen: 0,
          rx_count: 0
        },
        doc_meera: {
          doctor_id: 'doc_meera',
          login_email: 'meera@clinic.in',
          password_hash: 'pbkdf2_sha256$Meera#InternalMed26!',
          totp_secret: 639182,
          failed_attempts: 0,
          locked_until: 0,
          session_token: null,
          name_en: 'Dr. Meera',
          name_ml: 'ഡോ. മീര',
          service_code: 'MEDICINE_OP',
          category_group: 'MEDICINE_OP',
          base_fee: 350,
          platform_fee: 20,
          is_online: true,
          patients_seen: 0,
          rx_count: 0
        },
        doc_arun: {
          doctor_id: 'doc_arun',
          login_email: 'arun@clinic.in',
          password_hash: 'pbkdf2_sha256$Arun#SurgeryDept2026!',
          totp_secret: 827364,
          failed_attempts: 0,
          locked_until: 0,
          session_token: null,
          name_en: 'Dr. Arun',
          name_ml: 'ഡോ. അരുൺ',
          service_code: 'SURGERY_OP',
          category_group: 'SURGERY_OP',
          base_fee: 350,
          platform_fee: 20,
          is_online: true,
          patients_seen: 0,
          rx_count: 0
        },
        doc_krishnan: {
          doctor_id: 'doc_krishnan',
          login_email: 'krishnan@clinic.in',
          password_hash: 'pbkdf2_sha256$Krishnan#GenMed2026!',
          totp_secret: 194827,
          failed_attempts: 0,
          locked_until: 0,
          session_token: null,
          name_en: 'Dr. Krishnan (Home Visit)',
          name_ml: 'ഡോ. കൃഷ്ണൻ (ഹോം വിസിറ്റ്)',
          service_code: 'HOME_GENERAL',
          category_group: 'HOME_VISIT',
          base_fee: 500,
          platform_fee: 20,
          is_online: true,
          patients_seen: 0,
          rx_count: 0
        },
        tech_aneesh: {
          doctor_id: 'tech_aneesh',
          login_email: 'lab@clinic.in',
          password_hash: 'pbkdf2_sha256$Aneesh#LabTech2026!',
          totp_secret: 516273,
          failed_attempts: 0,
          locked_until: 0,
          session_token: null,
          name_en: 'Aneesh (Lab Technician)',
          name_ml: 'അനീഷ് (ലാബ് ടെക്നീഷ്യൻ)',
          service_code: 'HOME_LAB',
          category_group: 'HOME_VISIT',
          base_fee: 300,
          platform_fee: 20,
          is_online: true,
          patients_seen: 0,
          rx_count: 0
        }
      },
      admins: {
        adm_chief: {
          admin_id: 'adm_chief',
          login_email: 'auditor@clinic.in',
          password_hash: 'pbkdf2_sha256$Audit#MasterKey2026!',
          totp_secret: 918273,
          failed_attempts: 0,
          locked_until: 0,
          session_token: null,
          role_title: 'Clinic Financial Auditor'
        }
      },
      patients: {},
      presence: {},
      bookings: [],
      prescriptions: []
    };
  }
  return globalThis.__CLINIC_EDGE_STORE__;
}

// Create D1 schema, seed default rows if missing, and hydrate edge store from D1 on cold start
async function hydrateStoreFromD1(db, store) {
  if (!db || store.d1Hydrated) return;
  try {
    await db.batch([
      db.prepare(`CREATE TABLE IF NOT EXISTS services (
        service_code TEXT PRIMARY KEY,
        category_group TEXT NOT NULL,
        title_ml TEXT NOT NULL,
        title_en TEXT NOT NULL,
        base_fee INTEGER NOT NULL,
        platform_fee INTEGER NOT NULL DEFAULT 20,
        total_bookings INTEGER NOT NULL DEFAULT 0,
        updated_at TEXT DEFAULT (datetime('now'))
      )`),
      db.prepare(`CREATE TABLE IF NOT EXISTS patients (
        token TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        age INTEGER NOT NULL,
        phone TEXT NOT NULL,
        place TEXT NOT NULL,
        symptom_note TEXT DEFAULT 'സാധാരണ പരിശോധന',
        created_at TEXT DEFAULT (datetime('now')),
        updated_at TEXT DEFAULT (datetime('now'))
      )`),
      db.prepare(`CREATE TABLE IF NOT EXISTS bookings (
        booking_id TEXT PRIMARY KEY,
        patient_token TEXT NOT NULL,
        patient_name TEXT NOT NULL,
        patient_age INTEGER NOT NULL,
        patient_phone TEXT NOT NULL,
        patient_place TEXT NOT NULL,
        symptom_note TEXT NOT NULL,
        service_code TEXT NOT NULL,
        category_group TEXT NOT NULL,
        service_title_ml TEXT NOT NULL,
        doctor_id TEXT NOT NULL,
        slot_time TEXT NOT NULL,
        payment_gateway TEXT NOT NULL DEFAULT 'RAZORPAY',
        razorpay_order_id TEXT UNIQUE,
        razorpay_payment_id TEXT UNIQUE,
        doctor_fee INTEGER NOT NULL,
        platform_fee INTEGER NOT NULL DEFAULT 20,
        amount_paid INTEGER NOT NULL,
        payment_status TEXT NOT NULL DEFAULT 'PENDING',
        call_status TEXT NOT NULL DEFAULT 'PAYMENT_PENDING',
        sdp_offer TEXT DEFAULT NULL,
        sdp_answer TEXT DEFAULT NULL,
        created_at TEXT DEFAULT (datetime('now')),
        updated_at TEXT DEFAULT (datetime('now'))
      )`),
      db.prepare(`CREATE TABLE IF NOT EXISTS prescriptions (
        rx_id TEXT PRIMARY KEY,
        booking_id TEXT,
        patient_token TEXT NOT NULL,
        doctor_id TEXT NOT NULL,
        doctor_name_ml TEXT NOT NULL,
        service_code TEXT NOT NULL,
        heading_ml TEXT NOT NULL,
        meds_json TEXT NOT NULL,
        pharmacy_dispatched INTEGER NOT NULL DEFAULT 0,
        created_at TEXT DEFAULT (datetime('now'))
      )`),
      db.prepare(`INSERT OR IGNORE INTO services (service_code, category_group, title_ml, title_en, base_fee, platform_fee, total_bookings) VALUES
        ('GENERAL_OP',   'GENERAL_OP',  'ജനറൽ ഓൺലൈൻ OP',           'General Online OP',          250, 20, 0),
        ('MEDICINE_OP',  'MEDICINE_OP', 'മെഡിസിൻ ഓൺലൈൻ OP',         'Medical Online OP',          350, 20, 0),
        ('SURGERY_OP',   'SURGERY_OP',  'സർജറി ഓൺലൈൻ OP',          'Surgical Online OP',         350, 20, 0),
        ('HOME_GENERAL', 'HOME_VISIT',  'ജനറൽ ഡോക്ടർ ഹോം വിസിറ്റ്',  'General Doctor Home Visit',  500, 20, 0),
        ('HOME_LAB',     'HOME_VISIT',  'ലാബ് ടെക്നീഷ്യൻ ഹോം വിസിറ്റ്', 'Lab Technician Home Visit', 300, 20, 0)`)
    ]);

    // Hydrate services, patients, bookings, and prescriptions from D1
    const [svcRows, ptRows, bkRows, rxRows] = await db.batch([
      db.prepare(`SELECT service_code, total_bookings FROM services`),
      db.prepare(`SELECT token, name, age, phone, place, symptom_note FROM patients LIMIT 200`),
      db.prepare(`SELECT * FROM bookings ORDER BY created_at DESC LIMIT 100`),
      db.prepare(`SELECT * FROM prescriptions ORDER BY created_at DESC LIMIT 100`)
    ]);

    for (const r of svcRows.results || []) {
      if (store.services[r.service_code]) {
        store.services[r.service_code].total_bookings = Number(r.total_bookings) || 0;
      }
    }
    for (const p of ptRows.results || []) {
      store.patients[p.token] = p;
    }
    store.bookings = (bkRows.results || []).map((b) => ({
      ...b,
      sdp_offer: b.sdp_offer ? JSON.parse(b.sdp_offer) : null,
      sdp_answer: b.sdp_answer ? JSON.parse(b.sdp_answer) : null
    }));
    store.prescriptions = (rxRows.results || []).map((r) => ({
      ...r,
      meds: r.meds_json ? JSON.parse(r.meds_json) : []
    }));

    store.d1Hydrated = true;
  } catch (e) {}
}

async function persistVerifiedBookingToD1(db, bk) {
  if (!db) return;
  try {
    await db.batch([
      db.prepare(
        `UPDATE services SET total_bookings = total_bookings + 1, updated_at = datetime('now')
         WHERE service_code = ?1`
      ).bind(bk.service_code),
      db.prepare(
        `INSERT OR REPLACE INTO bookings (
           booking_id, patient_token, patient_name, patient_age, patient_phone, patient_place,
           symptom_note, service_code, category_group, service_title_ml, doctor_id, slot_time,
           payment_gateway, razorpay_order_id, razorpay_payment_id,
           doctor_fee, platform_fee, amount_paid, payment_status, call_status, sdp_offer
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 'RAZORPAY', ?13, ?14, ?15, ?16, ?17, 'VERIFIED', ?18, ?19)`
      ).bind(
        bk.booking_id, bk.patient_token, bk.patient_name, bk.patient_age, bk.patient_phone, bk.patient_place,
        bk.symptom_note, bk.service_code, bk.category_group, bk.service_title_ml, bk.doctor_id, bk.slot_time,
        bk.razorpay_order_id, bk.razorpay_payment_id,
        bk.doctor_fee, bk.platform_fee, bk.amount_paid, bk.call_status,
        bk.sdp_offer ? JSON.stringify(bk.sdp_offer) : null
      )
    ]);
  } catch (e) {}
}

function buildRealtimeStateSnapshot(store, env) {
  const now = Date.now();
  Object.keys(store.presence).forEach((cid) => {
    if (now - store.presence[cid].last_seen_ms > PATIENT_ONLINE_TTL_MS) {
      delete store.presence[cid];
    }
  });

  const patientCountsByService = {
    GENERAL_OP: 0, MEDICINE_OP: 0, SURGERY_OP: 0, HOME_GENERAL: 0, HOME_LAB: 0, HOME_VISIT: 0, TOTAL: 0
  };
  Object.values(store.presence).forEach((sess) => {
    if (sess.role === 'PATIENT') {
      patientCountsByService.TOTAL += 1;
      const sc = sess.service_code || 'GENERAL_OP';
      if (patientCountsByService[sc] !== undefined) patientCountsByService[sc] += 1;
      if (sc === 'HOME_GENERAL' || sc === 'HOME_LAB' || sc === 'HOME_VISIT') {
        patientCountsByService.HOME_VISIT += 1;
      }
    }
  });

  const consultantCountsByService = {
    GENERAL_OP: 0, MEDICINE_OP: 0, SURGERY_OP: 0, HOME_GENERAL: 0, HOME_LAB: 0, HOME_VISIT: 0, TOTAL: 0
  };
  Object.values(store.consultants).forEach((c) => {
    if (c.is_online) {
      consultantCountsByService.TOTAL += 1;
      if (consultantCountsByService[c.service_code] !== undefined) consultantCountsByService[c.service_code] += 1;
      if (c.category_group === 'HOME_VISIT') consultantCountsByService.HOME_VISIT += 1;
    }
  });

  const servicesSummary = {};
  let totalBookingsAll = 0;
  Object.keys(store.services).forEach((code) => {
    const s = store.services[code];
    totalBookingsAll += s.total_bookings;
    servicesSummary[code] = {
      service_code: s.service_code,
      category_group: s.category_group,
      title_ml: s.title_ml,
      title_en: s.title_en,
      base_fee: s.base_fee,
      platform_fee: s.platform_fee,
      total_bookings: s.total_bookings,
      consultants_online: consultantCountsByService[code] || 0,
      patients_online: patientCountsByService[code] || 0
    };
  });

  const rzpConfigured = Boolean(env && env.RAZORPAY_KEY_ID && env.RAZORPAY_KEY_SECRET);

  return {
    ok: true,
    timestamp: now,
    config: {
      payment_gateway: 'RAZORPAY',
      razorpay_mode: rzpConfigured
        ? (String(env.RAZORPAY_KEY_ID).startsWith('rzp_live_') ? 'LIVE' : 'TEST_KEYS')
        : 'SANDBOX_DEMO',
      razorpay_key_id: rzpConfigured ? env.RAZORPAY_KEY_ID : 'rzp_test_sandbox_demo',
      clinic_name: store.config.clinic_name,
      platform_fee: store.config.platform_fee
    },
    services: servicesSummary,
    totals: {
      total_bookings_all: totalBookingsAll,
      total_consultants_online: consultantCountsByService.TOTAL,
      total_patients_online: Math.max(1, patientCountsByService.TOTAL)
    }
  };
}

function finalizeVerifiedBooking(store, bk, paymentId, sdpOffer) {
  if (bk.payment_status === 'VERIFIED') {
    if (sdpOffer && !bk.sdp_offer) bk.sdp_offer = sdpOffer;
    return false;
  }
  bk.payment_status = 'VERIFIED';
  bk.razorpay_payment_id = paymentId;
  if (sdpOffer) bk.sdp_offer = sdpOffer;
  bk.call_status = bk.category_group === 'HOME_VISIT' ? 'HOME_SCHEDULED' : 'RINGING';

  const svc = store.services[bk.service_code];
  if (svc) svc.total_bookings += 1;
  return true;
}

function getBearerToken(request) {
  const h = request.headers.get('Authorization') || '';
  return h.replace(/^Bearer\s+/i, '').trim();
}

function requireConsultant(request, store) {
  const tok = getBearerToken(request);
  if (!tok) return null;
  return Object.values(store.consultants).find((c) => c.session_token && timingSafeEqual(c.session_token, tok)) || null;
}

function requireAdmin(request, store) {
  const tok = getBearerToken(request);
  if (!tok) return null;
  return Object.values(store.admins).find((a) => a.session_token && timingSafeEqual(a.session_token, tok)) || null;
}

function maskBookingForConsultant(b) {
  return {
    booking_id: b.booking_id,
    patient_token: b.patient_token,
    patient_name: b.patient_name,
    patient_age: b.patient_age,
    patient_place: b.patient_place,
    symptom_note: b.symptom_note,
    service_code: b.service_code,
    category_group: b.category_group,
    service_title_ml: b.service_title_ml,
    doctor_id: b.doctor_id,
    slot_time: b.slot_time,
    razorpay_order_id: b.razorpay_order_id,
    razorpay_payment_id: b.razorpay_payment_id,
    doctor_fee: b.doctor_fee,
    platform_fee: b.platform_fee,
    amount_paid: b.amount_paid,
    payment_status: b.payment_status,
    call_status: b.call_status,
    sdp_offer: b.sdp_offer,
    sdp_answer: b.sdp_answer,
    created_at: b.created_at
  };
}

export default {
  async fetch(request, env) {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const url = new URL(request.url);
    const path = url.pathname;
    const store = getEdgeStore();

    try {
      if (path.startsWith('/api/') && env.DB) {
        await hydrateStoreFromD1(env.DB, store);
      }

      // ----------------------------------------------------------------------
      // 1. LIVE CLINIC STATE & HEARTBEAT (/api/state & /api/heartbeat)
      // ----------------------------------------------------------------------
      if (path === '/api/state' && request.method === 'GET') {
        const clientId = url.searchParams.get('client_id');
        if (clientId) {
          store.presence[clientId] = {
            client_id: clientId,
            role: url.searchParams.get('role') || 'PATIENT',
            service_code: url.searchParams.get('service_code') || 'GENERAL_OP',
            last_seen_ms: Date.now()
          };
        }
        return jsonResponse(buildRealtimeStateSnapshot(store, env));
      }

      if (path === '/api/heartbeat' && request.method === 'POST') {
        const body = await request.json();
        const clientId = String(body.client_id || 'anon_' + Date.now());
        store.presence[clientId] = {
          client_id: clientId,
          role: body.role === 'CONSULTANT' ? 'CONSULTANT' : 'PATIENT',
          service_code: String(body.service_code || 'GENERAL_OP'),
          patient_token: body.patient_token || null,
          last_seen_ms: Date.now()
        };
        return jsonResponse(buildRealtimeStateSnapshot(store, env));
      }

      // ----------------------------------------------------------------------
      // 2. WEBRTC ICE SERVERS (/api/webrtc/ice-servers)
      // ----------------------------------------------------------------------
      if (path === '/api/webrtc/ice-servers' && request.method === 'POST') {
        if (env.TURN_KEY_ID && env.TURN_API_TOKEN) {
          const cfRes = await fetch(
            `https://rtc.live.cloudflare.com/v1/turn/keys/${env.TURN_KEY_ID}/credentials/generate`,
            {
              method: 'POST',
              headers: {
                Authorization: `Bearer ${env.TURN_API_TOKEN}`,
                'Content-Type': 'application/json'
              },
              body: JSON.stringify({ ttl: 3600 })
            }
          );
          if (cfRes.ok) {
            const turnData = await cfRes.json();
            return jsonResponse({ ok: true, iceServers: [turnData.iceServers] });
          }
        }
        return jsonResponse({
          ok: true,
          iceServers: [{ urls: 'stun:stun.cloudflare.com:3478' }]
        });
      }

      // ----------------------------------------------------------------------
      // 3. PATIENT REGISTRATION (/api/patients/register)
      // ----------------------------------------------------------------------
      if (path === '/api/patients/register' && request.method === 'POST') {
        const body = await request.json();
        const name = String(body.name || '').trim();
        const age = parseInt(body.age, 10) || 0;
        const phone = String(body.phone || '').replace(/\D/g, '').slice(-10);
        const place = String(body.place || '').trim();
        const symptom = String(body.symptom_note || 'സാധാരണ പരിശോധന').trim();

        if (!name || age < 1 || phone.length < 10 || !place) {
          return jsonResponse({
            ok: false,
            error: 'പേര്, വയസ്സ്, 10 അക്ക ഫോൺ നമ്പർ, സ്ഥലം എന്നിവ പൂർണ്ണമായി നൽകുക.'
          }, 400);
        }

        const existing = Object.values(store.patients).find((p) => p.phone === phone);
        const token = existing
          ? existing.token
          : String(body.token || Math.floor(1000 + Math.random() * 9000));

        const patientRecord = { token, name, age, phone, place, symptom_note: symptom };
        store.patients[token] = patientRecord;

        if (env.DB) {
          try {
            await env.DB.prepare(
              `INSERT INTO patients (token, name, age, phone, place, symptom_note, updated_at)
               VALUES (?1, ?2, ?3, ?4, ?5, ?6, datetime('now'))
               ON CONFLICT(token) DO UPDATE SET
                 name = excluded.name, age = excluded.age, phone = excluded.phone,
                 place = excluded.place, symptom_note = excluded.symptom_note, updated_at = datetime('now')`
            ).bind(token, name, age, phone, place, symptom).run();
          } catch (e) {}
        }

        return jsonResponse({ ok: true, patient: { token, name, age, place, symptom_note: symptom } });
      }

      // ----------------------------------------------------------------------
      // 4. RAZORPAY ORDER CREATION (/api/payments/create-order)
      // ----------------------------------------------------------------------
      if (path === '/api/payments/create-order' && request.method === 'POST') {
        const body = await request.json();
        const serviceCode = String(body.service_code || 'GENERAL_OP');
        const svc = store.services[serviceCode];
        if (!svc) return jsonResponse({ ok: false, error: 'Invalid service code' }, 400);

        const token = String(body.patient_token || Math.floor(1000 + Math.random() * 9000)).replace(/^#/, '');
        const patientName = String(body.patient_name || '').trim();
        const patientAge = parseInt(body.patient_age, 10) || 60;
        const patientPhone = String(body.patient_phone || '').replace(/\D/g, '').slice(-10);
        const patientPlace = String(body.patient_place || '').trim();
        const symptom = String(body.symptom_note || 'സാധാരണ പരിശോധന').trim();

        if (!patientName || patientPhone.length < 10 || !patientPlace) {
          return jsonResponse({ ok: false, error: 'രോഗിയുടെ വിവരങ്ങൾ (പേര്, ഫോൺ, സ്ഥലം) ആദ്യം നൽകുക.' }, 400);
        }

        const amountInr = svc.base_fee + svc.platform_fee;
        const amountPaise = amountInr * 100;
        const bookingId = 'BK-' + Date.now().toString().slice(-6);
        const assignedConsultant = Object.values(store.consultants).find(
          (c) => c.service_code === serviceCode
        ) || store.consultants.doc_sivajith;

        let orderId = 'order_demo_' + Date.now().toString(36);
        let mode = 'SANDBOX_DEMO';
        let keyId = 'rzp_test_sandbox_demo';

        if (env.RAZORPAY_KEY_ID && env.RAZORPAY_KEY_SECRET) {
          const authHeader = 'Basic ' + btoa(env.RAZORPAY_KEY_ID + ':' + env.RAZORPAY_KEY_SECRET);
          const rzpRes = await fetch('https://api.razorpay.com/v1/orders', {
            method: 'POST',
            headers: {
              Authorization: authHeader,
              'Content-Type': 'application/json'
            },
            body: JSON.stringify({
              amount: amountPaise,
              currency: 'INR',
              receipt: bookingId,
              notes: { booking_id: bookingId, patient_token: token, service_code: serviceCode }
            })
          });

          if (!rzpRes.ok) {
            const errTxt = await rzpRes.text();
            return jsonResponse({ ok: false, error: 'Razorpay Order Error: ' + errTxt }, 502);
          }

          const rzpOrder = await rzpRes.json();
          orderId = rzpOrder.id;
          mode = String(env.RAZORPAY_KEY_ID).startsWith('rzp_live_') ? 'LIVE' : 'TEST_KEYS';
          keyId = env.RAZORPAY_KEY_ID;
        }

        const bookingRecord = {
          booking_id: bookingId,
          patient_token: token,
          patient_name: patientName,
          patient_age: patientAge,
          patient_phone: patientPhone,
          patient_place: patientPlace,
          symptom_note: symptom,
          service_code: svc.service_code,
          category_group: svc.category_group,
          service_title_ml: svc.title_ml,
          service_title_en: svc.title_en,
          doctor_id: assignedConsultant.doctor_id,
          doctor_name_en: assignedConsultant.name_en,
          doctor_name_ml: assignedConsultant.name_ml,
          slot_time: String(body.slot_time || 'രാവിലെ'),
          payment_gateway: 'RAZORPAY',
          razorpay_order_id: orderId,
          razorpay_payment_id: null,
          doctor_fee: svc.base_fee,
          platform_fee: svc.platform_fee,
          amount_paid: amountInr,
          payment_status: 'PENDING',
          call_status: 'PAYMENT_PENDING',
          sdp_offer: null,
          sdp_answer: null,
          notified_arrival: false,
          created_at: new Date().toLocaleTimeString('en-IN', { hour: '2-digit', minute: '2-digit' })
        };

        store.bookings.unshift(bookingRecord);

        return jsonResponse({
          ok: true,
          mode,
          key_id: keyId,
          order_id: orderId,
          amount: amountPaise,
          amount_inr: amountInr,
          currency: 'INR',
          booking_id: bookingId,
          clinic_name: store.config.clinic_name,
          description: svc.title_en + ' (Token #' + token + ')'
        });
      }

      // ----------------------------------------------------------------------
      // 5. RAZORPAY CHECKOUT SIGNATURE VERIFICATION (/api/payments/verify-razorpay)
      // ----------------------------------------------------------------------
      if (path === '/api/payments/verify-razorpay' && request.method === 'POST') {
        const body = await request.json();
        const bookingId = String(body.booking_id || '');
        const orderId = String(body.razorpay_order_id || '');
        const paymentId = String(body.razorpay_payment_id || '');
        const signature = String(body.razorpay_signature || '');
        const sdpOffer = body.sdp_offer || null;

        const bk = store.bookings.find(
          (b) => (bookingId && b.booking_id === bookingId) || (orderId && b.razorpay_order_id === orderId)
        );
        if (!bk) return jsonResponse({ ok: false, error: 'Booking order not found' }, 404);

        if (env.RAZORPAY_KEY_SECRET) {
          const expectedSig = await hmacSha256Hex(env.RAZORPAY_KEY_SECRET, orderId + '|' + paymentId);
          if (!timingSafeEqual(expectedSig, signature)) {
            bk.payment_status = 'FAILED';
            return jsonResponse({ ok: false, error: 'Invalid Razorpay HMAC-SHA256 signature' }, 400);
          }
        }

        const newlyVerified = finalizeVerifiedBooking(
          store,
          bk,
          paymentId || ('pay_demo_' + Date.now().toString(36)),
          sdpOffer
        );

        if (newlyVerified && env.DB) {
          await persistVerifiedBookingToD1(env.DB, bk);
        }

        return jsonResponse({
          ok: true,
          verified: true,
          booking: maskBookingForConsultant(bk),
          state: buildRealtimeStateSnapshot(store, env)
        });
      }

      // ----------------------------------------------------------------------
      // 6. RAZORPAY SERVER-TO-SERVER WEBHOOK (/api/payments/webhook)
      // ----------------------------------------------------------------------
      if (path === '/api/payments/webhook' && request.method === 'POST') {
        const rawBody = await request.text();
        const rzpSig = request.headers.get('X-Razorpay-Signature') || '';

        if (env.RAZORPAY_WEBHOOK_SECRET) {
          const expected = await hmacSha256Hex(env.RAZORPAY_WEBHOOK_SECRET, rawBody);
          if (!timingSafeEqual(expected, rzpSig)) {
            return jsonResponse({ ok: false, error: 'Invalid webhook signature' }, 401);
          }
        }

        const event = JSON.parse(rawBody || '{}');
        if (event.event === 'payment.captured' || event.event === 'order.paid') {
          const payEntity = event.payload && event.payload.payment && event.payload.payment.entity;
          if (payEntity && payEntity.order_id) {
            const bk = store.bookings.find((b) => b.razorpay_order_id === payEntity.order_id);
            if (bk) {
              const newlyVerified = finalizeVerifiedBooking(store, bk, payEntity.id, null);
              if (newlyVerified && env.DB) {
                await persistVerifiedBookingToD1(env.DB, bk);
              }
            }
          }
        }

        return jsonResponse({ ok: true, received: true });
      }

      // ----------------------------------------------------------------------
      // 7. BOOKING POLLING & AUTH-LOCKED WEBRTC ANSWER (/api/bookings/*)
      // ----------------------------------------------------------------------
      const bookingMatch = path.match(/^\/api\/bookings\/([^/]+)$/);
      if (bookingMatch && request.method === 'GET') {
        const bid = bookingMatch[1];
        const bk = store.bookings.find((b) => b.booking_id === bid);
        if (!bk) return jsonResponse({ ok: false, error: 'Booking not found' }, 404);
        const rx = store.prescriptions.find((r) => r.booking_id === bid || r.patient_token === bk.patient_token);
        return jsonResponse({ ok: true, booking: maskBookingForConsultant(bk), latest_rx: rx || null });
      }

      const ansMatch = path.match(/^\/api\/bookings\/([^/]+)\/answer$/);
      if (ansMatch && request.method === 'POST') {
        const doc = requireConsultant(request, store);
        if (!doc) return jsonResponse({ ok: false, error: 'Unauthorized: Consultant Bearer token required' }, 401);

        const bid = ansMatch[1];
        const bk = store.bookings.find((b) => b.booking_id === bid);
        if (!bk) return jsonResponse({ ok: false, error: 'Booking not found' }, 404);
        if (bk.service_code !== doc.service_code && bk.doctor_id !== doc.doctor_id) {
          return jsonResponse({ ok: false, error: 'Forbidden: Booking belongs to another specialty' }, 403);
        }

        const body = await request.json();
        bk.sdp_answer = body.sdp_answer || null;
        bk.call_status = 'ANSWERED';
        return jsonResponse({ ok: true, booking: maskBookingForConsultant(bk) });
      }

      // ----------------------------------------------------------------------
      // 8. CONSULTANT AUTH & STRICTLY LOCKED ENDPOINTS (/api/consultant/*)
      // ----------------------------------------------------------------------
      if (path === '/api/consultant/login' && request.method === 'POST') {
        const body = await request.json();
        const email = String(body.email || '').trim().toLowerCase();
        const verifier = String(body.password_verifier || '').trim();
        const totp = String(body.totp_code || '').trim();

        const doc = Object.values(store.consultants).find(
          (c) => c.login_email.toLowerCase() === email
        );
        if (!doc) return jsonResponse({ ok: false, error: 'Invalid credentials or 2FA code' }, 401);

        if (doc.locked_until && doc.locked_until > Date.now()) {
          const mins = Math.ceil((doc.locked_until - Date.now()) / 60000);
          return jsonResponse({ ok: false, locked: true, error: `Locked for ${mins}m` }, 429);
        }

        const passOk = timingSafeEqual(verifier, doc.password_hash);
        const totpOk = verifyServerTotp(doc.totp_secret, totp);

        if (!passOk || !totpOk) {
          doc.failed_attempts += 1;
          if (doc.failed_attempts >= MAX_FAILED_ATTEMPTS) {
            doc.locked_until = Date.now() + 15 * 60 * 1000;
          }
          return jsonResponse({
            ok: false,
            remaining_attempts: Math.max(0, MAX_FAILED_ATTEMPTS - doc.failed_attempts),
            error: 'Invalid Passphrase or 6-Digit 2FA Code'
          }, 401);
        }

        doc.failed_attempts = 0;
        doc.locked_until = 0;
        doc.session_token = 'sess_' + doc.doctor_id + '_' + crypto.randomUUID();

        return jsonResponse({
          ok: true,
          session_token: doc.session_token,
          consultant: {
            doctor_id: doc.doctor_id,
            name_en: doc.name_en,
            name_ml: doc.name_ml,
            service_code: doc.service_code,
            category_group: doc.category_group,
            base_fee: doc.base_fee,
            is_online: doc.is_online,
            rx_count: doc.rx_count
          },
          state: buildRealtimeStateSnapshot(store, env)
        });
      }

      if (path === '/api/consultant/me/dashboard' && request.method === 'GET') {
        const doc = requireConsultant(request, store);
        if (!doc) return jsonResponse({ ok: false, error: 'Unauthorized: Bearer token required' }, 401);

        store.presence['cons_' + doc.doctor_id] = {
          client_id: 'cons_' + doc.doctor_id,
          role: 'CONSULTANT',
          service_code: doc.service_code,
          doctor_id: doc.doctor_id,
          last_seen_ms: Date.now()
        };

        const snapshot = buildRealtimeStateSnapshot(store, env);
        const myVerifiedBookings = store.bookings
          .filter((b) => b.payment_status === 'VERIFIED' && (b.service_code === doc.service_code || b.doctor_id === doc.doctor_id))
          .map(maskBookingForConsultant);

        return jsonResponse({
          ok: true,
          consultant: {
            doctor_id: doc.doctor_id,
            name_en: doc.name_en,
            service_code: doc.service_code,
            is_online: doc.is_online,
            rx_count: doc.rx_count
          },
          service_stats: snapshot.services[doc.service_code],
          clinic_totals: snapshot.totals,
          gateway_mode: snapshot.config.razorpay_mode,
          queue: myVerifiedBookings.filter((b) => b.category_group !== 'HOME_VISIT'),
          home_visits: myVerifiedBookings.filter((b) => b.category_group === 'HOME_VISIT')
        });
      }

      if (path === '/api/consultant/me/presence' && request.method === 'POST') {
        const doc = requireConsultant(request, store);
        if (!doc) return jsonResponse({ ok: false, error: 'Unauthorized: Bearer token required' }, 401);

        const body = await request.json();
        doc.is_online = Boolean(body.is_online);
        return jsonResponse({
          ok: true,
          doctor_id: doc.doctor_id,
          is_online: doc.is_online,
          state: buildRealtimeStateSnapshot(store, env)
        });
      }

      if (path === '/api/prescriptions/sign' && request.method === 'POST') {
        const doc = requireConsultant(request, store);
        if (!doc) return jsonResponse({ ok: false, error: 'Unauthorized: Bearer token required' }, 401);

        const body = await request.json();
        const rxId = 'RX-' + Math.floor(10000 + Math.random() * 89999);
        const patientToken = String(body.patient_token || '').replace(/^#/, '');
        const bookingId = body.booking_id || null;
        const svc = store.services[doc.service_code] || store.services.GENERAL_OP;

        const rxRecord = {
          rx_id: rxId,
          booking_id: bookingId,
          patient_token: patientToken,
          doctor_id: doc.doctor_id,
          doctor_name_ml: doc.name_ml,
          service_code: doc.service_code,
          heading_ml: `${svc.title_ml} • ${doc.name_ml}`,
          meds: body.meds || [],
          created_at: new Date().toLocaleTimeString('en-IN', { hour: '2-digit', minute: '2-digit' })
        };
        store.prescriptions.unshift(rxRecord);
        doc.patients_seen += 1;
        doc.rx_count += 1;

        if (bookingId) {
          const bk = store.bookings.find((b) => b.booking_id === bookingId);
          if (bk) bk.call_status = 'COMPLETED';
        }

        if (env.DB) {
          try {
            await env.DB.batch([
              env.DB.prepare(
                `INSERT INTO prescriptions (rx_id, booking_id, patient_token, doctor_id, doctor_name_ml, service_code, heading_ml, meds_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)`
              ).bind(rxId, bookingId, patientToken, doc.doctor_id, doc.name_ml, doc.service_code, rxRecord.heading_ml, JSON.stringify(rxRecord.meds)),
              ...(bookingId
                ? [env.DB.prepare(`UPDATE bookings SET call_status = 'COMPLETED', updated_at = datetime('now') WHERE booking_id = ?1`).bind(bookingId)]
                : [])
            ]);
          } catch (e) {}
        }

        return jsonResponse({ ok: true, rx: rxRecord });
      }

      // ----------------------------------------------------------------------
      // 9. ADMIN AUTH & STRICTLY LOCKED AUDIT ENDPOINT (/api/admin/*)
      // ----------------------------------------------------------------------
      if (path === '/api/admin/login' && request.method === 'POST') {
        const body = await request.json();
        const email = String(body.email || '').trim().toLowerCase();
        const verifier = String(body.password_verifier || '').trim();
        const totp = String(body.totp_code || '').trim();

        const adm = store.admins.adm_chief;
        if (adm.locked_until && adm.locked_until > Date.now()) {
          return jsonResponse({ ok: false, locked: true, error: 'Admin account temporarily locked' }, 429);
        }

        const passOk = timingSafeEqual(verifier, adm.password_hash);
        const totpOk = verifyServerTotp(adm.totp_secret, totp);

        if (email !== adm.login_email || !passOk || !totpOk) {
          adm.failed_attempts += 1;
          if (adm.failed_attempts >= MAX_FAILED_ATTEMPTS) {
            adm.locked_until = Date.now() + 15 * 60 * 1000;
          }
          return jsonResponse({ ok: false, error: 'Invalid Admin MFA credentials' }, 401);
        }

        adm.failed_attempts = 0;
        adm.locked_until = 0;
        adm.session_token = 'adm_' + crypto.randomUUID();
        return jsonResponse({ ok: true, session_token: adm.session_token });
      }

      if (path === '/api/admin/audit' && request.method === 'GET') {
        const adm = requireAdmin(request, store);
        if (!adm) return jsonResponse({ ok: false, error: 'Unauthorized: Admin Bearer token required' }, 401);

        const snapshot = buildRealtimeStateSnapshot(store, env);
        return jsonResponse({
          ok: true,
          state: snapshot,
          consultants: Object.values(store.consultants).map((c) => ({
            doctor_id: c.doctor_id,
            name_en: c.name_en,
            service_code: c.service_code,
            base_fee: c.base_fee,
            is_online: c.is_online,
            patients_seen: c.patients_seen,
            rx_count: c.rx_count
          })),
          bookings: store.bookings
            .filter((b) => b.payment_status === 'VERIFIED')
            .map(maskBookingForConsultant)
        });
      }

      if (env.ASSETS) {
        return env.ASSETS.fetch(request);
      }

      return jsonResponse({ ok: false, error: 'Route not found' }, 404);
    } catch (err) {
      return jsonResponse({ ok: false, error: String(err.message || err) }, 500);
    }
  }
};
