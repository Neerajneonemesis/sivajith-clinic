-- ============================================================================
-- Dr. Sivajith's Clinic (ഡോ. ശിവജിത്ത് ക്ലിനിക്ക്)
-- Cloudflare D1 Serverless SQLite Schema (schema.sql)
-- Razorpay Payment Gateway (Orders + HMAC-SHA256 Webhook Verification),
-- 4-Service Booking Engine, Live Presence, & WebRTC Signaling Relay
-- ============================================================================

DROP TABLE IF EXISTS prescriptions;
DROP TABLE IF EXISTS bookings;
DROP TABLE IF EXISTS presence_sessions;
DROP TABLE IF EXISTS admins;
DROP TABLE IF EXISTS consultants;
DROP TABLE IF EXISTS patients;
DROP TABLE IF EXISTS services;
DROP TABLE IF EXISTS clinic_config;

CREATE TABLE clinic_config (
  config_key TEXT PRIMARY KEY,
  config_value TEXT NOT NULL,
  updated_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE services (
  service_code TEXT PRIMARY KEY,
  category_group TEXT NOT NULL,
  title_ml TEXT NOT NULL,
  title_en TEXT NOT NULL,
  base_fee INTEGER NOT NULL,
  platform_fee INTEGER NOT NULL DEFAULT 20,
  total_bookings INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE patients (
  token TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  age INTEGER NOT NULL,
  phone TEXT NOT NULL,
  place TEXT NOT NULL,
  symptom_note TEXT DEFAULT 'സാധാരണ പരിശോധന',
  created_at TEXT DEFAULT (datetime('now')),
  updated_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE consultants (
  doctor_id TEXT PRIMARY KEY,
  login_email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  totp_secret TEXT NOT NULL,
  failed_attempts INTEGER NOT NULL DEFAULT 0,
  locked_until TEXT DEFAULT NULL,
  session_token TEXT DEFAULT NULL,
  name_en TEXT NOT NULL,
  name_ml TEXT NOT NULL,
  service_code TEXT NOT NULL,
  category_group TEXT NOT NULL,
  base_fee INTEGER NOT NULL,
  platform_fee INTEGER NOT NULL DEFAULT 20,
  is_online INTEGER NOT NULL DEFAULT 1,
  last_heartbeat INTEGER NOT NULL DEFAULT 0,
  patients_seen_day INTEGER NOT NULL DEFAULT 0,
  rx_count_day INTEGER NOT NULL DEFAULT 0,
  online_visits_day INTEGER NOT NULL DEFAULT 0,
  home_visits_day INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE admins (
  admin_id TEXT PRIMARY KEY,
  login_email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  totp_secret TEXT NOT NULL,
  failed_attempts INTEGER NOT NULL DEFAULT 0,
  locked_until TEXT DEFAULT NULL,
  session_token TEXT DEFAULT NULL,
  role_title TEXT NOT NULL DEFAULT 'Chief Clinic Auditor'
);

CREATE TABLE presence_sessions (
  client_id TEXT PRIMARY KEY,
  role TEXT NOT NULL CHECK (role IN ('PATIENT', 'CONSULTANT')),
  service_code TEXT DEFAULT 'ALL',
  patient_token TEXT DEFAULT NULL,
  doctor_id TEXT DEFAULT NULL,
  last_seen_ms INTEGER NOT NULL
);

CREATE TABLE bookings (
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
  payment_status TEXT NOT NULL DEFAULT 'PENDING' CHECK (payment_status IN ('PENDING', 'VERIFIED', 'FAILED')),
  call_status TEXT NOT NULL DEFAULT 'PAYMENT_PENDING' CHECK (call_status IN ('PAYMENT_PENDING', 'RINGING', 'ANSWERED', 'COMPLETED', 'HOME_SCHEDULED')),
  sdp_offer TEXT DEFAULT NULL,
  sdp_answer TEXT DEFAULT NULL,
  created_at TEXT DEFAULT (datetime('now')),
  updated_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE prescriptions (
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
);

INSERT INTO clinic_config (config_key, config_value) VALUES
  ('payment_gateway', 'RAZORPAY'),
  ('clinic_name', 'Dr. Sivajith Clinic'),
  ('platform_fee', '20');

INSERT INTO services (service_code, category_group, title_ml, title_en, base_fee, platform_fee, total_bookings) VALUES
  ('GENERAL_OP',   'GENERAL_OP',  'ജനറൽ ഓൺലൈൻ OP',           'General Online OP',          250, 20, 0),
  ('MEDICINE_OP',  'MEDICINE_OP', 'മെഡിസിൻ ഓൺലൈൻ OP',         'Medical Online OP',          350, 20, 0),
  ('SURGERY_OP',   'SURGERY_OP',  'സർജറി ഓൺലൈൻ OP',          'Surgical Online OP',         350, 20, 0),
  ('HOME_GENERAL', 'HOME_VISIT',  'ജനറൽ ഡോക്ടർ ഹോം വിസിറ്റ്',  'General Doctor Home Visit',  500, 20, 0),
  ('HOME_LAB',     'HOME_VISIT',  'ലാബ് ടെക്നീഷ്യൻ ഹോം വിസിറ്റ്', 'Lab Technician Home Visit', 300, 20, 0);

INSERT INTO consultants (
  doctor_id, login_email, password_hash, totp_secret,
  name_en, name_ml, service_code, category_group, base_fee, platform_fee, is_online
) VALUES
  ('doc_sivajith', 'sivajith@clinic.in', 'pbkdf2_sha256$Sivajith#Clinic2026!', '482910', 'Dr. Sivajith', 'ഡോ. ശിവജിത്ത്', 'GENERAL_OP',   'GENERAL_OP',  250, 20, 1),
  ('doc_krishnan', 'krishnan@clinic.in', 'pbkdf2_sha256$Krishnan#GenMed2026!', '194827', 'Dr. Krishnan', 'ഡോ. കൃഷ്ണൻ',   'HOME_GENERAL', 'HOME_VISIT',  500, 20, 1),
  ('doc_meera',    'meera@clinic.in',    'pbkdf2_sha256$Meera#InternalMed26!', '639182', 'Dr. Meera',    'ഡോ. മീര',      'MEDICINE_OP',  'MEDICINE_OP', 350, 20, 1),
  ('doc_arun',     'arun@clinic.in',     'pbkdf2_sha256$Arun#SurgeryDept2026!','827364', 'Dr. Arun',     'ഡോ. അരുൺ',     'SURGERY_OP',   'SURGERY_OP',  350, 20, 1),
  ('tech_aneesh',  'lab@clinic.in',      'pbkdf2_sha256$Aneesh#LabTech2026!',  '516273', 'Aneesh (Lab)', 'അനീഷ് (ലാബ്)',  'HOME_LAB',     'HOME_VISIT',  300, 20, 1);

INSERT INTO admins (admin_id, login_email, password_hash, totp_secret, role_title) VALUES
  ('adm_chief', 'auditor@clinic.in', 'pbkdf2_sha256$Audit#MasterKey2026!', '918273', 'Clinic Financial Auditor');
