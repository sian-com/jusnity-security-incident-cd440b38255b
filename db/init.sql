-- 教材用データベース（多層修正済み：solution ブランチ）。すべて架空のデータ。
-- 層2：アプリの接続ロールを最小権限にし、退職者の人事情報を別 DB（lab_hr）へ分ける。
-- 層4：監査ログはアプリから追記だけできる（読む・消す・書き換えるはできない）。

CREATE ROLE portal_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD 'portal_app_demo_pass';
CREATE ROLE lab_backup LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD 'lab_backup_demo_pass';
CREATE ROLE hr_admin LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD 'hr_admin_demo_pass';

REVOKE ALL ON DATABASE lab_portal FROM PUBLIC;
GRANT CONNECT ON DATABASE lab_portal TO portal_app, lab_backup;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO portal_app, lab_backup;

-- リモート接続のアカウント（外部接続の入口のログイン先）
CREATE TABLE remote_accounts (
    account_id    INTEGER PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    display_name  TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    mfa_secret    TEXT NOT NULL,          -- TOTP の共有鍵（Base32）
    status        TEXT NOT NULL CHECK (status IN ('active', 'retired')),
    role          TEXT NOT NULL
);

-- パスワード：lab_staff01=Demo-Staff01-Pass! / lab_staff02=Demo-Staff02-Pass! / lab_vendor_old=vendor-demo-2019
INSERT INTO remote_accounts VALUES
 (1, 'lab_staff01', '山田 太郎', 'pbkdf2_sha256$120000$s01-lab-salt$73695f7eddfed37e83147e089e21550776a9e5b311933527eb54ce8870c85934', 'JBSWY3DPEHPK3PXP', 'active', 'staff'),
 (2, 'lab_staff02', '佐藤 花子', 'pbkdf2_sha256$120000$s02-lab-salt$da87c3e57240c3d026eadd5f8d52a21ce9f7283984099764d3042c24a5027714', 'KRSXG5CTMVRXEZLU', 'active', 'staff'),
 -- 契約が終わった保守委託先のアカウント（retired はアプリ側で拒否する）
 (3, 'lab_vendor_old', '保守委託先（契約終了）', 'pbkdf2_sha256$120000$v19-lab-salt$22b8338f14217ba4d46e74b115a6116919e4e92bc09f455f98e84873d5b057ef', 'GEZDGNBVGY3TQOJQ', 'retired', 'vendor');

-- 管理業務のファイル（表計算・文書ファイルの代わり）
CREATE TABLE business_files (
    file_id    INTEGER PRIMARY KEY,
    file_name  TEXT NOT NULL,
    category   TEXT NOT NULL,
    updated_on DATE NOT NULL,
    body       TEXT NOT NULL
);

INSERT INTO business_files VALUES
 (101, 'demo_monthly_sales_2026-01.xlsx', '集計', '2026-01-31', '架空の月次集計（サンプル店A・サンプル店B）'),
 (102, 'demo_shift_plan_2026-02.xlsx', '勤務', '2026-02-05', '架空の勤務表（スタッフ番号のみ）'),
 (103, 'demo_purchase_orders.docx', '購買', '2026-02-06', '架空の発注書の控え'),
 (104, 'demo_facility_checklist.docx', '設備', '2026-02-09', '架空の設備点検表'),
 (105, 'demo_meeting_notes_2026-02.docx', '会議', '2026-02-12', '架空の会議メモ');

-- 監査ログ
CREATE TABLE access_audit_logs (
    log_id         BIGSERIAL PRIMARY KEY,
    occurred_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_username TEXT,
    event_kind     TEXT NOT NULL,
    decision       TEXT NOT NULL,
    source_ip      TEXT
);

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;

-- ポータル：認証に要る列だけ読む／業務ファイルの一覧に要る列だけ読む／監査ログは追記だけ
GRANT SELECT (account_id, username, display_name, password_hash, mfa_secret, status, role) ON remote_accounts TO portal_app;
GRANT SELECT (file_id, file_name, category, updated_on) ON business_files TO portal_app;
GRANT INSERT (actor_username, event_kind, decision, source_ip) ON access_audit_logs TO portal_app;
GRANT USAGE ON SEQUENCE access_audit_logs_log_id_seq TO portal_app;

-- バックアップ取得：業務ファイル表の読み取りだけ
GRANT SELECT ON business_files TO lab_backup;

-- 退職者の人事情報は別 DB に分け、人事の管理ロールだけが接続できる（ポータルからは接続できない）
CREATE DATABASE lab_hr OWNER hr_admin;
REVOKE ALL ON DATABASE lab_hr FROM PUBLIC;

\connect lab_hr

REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA public TO hr_admin;
SET ROLE hr_admin;

CREATE TABLE hr_former_employees (
    emp_code      TEXT PRIMARY KEY,
    full_name     TEXT NOT NULL,
    department    TEXT NOT NULL,
    birth_date    DATE NOT NULL,
    hire_date     DATE NOT NULL,
    leave_date    DATE NOT NULL,
    address       TEXT NOT NULL,
    phone         TEXT NOT NULL,
    email         TEXT NOT NULL,
    pension_no    TEXT NOT NULL,
    bank_account  TEXT NOT NULL
);

INSERT INTO hr_former_employees VALUES
 ('EMP-0001', '鈴木 一郎', '総務部', '1975-04-01', '2001-04-01', '2015-03-31', '東京都サンプル区1-1-1', '090-0000-0011', 'ichiro.suzuki@example.invalid', '0000-000011', 'サンプル銀行 本店 普通 0000011'),
 ('EMP-0002', '高橋 次郎', '経理部', '1982-07-15', '2010-10-01', '2019-06-30', '東京都サンプル区2-2-2', '090-0000-0012', 'jiro.takahashi@example.invalid', '0000-000012', 'サンプル銀行 本店 普通 0000012'),
 ('EMP-0003', '田中 三郎', '施設管理部', '1990-12-03', '2019-04-01', '2022-09-30', '東京都サンプル区3-3-3', '090-0000-0013', 'saburo.tanaka@example.invalid', '0000-000013', 'サンプル銀行 本店 普通 0000013'),
 ('EMP-0004', '伊藤 美咲', '営業部', '1995-02-20', '2021-04-01', '2025-12-31', '東京都サンプル区4-4-4', '090-0000-0014', 'misaki.ito@example.invalid', '0000-000014', 'サンプル銀行 本店 普通 0000014');

RESET ROLE;
