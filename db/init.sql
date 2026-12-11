-- 教材用データベース（脆弱構成：main ブランチ）。すべて架空のデータ。

-- 設定漏れ：アプリの接続ロールがスーパーユーザーのまま
CREATE ROLE portal_app LOGIN SUPERUSER PASSWORD 'portal_app_demo_pass';
-- バックアップ取得用ロール（業務ファイル表の読み取りだけ）
CREATE ROLE lab_backup LOGIN PASSWORD 'lab_backup_demo_pass';

-- リモート接続のアカウント（外部接続の入口のログイン先）
CREATE TABLE remote_accounts (
    account_id    INTEGER PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    display_name  TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    mfa_secret    TEXT NOT NULL,          -- TOTP の共有鍵（Base32）。main では使われていない
    status        TEXT NOT NULL CHECK (status IN ('active', 'retired')),
    role          TEXT NOT NULL
);

-- パスワード：lab_staff01=Demo-Staff01-Pass! / lab_staff02=Demo-Staff02-Pass! / lab_vendor_old=vendor-demo-2019
INSERT INTO remote_accounts VALUES
 (1, 'lab_staff01', '山田 太郎', 'pbkdf2_sha256$120000$s01-lab-salt$73695f7eddfed37e83147e089e21550776a9e5b311933527eb54ce8870c85934', 'JBSWY3DPEHPK3PXP', 'active', 'staff'),
 (2, 'lab_staff02', '佐藤 花子', 'pbkdf2_sha256$120000$s02-lab-salt$da87c3e57240c3d026eadd5f8d52a21ce9f7283984099764d3042c24a5027714', 'KRSXG5CTMVRXEZLU', 'active', 'staff'),
 -- 契約が終わった保守委託先のアカウント。無効にされないまま残っている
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

-- 退職者の人事情報（管理業務サーバー上に、リモート接続から読める形で置かれている）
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

-- 監査ログ（表はあるが、main のアプリは何も書き込まない）
CREATE TABLE access_audit_logs (
    log_id         BIGSERIAL PRIMARY KEY,
    occurred_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_username TEXT,
    event_kind     TEXT NOT NULL,
    decision       TEXT NOT NULL,
    source_ip      TEXT
);

GRANT SELECT ON business_files TO lab_backup;
