-- Run after all original migrations through 008_marketplace in the supplied project.
ALTER TABLE users DROP CONSTRAINT IF EXISTS users_role_check;
UPDATE users SET role=CASE WHEN upper(role)='ADMIN' THEN 'admin' ELSE 'user' END;
ALTER TABLE users ALTER role SET DEFAULT 'user',
 ADD CHECK(role IN ('user','admin')),
 ADD phone_verified boolean NOT NULL DEFAULT false,
 ADD is_blocked boolean GENERATED ALWAYS AS (status='BLOCKED') STORED,
 ADD session_version integer NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS otp_challenges(
 user_id bigint REFERENCES users ON DELETE CASCADE,
 purpose text CHECK(purpose IN ('admin','verify')), phone text NOT NULL,
 digest text NOT NULL, sent_at timestamptz NOT NULL DEFAULT now(),
 attempts int NOT NULL DEFAULT 0, PRIMARY KEY(user_id,purpose)
);

ALTER TABLE properties DROP CONSTRAINT IF EXISTS properties_deal_type_check,
 DROP CONSTRAINT IF EXISTS properties_status_check,
 ADD district varchar(100) NOT NULL DEFAULT '', ADD street varchar(150), ADD house_number varchar(40),
 ADD show_exact_address boolean NOT NULL DEFAULT false,
 ADD floor integer, ADD floors_total integer CHECK(floors_total>0),
 ADD land_area numeric(10,2) CHECK(land_area>=0), ADD deposit numeric(14,2) CHECK(deposit>=0),
 ADD utilities_included boolean, ADD furnished boolean, ADD pets_allowed boolean,
 ADD max_guests int CHECK(max_guests>0), ADD min_stay int CHECK(min_stay>0),
 ADD check_in_time time, ADD check_out_time time, ADD complex_name text,
 ADD build_year integer, ADD condition text, ADD balcony boolean, ADD wall_material text, ADD heating text,
 ADD pending_changes jsonb, ADD review_status text CHECK(review_status IN ('pending','changes_requested','draft')),
 ADD COLUMN IF NOT EXISTS moderation_note text, ADD revision int NOT NULL DEFAULT 1,
 ALTER area DROP NOT NULL, ALTER price DROP NOT NULL, ALTER rooms DROP NOT NULL,
 ALTER address SET DEFAULT '', ALTER description SET DEFAULT '', ALTER title SET DEFAULT '',
 ALTER deal_type SET DEFAULT 'sale', ALTER property_type SET DEFAULT 'apartment', ALTER status SET DEFAULT 'draft';

UPDATE properties SET
 district=CASE WHEN split_part(address,',',1) ~ '^[А-Яа-яЁё -]+ район$' THEN split_part(address,',',1) ELSE '' END,
 deal_type=CASE deal_type WHEN 'rent' THEN 'rent_long' WHEN 'daily' THEN 'rent_short' ELSE 'sale' END,
 property_type=CASE property_type WHEN 'Дом' THEN 'house' WHEN 'Таунхаус' THEN 'house' WHEN 'Комната' THEN 'room' ELSE 'apartment' END,
 status=CASE status WHEN 'PUBLISHED' THEN 'published' WHEN 'SOLD' THEN CASE WHEN deal_type='buy' THEN 'sold' ELSE 'rented' END WHEN 'DRAFT' THEN 'draft' ELSE 'unpublished' END;
ALTER TABLE properties ADD CHECK(deal_type IN ('sale','rent_long','rent_short')),
 ADD CHECK(property_type IN ('apartment','house','room')),
 ADD CHECK(status IN ('draft','pending','published','changes_requested','unpublished','sold','rented','blocked')),
 ADD price_per_sqm numeric GENERATED ALWAYS AS (CASE WHEN deal_type='sale' THEN round(price/nullif(area,0)) END) STORED;
CREATE INDEX IF NOT EXISTS properties_queue ON properties(status,review_status);
CREATE INDEX IF NOT EXISTS properties_catalog ON properties(city,district,property_type,price) WHERE status='published';
CREATE TABLE IF NOT EXISTS notifications(id bigserial PRIMARY KEY,user_id bigint NOT NULL REFERENCES users ON DELETE CASCADE,
 property_id bigint REFERENCES properties ON DELETE SET NULL,message text NOT NULL,created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS audit_logs(id bigserial PRIMARY KEY,admin_id bigint NOT NULL REFERENCES users,
 object_type text NOT NULL,object_id bigint NOT NULL,action text NOT NULL,reason text NOT NULL DEFAULT '',created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS meken_directories(id bigserial PRIMARY KEY, kind text NOT NULL CHECK(kind IN ('city','district','property_type')),
 parent text NOT NULL DEFAULT '',name varchar(100) NOT NULL CHECK(trim(name)<>''),code text UNIQUE,
 UNIQUE(kind,parent,name));
INSERT INTO meken_directories(kind,name,code) VALUES ('property_type','Квартира','apartment'),('property_type','Дом','house'),('property_type','Комната','room');
INSERT INTO meken_directories(kind,name) SELECT 'city',city FROM properties UNION SELECT 'city',unnest(ARRAY['Алматы','Астана','Шымкент','Караганда','Актобе','Павлодар','Атырау','Актау']);
INSERT INTO meken_directories(kind,parent,name) SELECT DISTINCT 'district',city,district FROM properties WHERE district<>'';
-- favorites already exists in 001. complaints may already exist from 006.

CREATE TABLE IF NOT EXISTS complaints (
 id BIGSERIAL PRIMARY KEY,
 property_id BIGINT REFERENCES properties(id) ON DELETE SET NULL,
 user_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
 reason TEXT NOT NULL CHECK (reason IN ('fraud','incorrect','duplicate','other')),
 comment TEXT NOT NULL DEFAULT '',
 status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING','REJECTED','RESOLVED')),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 reviewed_at TIMESTAMPTZ,
 reviewed_by BIGINT REFERENCES users(id) ON DELETE SET NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS complaints_pending_unique ON complaints(user_id,property_id) WHERE status='PENDING';
