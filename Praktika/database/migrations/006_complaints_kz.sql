WITH numbered AS (SELECT property_id, row_number() OVER (ORDER BY property_id) AS n FROM demo_property_contacts)
UPDATE demo_property_contacts d SET phone = '+7700' || lpad(n.n::text, 7, '0') FROM numbered n WHERE d.property_id = n.property_id;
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
