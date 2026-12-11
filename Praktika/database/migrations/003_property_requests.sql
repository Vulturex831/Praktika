CREATE TABLE IF NOT EXISTS property_requests (
  id BIGSERIAL PRIMARY KEY,
  user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  property_id BIGINT REFERENCES properties(id) ON DELETE SET NULL,
  request_type VARCHAR(20) NOT NULL CHECK (request_type IN ('create', 'edit', 'delete')),
  status VARCHAR(20) NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED')),
  title VARCHAR(255),
  description TEXT,
  price NUMERIC(14, 2) CHECK (price IS NULL OR price >= 0),
  address VARCHAR(255),
  city VARCHAR(100) DEFAULT 'Алматы',
  property_type VARCHAR(50) DEFAULT 'Квартира',
  deal_type VARCHAR(20) CHECK (deal_type IS NULL OR deal_type IN ('buy', 'rent', 'daily')),
  rooms INTEGER CHECK (rooms IS NULL OR rooms >= 0),
  area NUMERIC(8, 2) CHECK (area IS NULL OR area > 0),
  images JSONB NOT NULL DEFAULT '[]'::jsonb,
  contact_phone VARCHAR(30),
  user_comment TEXT,
  admin_comment TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_property_requests_user ON property_requests(user_id);
CREATE INDEX IF NOT EXISTS idx_property_requests_status ON property_requests(status);
CREATE INDEX IF NOT EXISTS idx_properties_created_by ON properties(created_by);

DROP TRIGGER IF EXISTS trg_prop_reqs_upd ON property_requests;
CREATE TRIGGER trg_prop_reqs_upd BEFORE UPDATE ON property_requests FOR EACH ROW EXECUTE FUNCTION set_updated_at();
